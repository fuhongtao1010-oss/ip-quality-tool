"""测量引擎：同场交错采样、本地异常作废、热身剔除、原始数据落盘。

一轮的流程
  1. 按 targets.json 的列表顺序依次「发起」各目标的探测（ICMP 6 发 + TCP 3 次）。
     每次探测都是独立子进程/独立 socket，发起顺序严格按列表；Windows 的 ping.exe
     每发之间固定约 1 秒间隔（无法调），多个目标串行做完装不进「一轮约 10 秒」的
     口径，所以发起后并发等待、在该轮窗口内收齐结果——所有目标测的是同一段时间，
     这正是「同场」要的东西，也避免了「先测完 A 再测 B」。
  2. 结果收齐后，若本轮本地基准（role=benchmark）ICMP 全灭 → 整轮 local_abnormal。
  3. session 头 warmup_minutes 分钟内的轮次标 warmup=true：原始数据照存，
     统计时和其它轮一样剔除但单独计数（不混进 local_abnormal 的账）。
  4. 每目标一行 JSONL 追加写进 data/YYYY-MM-DD.jsonl，永不覆盖。
"""
from __future__ import annotations

import threading
import time
import traceback
from datetime import datetime

from . import probe, store

APP_VERSION = "3.0"

AUTO_NOTE = "自动开测，条件未登记"


class Engine:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.session: dict | None = None
        self.last_round: dict | None = None
        self.last_error: str | None = None
        self.round_seq = 0
        self.round_started: datetime | None = None

    # ------------------------------------------------------------ status
    def status(self) -> dict:
        with self._lock:
            s = self.session
            running = bool(s and self._thread and self._thread.is_alive())
            out = {
                "running": running,
                "session": s,
                "last_round": self.last_round,
                "last_error": self.last_error,
                "round_seq": self.round_seq,
            }
            if s:
                start = datetime.fromisoformat(s["started_at"])
                end = datetime.fromisoformat(s["ended_at"]) if s.get("ended_at") else store.now()
                dur = int((end - start).total_seconds())
                out["duration_sec"] = dur
                span = store.warmup_seconds(store.load_config())
                out["warmup_active"] = bool(running and span > 0 and dur < span)
                out["warmup_remaining_sec"] = max(0, int(span - dur)) if running else 0
                out["trigger"] = s.get("trigger") or "manual"
                out["auto_started"] = bool(s.get("auto_started") or s.get("trigger") == "auto")
            else:
                out["duration_sec"] = 0
                out["warmup_active"] = False
                out["warmup_remaining_sec"] = 0
                out["trigger"] = None
                out["auto_started"] = False
            return out

    # ------------------------------------------------------------ start/stop
    def start(self, meta: dict, note: str = "", trigger: str = "manual") -> dict:
        """开一个 session。trigger=auto 时是晚高峰自动开测（条件未登记）。"""
        with self._lock:
            if self.session and not self.session.get("ended_at"):
                return {"error": "already_running",
                        "message": f"已有测试正在运行中（{self.session.get('id')}），请先停止当前测试再开始新一轮。",
                        "session": self.session}

            cfg = store.load_config()
            targets_doc = store.load_targets()
            targets = targets_doc.get("targets") or []
            if not targets:
                return {"error": "no_targets"}
            if not store.benchmark_target(targets):
                return {"error": "no_benchmark",
                        "message": "目标列表里必须有一条 role=benchmark 的本地基准（默认 223.5.5.5），否则无法判断本地网络是否异常。"}

            auto = (trigger == "auto")
            started = store.now()
            session = {
                "id": started.strftime("%Y%m%d-%H%M%S"),
                "started_at": store.iso(started),
                "ended_at": None,
                "meta": {
                    "link": (meta.get("link") or "").strip() or "未登记",
                    "tun": meta.get("tun"),
                    "downloading": meta.get("downloading"),
                    "note": (meta.get("note") or "").strip(),
                },
                "notes": [],
                # v3：自动开测必须如实登记，不能冒充手动登记的干净条件
                "trigger": "auto" if auto else "manual",
                "auto_started": auto,
                "conditions_unregistered": auto,
                "targets_snapshot": [dict(t) for t in targets],
                "config_snapshot": {
                    "round_period_sec": cfg.get("round_period_sec"),
                    "icmp_count": cfg.get("icmp_count"),
                    "ping_timeout_ms": cfg.get("ping_timeout_ms"),
                    "tcp_tries": cfg.get("tcp_tries"),
                    "tcp_timeout_ms": cfg.get("tcp_timeout_ms"),
                    "warmup_minutes": cfg.get("warmup_minutes"),
                    "gate": cfg.get("gate"),
                },
                "app_version": APP_VERSION,
            }
            if auto:
                session["meta"]["link"] = "未登记"
                session["meta"]["tun"] = None
                session["meta"]["downloading"] = None
                session["meta"]["note"] = AUTO_NOTE
            if note.strip():
                session["notes"].append({"ts": store.iso(started), "text": note.strip()})
            if auto:
                session["notes"].append({"ts": store.iso(started), "text": AUTO_NOTE})

            sessions = store.load_sessions()
            sessions.append(session)
            store.save_sessions(sessions)

            self.session = session
            self.last_round = None
            self.last_error = None
            self._stop.clear()
            self.round_seq = self._max_seq(session["id"])
            self._thread = threading.Thread(target=self._run, name="ipq-engine", daemon=True)
            self._thread.start()
            return {"ok": True, "session": session}

    def stop(self, note: str = "") -> dict:
        with self._lock:
            if not self.session:
                return {"error": "not_running"}
            self._stop.set()
            thread = self._thread
        if thread:
            thread.join(timeout=30)
        with self._lock:
            sid = self.session["id"]
            updated = store.update_session(sid, ended_at=store.iso(store.now()))
            if note:
                notes = list((updated or {}).get("notes") or [])
                notes.append({"ts": store.iso(store.now()), "text": note})
                updated = store.update_session(sid, notes=notes) or updated
            self.session = updated
            return {"ok": True, "session": updated}

    def resume(self, session_id: str, note: str = "") -> dict:
        """把被进程重启打断的那一轮接着跑：沿用同一个 session id，轮数接着数、
        时长接着算，采样口径完全用该 session 自己的 targets_snapshot / config_snapshot。
        不新开会话、不改口径；中断的空窗在 notes 里留痕，账目对得上。
        """
        with self._lock:
            if self.session and not self.session.get("ended_at"):
                return {"error": "already_running",
                        "message": f"已有测试正在运行中（{self.session.get('id')}），无需续跑。",
                        "session": self.session}
            target = store.find_session(session_id)
            if not target:
                return {"error": "session_not_found",
                        "message": f"找不到 session {session_id}，不能续跑。"}
            snapshot = [dict(t) for t in (target.get("targets_snapshot") or [])]
            if not snapshot or not store.benchmark_target(snapshot):
                return {"error": "cannot_resume",
                        "message": "这条 session 没有留下可用的目标快照（缺标尺），"
                                   "原样续跑会算错账，请新开一轮。"}

            started = store.now()
            gap_sec = None
            try:
                gap_sec = int((started - datetime.fromisoformat(target["ended_at"])).total_seconds())
            except (KeyError, TypeError, ValueError):
                pass
            text = (note or "").strip()
            if not text:
                if gap_sec is not None:
                    text = (f"服务进程于 {store.iso(started)} 续跑本 session；"
                            f"中断约 {gap_sec // 60} 分 {gap_sec % 60} 秒，这段时间没有采样。")
                else:
                    text = f"服务进程于 {store.iso(started)} 续跑本 session。"
            notes = list(target.get("notes") or [])
            notes.append({"ts": store.iso(started), "text": text})
            updated = store.update_session(session_id, ended_at=None, interrupted=False,
                                           notes=notes) or target

            self.session = updated
            self.last_round = None
            self.last_error = None
            self._stop.clear()
            self.round_seq = self._max_seq(session_id)
            self._thread = threading.Thread(target=self._run, name="ipq-engine", daemon=True)
            self._thread.start()
            return {"ok": True, "session": updated, "resumed_from_round": self.round_seq,
                    "gap_sec": gap_sec, "note": text}

    def add_note(self, text: str) -> dict:
        text = (text or "").strip()
        if not text:
            return {"error": "empty_note"}
        with self._lock:
            if not self.session:
                return {"error": "no_session"}
            notes = list(self.session.get("notes") or [])
            notes.append({"ts": store.iso(store.now()), "text": text})
            updated = store.update_session(self.session["id"], notes=notes)
            self.session = updated
            return {"ok": True, "notes": notes}

    # ------------------------------------------------------------ internals
    def _max_seq(self, session_id: str) -> int:
        seq = 0
        for rec in store.iter_raw(session_id=session_id):
            try:
                seq = max(seq, int(rec.get("round") or 0))
            except (TypeError, ValueError):
                continue
        return seq

    def _run(self) -> None:
        cfg = store.load_config()
        period = float(cfg.get("round_period_sec") or 10)
        icmp_count = int(cfg.get("icmp_count") or 6)
        ping_timeout = int(cfg.get("ping_timeout_ms") or 1000)
        tcp_tries = int(cfg.get("tcp_tries") or 3)
        tcp_timeout = int(cfg.get("tcp_timeout_ms") or 2000)
        warmup_span = store.warmup_seconds(cfg)
        started_at = store.parse_ts({"ts": (self.session or {}).get("started_at") or store.iso(store.now())})

        with self._lock:
            targets = [dict(t) for t in (self.session.get("targets_snapshot") or [])]
        bench = store.benchmark_target(targets)
        bench_id = bench["id"] if bench else None

        next_tick = time.monotonic()
        while not self._stop.is_set():
            self.round_started = store.now()
            warmup = bool(warmup_span > 0
                          and (self.round_started - started_at).total_seconds() < warmup_span)
            try:
                record = self._run_round(targets, bench_id, icmp_count, ping_timeout,
                                         tcp_tries, tcp_timeout, cfg, period, warmup)
                self.last_round = record
                self.last_error = None
            except Exception:  # 单轮异常不杀死整个 session
                self.last_error = traceback.format_exc(limit=3)
                self.last_round = {"error": self.last_error}

            next_tick += period
            now = time.monotonic()
            if next_tick < now:  # 落后了就别补跑，重新对齐节拍
                next_tick = now + 0.2
            remaining = next_tick - time.monotonic()
            if remaining > 0:
                self._stop.wait(remaining)

    def _run_round(self, targets, bench_id, icmp_count, ping_timeout,
                   tcp_tries, tcp_timeout, cfg, period, warmup: bool = False) -> dict | None:
        with self._lock:
            self.round_seq += 1
            seq = self.round_seq
        round_started = time.monotonic()
        round_ts = store.now()
        period_name = store.period_of(round_ts, cfg)
        session_id = self.session["id"]

        results: dict = {}
        threads: list = []

        def work(target: dict) -> None:
            try:
                results[target["id"]] = probe.probe_target(
                    target, icmp_count, ping_timeout, tcp_tries, tcp_timeout)
            except Exception as exc:  # 探测层异常也要留痕
                results[target["id"]] = {
                    "icmp": {"sent": icmp_count, "recv": 0, "rtts": [None] * icmp_count,
                             "loss_pct": 100.0, "ok": False, "error": repr(exc)},
                    "tcp": None, "ok": False, "error": repr(exc),
                }

        for target in targets:  # 严格按列表顺序发起
            th = threading.Thread(target=work, args=(target,), daemon=True)
            th.start()
            threads.append(th)
            time.sleep(0.08)

        for th in threads:
            th.join(timeout=ping_timeout / 1000.0 * icmp_count + tcp_timeout / 1000.0 * tcp_tries + 10)

        bench = results.get(bench_id) if bench_id else None
        local_abnormal = bool(bench is not None and not (bench.get("icmp") or {}).get("ok"))
        bench_ok = bool(bench and (bench.get("icmp") or {}).get("ok"))

        round_elapsed = round(time.monotonic() - round_started, 1)
        lines = []
        for target in targets:
            res = results.get(target["id"]) or {
                "icmp": {"sent": icmp_count, "recv": 0, "rtts": [None] * icmp_count,
                         "loss_pct": 100.0, "ok": False, "error": "timeout"},
                "tcp": None, "ok": False, "error": "timeout",
            }
            lines.append({
                "ts": store.iso(round_ts),
                "session": session_id,
                "round": seq,
                "period": period_name,
                "target_id": target["id"],
                "name": target.get("name"),
                "ip": target.get("ip"),
                "tcp_port": target.get("tcp_port"),
                "role": target.get("role"),
                "icmp": res.get("icmp"),
                "tcp": res.get("tcp"),
                "ok": bool(res.get("ok")),
                "local_abnormal": local_abnormal,
                "benchmark_ok": bench_ok,
                "warmup": warmup,
                "app_version": APP_VERSION,
            })
        store.append_lines(lines)

        summary = {
            "round": seq,
            "ts": store.iso(round_ts),
            "elapsed_sec": round_elapsed,
            "period": period_name,
            "local_abnormal": local_abnormal,
            "warmup": warmup,
            "targets": [{
                "target_id": t["id"],
                "name": t.get("name"),
                "ok": bool((results.get(t["id"]) or {}).get("ok")),
                "icmp_rtts": ((results.get(t["id"]) or {}).get("icmp") or {}).get("rtts"),
                "loss_pct": ((results.get(t["id"]) or {}).get("icmp") or {}).get("loss_pct"),
                # v3 新增：该轮中位代表值（ICMP / TCP），老字段不动
                "icmp_median_ms": ((results.get(t["id"]) or {}).get("icmp") or {}).get("latency_ms"),
                "tcp_median_ms": (((results.get(t["id"]) or {}).get("tcp")) or {}).get("latency_ms"),
                "tcp_rtts": (((results.get(t["id"]) or {}).get("tcp")) or {}).get("rtts"),
                "tcp_fail_breakdown": (((results.get(t["id"]) or {}).get("tcp")) or {}).get("fail_breakdown"),
                "tcp_sample_errors": (((results.get(t["id"]) or {}).get("tcp")) or {}).get("sample_errors"),
            } for t in targets],
        }
        return summary


ENGINE = Engine()
