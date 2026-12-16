"""本地 HTTP 服务（标准库 http.server），只绑 127.0.0.1:8898。"""
from __future__ import annotations

import ipaddress
import json
import mimetypes
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import engine, metrics, scheduler, store  # noqa: E402

WEB_DIR = os.path.join(store.BASE, "web")
APP_VERSION = engine.APP_VERSION
PROCESS_STARTED_AT = store.now()      # 本进程启动时间：页面用它说明「是不是重启过」
PROCESS_PID = os.getpid()


def _check_ip(ip: str) -> str | None:
    """IP 格式校验（IPv4 / IPv6）；通过返回 None，不通过返回中文提示。"""
    if not ip:
        return "IP 不能为空。"
    if any(ch.isspace() for ch in ip):
        return f"IP「{ip}」里有空格，请删掉空格。"
    if ip.startswith("-"):
        return f"IP「{ip}」不能以 - 开头。"
    if "/" in ip:
        return f"IP「{ip}」不要带掩码（不要写 /24），只填地址本身。"
    host = ip
    if host.startswith("[") and host.endswith("]"):   # [ipv6] 写法
        host = host[1:-1]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return (f"IP「{ip}」格式不对。IPv4 要写成 4 段数字（例如 223.5.5.5，每段 0–255），"
                f"IPv6 要写成 8 组十六进制（例如 2400:3200::1）。")
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "IPQualityTool/" + APP_VERSION
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------ helpers
    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, payload, code: int = 200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8")

    def _err(self, code: int, error: str, **extra):
        self._json({"error": error, **extra}, code)

    def log_message(self, fmt, *args):  # 安静点，别刷屏
        if os.environ.get("IPQ_DEBUG"):
            sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), fmt % args))

    # ------------------------------------------------------------ routing
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        try:
            if path == "/api/state":
                return self._state()
            if path == "/api/stats":
                return self._stats(query)
            if path == "/api/series":
                return self._series(query)
            if path == "/api/latest":
                return self._latest(query)
            if path == "/api/targets":
                return self._json(store.load_targets())
            if path == "/api/config":
                return self._json(store.load_config())
            if path == "/api/raw/sample":
                return self._raw_sample(query)
            if path == "/api/export.csv":
                return self._export_csv(query)
            if path == "/api/health":
                return self._json({"ok": True, "version": APP_VERSION})
            if path == "/api/auto":
                return self._auto_status()
            return self._static(path)
        except BrokenPipeError:
            return
        except Exception as exc:  # 任何意外都返回 JSON，别让页面白屏
            return self._err(500, "internal_error", detail=repr(exc))

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._err(400, "bad_json")

        try:
            if parsed.path == "/api/session/start":
                return self._json(engine.ENGINE.start(payload.get("meta") or payload,
                                                      payload.get("note") or ""))
            if parsed.path == "/api/session/stop":
                return self._json(engine.ENGINE.stop())
            if parsed.path == "/api/session/resume":
                sid = (payload.get("session") or payload.get("id") or "").strip()
                if not sid:
                    sessions = store.load_sessions()
                    if not sessions:
                        return self._err(400, "no_session", message="还没有任何 session，无从续跑。")
                    sid = sessions[-1]["id"]
                return self._json(engine.ENGINE.resume(sid, payload.get("note") or ""))
            if parsed.path == "/api/session/note":
                return self._json(engine.ENGINE.add_note(payload.get("text") or ""))
            if parsed.path == "/api/targets":
                return self._save_targets(payload)
            if parsed.path == "/api/config":
                return self._save_config(payload)
            if parsed.path == "/api/auto":
                return self._save_auto(payload)
            if parsed.path == "/api/auto/tick":
                return self._json({"ok": True, "result": scheduler.tick()})
            return self._err(404, "not_found")
        except Exception as exc:
            return self._err(500, "internal_error", detail=repr(exc))

    # ------------------------------------------------------------ handlers
    def _state(self):
        cfg = store.load_config()
        sessions = store.load_sessions()
        status = engine.ENGINE.status()
        newest = sessions[-1] if sessions else None
        # 进程重启过、最新一轮被自动收尾：把这个事实单独告诉页面，别让它静默显示成「未开始」
        last_interrupted = None
        if not status.get("running") and newest and newest.get("interrupted"):
            last_interrupted = {k: newest.get(k) for k in
                                ("id", "started_at", "ended_at", "meta", "notes")}
        self._json({
            "version": APP_VERSION,
            "config": cfg,
            "targets": store.load_targets().get("targets", []),
            "sessions": [{k: s.get(k) for k in ("id", "started_at", "ended_at", "meta", "notes",
                                                "trigger", "auto_started", "interrupted",
                                                "conditions_unregistered")}
                         for s in reversed(sessions)],
            "engine": status,
            "auto": scheduler.describe(),
            "warmup_text": metrics.WARMUP_TEXT,
            "data_short_badge": metrics.DATA_SHORT_BADGE,
            "now": store.iso(store.now()),
            "process": {"pid": PROCESS_PID, "started_at": store.iso(PROCESS_STARTED_AT)},
            "last_interrupted": last_interrupted,
        })

    def _stats(self, q):
        cfg = store.load_config()
        period = (q.get("period") or ["all"])[0]
        session_id = (q.get("session") or [""])[0]
        if not session_id:
            sessions = store.load_sessions()
            if not sessions:
                return self._json({"error": "no_session"})
            session_id = sessions[-1]["id"]
        self._json(metrics.session_stats(session_id, period, cfg))

    def _series(self, q):
        session_id = (q.get("session") or [""])[0]
        period = (q.get("period") or ["all"])[0]
        if not session_id:
            sessions = store.load_sessions()
            if not sessions:
                return self._json({"error": "no_session"})
            session_id = sessions[-1]["id"]
        self._json({"session": session_id, "period": period,
                    "series": metrics.all_series(session_id, period)})

    def _latest(self, q):
        """一眼区 JSON：最新一轮每目标延迟 + 状态点 + 近 N 轮丢包/抖动一词。"""
        cfg = store.load_config()
        session_id = (q.get("session") or [""])[0]
        if not session_id:
            sessions = store.load_sessions()
            if not sessions:
                return self._json({"error": "no_session"})
            session_id = sessions[-1]["id"]
        try:
            window = int((q.get("window") or ["10"])[0])
        except ValueError:
            window = 10
        window = max(1, min(200, window))
        self._json(metrics.latest_snapshot(session_id, cfg, window,
                                           store.load_targets().get("targets", [])))

    def _raw_sample(self, q):
        session_id = (q.get("session") or [""])[0] or None
        limit = int((q.get("lines") or ["5"])[0])
        skip = int((q.get("skip") or ["0"])[0])
        out = []
        for i, rec in enumerate(store.iter_raw(session_id=session_id)):
            if i < skip:
                continue
            out.append(rec)
            if len(out) >= limit:
                break
        self._json({"lines": out})

    def _export_csv(self, q):
        cfg = store.load_config()
        period = (q.get("period") or ["all"])[0]
        session_id = (q.get("session") or [""])[0]
        if not session_id:
            sessions = store.load_sessions()
            session_id = sessions[-1]["id"] if sessions else ""
        data = metrics.session_stats(session_id, period, cfg)
        cols = ["name", "ip", "tcp_port", "role", "valid_rounds", "excluded_rounds",
                "latency_median", "latency_p95", "latency_p99", "latency_mean",
                "jitter", "loss_pct", "max_consecutive_loss", "burst_loss_rounds_pct",
                "availability_pct", "max_outage_sec",
                "tcp_median", "tcp_p95", "tcp_fail_pct", "tcp_fails",
                "top_fail_reason", "tcp_fail_summary"]
        lines = [",".join(cols)]
        for row in data.get("rows", []):
            vals = []
            for c in cols:
                v = row.get(c)
                if v is None:
                    vals.append("")
                else:
                    s = str(v)
                    vals.append('"' + s.replace('"', '""') + '"' if ("," in s or '"' in s) else s)
            lines.append(",".join(vals))
        body = ("\ufeff" + "\n".join(lines) + "\n").encode("utf-8")
        self._send(200, body, "text/csv; charset=utf-8",
                   {"Content-Disposition": 'attachment; filename="stats.csv"'})

    def _save_targets(self, payload):
        existing = store.load_targets()
        targets = payload.get("targets")
        if not isinstance(targets, list):
            return self._err(400, "targets_required", message="没有收到目标列表。")
        if not targets:
            return self._err(400, "empty_targets", message="目标列表不能为空，至少要留一条本地基准。")
        cleaned, seen = [], set()
        for i, t in enumerate(targets):
            ip = str(t.get("ip") or "").strip()
            bad = _check_ip(ip)
            if bad:
                return self._err(400, "target_bad_ip", index=i,
                                 message=f"第 {i + 1} 条目标：{bad}")
            port_raw = t.get("tcp_port")
            if port_raw in (None, "", "0", 0):
                port = None
            else:
                try:
                    port = int(str(port_raw).strip())
                except (TypeError, ValueError):
                    return self._err(400, "target_bad_port", index=i,
                                     message=f"第 {i + 1} 条目标：TCP 端口要填 1–65535 的整数，或者留空只测 ICMP。")
                if not (1 <= port <= 65535):
                    return self._err(400, "target_bad_port", index=i,
                                     message=f"第 {i + 1} 条目标：TCP 端口 {port} 超出范围，端口只能是 1–65535，或者留空只测 ICMP。")
            role = t.get("role") or "candidate"
            if role not in ("benchmark", "owned", "candidate"):
                role = "candidate"
            name = str(t.get("name") or "").strip() or ip
            tid = str(t.get("id") or "").strip() or f"t-{ip}-{port or 'icmp'}"
            base, n = tid, 2
            while tid in seen:
                tid = f"{base}-{n}"
                n += 1
            seen.add(tid)
            cleaned.append({
                "id": tid,
                "name": name,
                "ip": ip,
                "tcp_port": port,
                "role": role,
                "profile": str(t.get("profile") or ""),
            })
        benches = [t for t in cleaned if t["role"] == "benchmark"]
        if not benches:
            return self._err(400, "need_benchmark",
                             message="必须保留一条「标尺」（本地基准，通常 223.5.5.5）的 IP，否则本地网络出问题时没法判断该不该作废整轮。")
        if len(benches) > 1:
            return self._err(400, "too_many_benchmark",
                             message="「标尺」只能有一条，请把多余的改成「自有」或「候选」。")
        if len({(t["ip"], t["tcp_port"]) for t in cleaned}) != len(cleaned):
            return self._err(400, "duplicate_target",
                             message="有两条目标的 IP + 端口完全一样，请删掉重复的那条。")
        existing["targets"] = cleaned
        store.save_targets(existing)
        running = bool(engine.ENGINE.session and not engine.ENGINE.session.get("ended_at"))
        return self._json({"ok": True, "targets": cleaned, "applies_to_next_session": True,
                           "session_running": running})

    def _save_config(self, payload):
        cfg = store.load_config()
        bounds = {
            "round_period_sec": (5, 120),
            "icmp_count": (1, 20),
            "ping_timeout_ms": (200, 5000),
            "tcp_tries": (1, 10),
            "tcp_timeout_ms": (200, 10000),
            "warmup_minutes": (0, 60),
            "min_valid_minutes": (0, 600),
        }
        for key, (lo, hi) in bounds.items():
            if key in payload:
                val = int(payload[key])
                if not (lo <= val <= hi):
                    return self._err(400, "bad_config",
                                     message=f"{key} 必须在 {lo} 到 {hi} 之间。")
                cfg[key] = val
        if isinstance(payload.get("gate"), dict):
            gate = dict(cfg.get("gate") or {})
            gate.update(payload["gate"])
            if gate.get("period") not in ("day", "evening", "night", "all"):
                return self._err(400, "bad_config", message="过关时段无效。")
            loss_max = float(gate.get("loss_pct_max", 5.0))
            if not (0.0 <= loss_max <= 100.0):
                return self._err(400, "bad_config", message="丢包阈值必须在 0 到 100 之间。")
            gate["loss_pct_max"] = loss_max
            cfg["gate"] = gate
        if isinstance(payload.get("auto_session"), dict):
            bad = _merge_auto(cfg, payload["auto_session"])
            if bad:
                return self._err(400, "bad_config", message=bad)
        store._write_json(store.CONFIG_FILE, cfg)
        return self._json({"ok": True, "config": cfg})

    def _auto_status(self):
        return self._json({"auto": scheduler.describe(),
                           "scheduler": {"tick_seconds": scheduler.TICK_SECONDS,
                                         "last": scheduler.SCHEDULER.last,
                                         "last_error": scheduler.SCHEDULER.last_error}})

    def _save_auto(self, payload):
        cfg = store.load_config()
        bad = _merge_auto(cfg, payload)
        if bad:
            return self._err(400, "bad_config", message=bad)
        store._write_json(store.CONFIG_FILE, cfg)
        return self._json({"ok": True, "config": cfg, "auto": scheduler.describe()})

    def _static(self, path: str):
        if path in ("/", ""):
            path = "/index.html"
        rel = os.path.normpath(path.lstrip("/")).replace("\\", "/")
        if rel.startswith("..") or rel.startswith("/"):
            return self._err(403, "forbidden")
        full = os.path.join(WEB_DIR, rel)
        if not os.path.isfile(full):
            return self._err(404, "not_found", path=rel)
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        with open(full, "rb") as fh:
            body = fh.read()
        self._send(200, body, ctype)


def _merge_auto(cfg: dict, patch: dict) -> str | None:
    """把页面上的自动开测设置并进 config；有错返回中文提示，没错返回 None。"""
    auto = dict(cfg.get("auto_session") or {})
    for key in ("enabled",):
        if key in patch:
            auto[key] = bool(patch[key])
    for key in ("start", "stop"):
        if key in patch:
            raw = str(patch[key] or "").strip()
            hh, _, mm = raw.partition(":")
            try:
                h, m = int(hh), int(mm)
            except ValueError:
                return f"自动开测的时间要写成 时:分（例如 19:55），收到的是「{raw}」。"
            if not (0 <= h <= 23 and 0 <= m <= 59):
                return f"自动开测的时间「{raw}」超出范围，小时 0–23、分钟 0–59。"
            auto[key] = f"{h:02d}:{m:02d}"
    for key in ("link", "note"):
        if key in patch:
            auto[key] = str(patch[key] or "").strip()
    # 自动开测的条件一律如实登记，不允许页面把它改成「干净条件」
    auto["note"] = engine.AUTO_NOTE
    if not auto.get("link"):
        auto["link"] = "未登记"
    cfg["auto_session"] = auto
    start = auto.get("start") or "19:55"
    stop = auto.get("stop") or "22:05"
    if start == stop:
        return "自动开测的开始和停止时间不能是同一点。"
    return None


def main() -> None:
    cfg = store.load_config()
    host = cfg.get("bind") or "127.0.0.1"
    port = int(cfg.get("port") or 8898)
    os.makedirs(store.DATA_DIR, exist_ok=True)
    for s in store.reconcile_unfinished():
        print(f"  [收尾] session {s['id']} 上次未正常结束，已按最后一条记录归档")
    # v3：晚高峰自动开测的小闹钟（只在服务运行期间走，不是开机自启）
    scheduler.SCHEDULER.start()
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    print(f"IP quality tool v{APP_VERSION}")
    print(f"  http://{host}:{port}/")
    print(f"  data -> {store.DATA_DIR}")
    auto = cfg.get("auto_session") or {}
    print(f"  晚高峰自动开测：{'开' if auto.get('enabled') else '关'} "
          f"（{auto.get('start') or '19:55'} 开 / {auto.get('stop') or '22:05'} 停；"
          f"仅本进程运行期间生效，不是开机自启）")
    print("Ctrl+C 停止")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")
    finally:
        scheduler.SCHEDULER.stop()
        if engine.ENGINE.session and not engine.ENGINE.session.get("ended_at"):
            engine.ENGINE.stop()
        httpd.server_close()


if __name__ == "__main__":
    main()
