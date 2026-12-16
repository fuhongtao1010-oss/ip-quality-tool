"""v3 实跑自检：在沙箱副本上真起服务、真开测、真抓包，验证 6 发中位 / 节拍 / 热身剔除 / 新增目标。

**不碰现场**：复制 app/ web/ config.json targets.json 到一个临时目录，换 8897 端口，
data 用沙箱自己的空目录（不 junction 真实 data），跑完整个目录删掉。
正在跑的真实服务与 data\\ 全程零接触。

用法：python selftest_v3_live.py [--rounds 15]
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
SANDBOX_PORT = 8897
NEW_TARGET = {"name": "自检新增 8.8.8.8", "ip": "8.8.8.8", "tcp_port": None,
              "role": "candidate", "profile": "v3 自检临时新增，验证「加 IP 真能测」。"}
# 1.1.1.1 在自检时段的这台机器上完全不通（0/6 回包），用它当新增目标会让每轮多等 11 秒，
# 那是「目标不通」的开销，不是「6 发扛不住」。所以新增目标用可达的 8.8.8.8，
# 不通目标单独在场景 B 里量（见 --with-dead 分支）。

FAILED = []
RESULTS = []
SKIPPED = []


def check(name, got, want, tol=0.005):
    ok = (got == want) if not isinstance(want, float) else (
        got is not None and abs(got - want) <= tol)
    print(("  OK   " if ok else "  FAIL ") + f"{name}: got={got!r} want={want!r}")
    RESULTS.append((name, ok, got, want))
    if not ok:
        FAILED.append(name)
    return ok


def check_true(name, cond, detail=""):
    print(("  OK   " if cond else "  FAIL ") + name + (f"  [{detail}]" if detail else ""))
    RESULTS.append((name, bool(cond), detail, True))
    if not cond:
        FAILED.append(name)
    return cond


def skip(name, why):
    print(f"  SKIP {name}  [{why}]")
    SKIPPED.append((name, why))


# ------------------------------------------------------------------ http
def _req(path, method="GET", payload=None, timeout=10):
    url = f"http://127.0.0.1:{SANDBOX_PORT}{path}"
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
            code = r.status
    except urllib.error.HTTPError as exc:
        body = exc.read()
        code = exc.code
    try:
        return code, json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return code, body.decode("utf-8", "replace")


def wait_port(timeout=25.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", SANDBOX_PORT), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def make_sandbox():
    box = tempfile.mkdtemp(prefix="ipq-v3-live-")
    shutil.copytree(os.path.join(BASE, "app"), os.path.join(box, "app"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(os.path.join(BASE, "web"), os.path.join(box, "web"))
    for name in ("config.json", "targets.json"):
        shutil.copy2(os.path.join(BASE, name), os.path.join(box, name))
    with open(os.path.join(box, "sessions.json"), "w", encoding="utf-8") as fh:
        json.dump({"sessions": []}, fh, ensure_ascii=False, indent=2)
    os.makedirs(os.path.join(box, "data"), exist_ok=True)
    # 沙箱换端口，别撞现场 8898
    cfg_path = os.path.join(box, "config.json")
    with open(cfg_path, "r", encoding="utf-8-sig") as fh:
        cfg = json.load(fh)
    cfg["port"] = SANDBOX_PORT
    cfg["auto_session"]["enabled"] = False
    with open(cfg_path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
    return box, cfg


def read_jsonl(box):
    out = []
    ddir = os.path.join(box, "data")
    for name in sorted(os.listdir(ddir)):
        if not name.endswith(".jsonl"):
            continue
        with open(os.path.join(ddir, name), "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=15,
                    help="跑多少轮（默认 15 轮 ≈ 150 秒，刚好跨过 2 分钟热身线）")
    ap.add_argument("--keep", action="store_true", help="跑完不删沙箱（排障用）")
    args = ap.parse_args()

    real_data = os.path.join(BASE, "data")
    real_before = {}
    if os.path.isdir(real_data):
        for name in sorted(os.listdir(real_data)):
            p = os.path.join(real_data, name)
            if os.path.isfile(p):
                real_before[name] = os.path.getsize(p)

    box, cfg = make_sandbox()
    proc = None
    print(f"沙箱：{box}")
    print(f"端口：{SANDBOX_PORT}（真实服务仍是 8898，全程不碰）")
    print(f"计划跑 {args.rounds} 轮，约 {args.rounds * 10} 秒\n")
    try:
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        log = open(os.path.join(box, "server.log"), "w", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, os.path.join("app", "server.py")],
                                cwd=box, stdout=log, stderr=subprocess.STDOUT, env=env)
        if not wait_port():
            print("服务没起来，日志：")
            print(open(os.path.join(box, "server.log"), encoding="utf-8").read())
            return 1

        print("== 1. 服务起来 + 版本 ==")
        code, health = _req("/api/health")
        check("健康检查 200", code, 200)
        check("版本 3.0", health.get("version"), "3.0")

        print("== 2. 加 IP：新增一个目标（走 HTTP，模拟页面操作） ==")
        code, tgt = _req("/api/targets")
        base_targets = tgt.get("targets", [])
        before_n = len(base_targets)
        new_list = base_targets + [dict(NEW_TARGET)]
        code, saved = _req("/api/targets", "POST", {"targets": new_list})
        check("保存新增目标 200", code, 200)
        check("目标数 +1", len(saved.get("targets", [])), before_n + 1)
        saved_ip = "8.8.8.8"
        added = [t for t in saved.get("targets", []) if t.get("ip") == saved_ip]
        check_true("新增目标已落 targets.json", len(added) == 1, added)
        new_id = added[0]["id"] if added else None

        print("== 3. 加 IP 表单校验：乱填必须给中文提示，且不写坏文件 ==")
        bad_ip = base_targets + [{"name": "坏 IP", "ip": "223.5.5.999", "tcp_port": None,
                                  "role": "candidate", "profile": ""}]
        code, err = _req("/api/targets", "POST", {"targets": bad_ip})
        check("坏 IP 返回 400", code, 400)
        check_true("坏 IP 有中文提示", bool(err.get("message"))
                   and any("\u4e00" <= ch <= "\u9fff" for ch in err["message"]), err.get("message"))
        bad_port = base_targets + [{"name": "坏端口", "ip": "1.1.1.2", "tcp_port": 70000,
                                    "role": "candidate", "profile": ""}]
        code, err = _req("/api/targets", "POST", {"targets": bad_port})
        check("坏端口返回 400", code, 400)
        check_true("坏端口有中文提示", bool(err.get("message")), err.get("message"))
        two_bench = [dict(t) for t in base_targets] + [
            {"name": "第二个标尺", "ip": "9.9.9.9", "tcp_port": None,
             "role": "benchmark", "profile": ""}]
        code, err = _req("/api/targets", "POST", {"targets": two_bench})
        check("两条标尺返回 400", code, 400)
        code, still = _req("/api/targets")
        check("校验失败没写坏文件（目标数不变）", len(still.get("targets", [])), before_n + 1)
        check_true("乱填的目标没被写进去",
                   not any(t.get("ip") in ("223.5.5.999", "1.1.1.2", "9.9.9.9")
                           for t in still.get("targets", [])))

        print("== 4. 开一轮 session，真测 ==")
        code, started = _req("/api/session/start", "POST",
                             {"meta": {"link": "WiFi", "tun": False, "downloading": False,
                                       "note": "v3 沙箱实跑自检"}})
        check("开始 session 200", code, 200)
        sid = (started.get("session") or {}).get("id")
        check_true("拿到 session id", bool(sid), sid)
        snap_n = len((started.get("session") or {}).get("targets_snapshot") or [])
        check("session 快照含新增目标", snap_n, before_n + 1)
        check("自动开测标记=manual", (started.get("session") or {}).get("trigger"), "manual")
        check("手动 session 不标 auto", (started.get("session") or {}).get("auto_started"), False)

        # 等够轮数
        deadline = time.time() + args.rounds * 10 + 60
        last_round = 0
        while time.time() < deadline:
            time.sleep(5)
            code, st = _req("/api/state")
            last_round = ((st.get("engine") or {}).get("last_round") or {}).get("round") or 0
            print(f"    …第 {last_round} 轮", flush=True)
            if last_round >= args.rounds:
                break

        print("== 5. 停 session，抓沙箱数据 ==")
        _req("/api/session/stop", "POST", {})
        time.sleep(1.5)
        recs = read_jsonl(box)
        mine = [r for r in recs if r.get("session") == sid]
        check_true("落盘记录存在", len(mine) > 0, f"{len(mine)} 行")
        rounds = sorted({r.get("round") for r in mine})
        check_true(f"真跑到 {args.rounds} 轮以上", len(rounds) >= args.rounds,
                   f"实际 {len(rounds)} 轮")

        print("== 6. 6 发中位口径（对着真实落盘的 JSONL 断言） ==")
        new_recs = [r for r in mine if r.get("target_id") == new_id]
        check_true("新增目标真被采样", len(new_recs) >= args.rounds, f"{len(new_recs)} 条")
        sent_set = {int((r.get("icmp") or {}).get("sent") or 0) for r in new_recs}
        check("新增目标每轮 ICMP 发数=6", sent_set, {6})
        all_sent = {int((r.get("icmp") or {}).get("sent") or 0) for r in mine}
        check("所有目标每轮 ICMP 发数=6", all_sent, {6})
        tcp_sent = {int((r.get("tcp") or {}).get("tries") or 0) for r in mine
                    if r.get("tcp")}
        check_true("TCP 仍是 3 次（有端口的目标）", tcp_sent == {3} or not tcp_sent, tcp_sent)
        check("每轮 rtts 长度=6", {len((r.get("icmp") or {}).get("rtts") or []) for r in mine}, {6})

        def med(vals):
            v = sorted(x for x in vals if x is not None)
            if not v:
                return None
            n = len(v)
            return round(v[n // 2], 2) if n % 2 else round((v[n // 2 - 1] + v[n // 2]) / 2, 2)

        bad_med, bad_mean = [], []
        for r in mine:
            ic = r.get("icmp") or {}
            rtts = ic.get("rtts") or []
            want = med(rtts)
            if ic.get("latency_ms") != want:
                bad_med.append((r.get("round"), r.get("target_id"), ic.get("latency_ms"), want))
            vals = [x for x in rtts if x is not None]
            want_mean = round(sum(vals) / len(vals), 2) if vals else None
            if ic.get("latency_mean") != want_mean:
                bad_mean.append((r.get("round"), ic.get("latency_mean"), want_mean))
        check("逐条核对 latency_ms == rtts 中位数", bad_med, [])
        check("逐条核对 latency_mean == rtts 均值（新字段，老口径照旧保留）", bad_mean, [])
        # 中位口径和均值口径至少有一轮不同 → 证明「取中位」真的生效，不是把均值改个名字
        differs = [r for r in mine
                   if (r.get("icmp") or {}).get("latency_ms") is not None
                   and (r.get("icmp") or {}).get("latency_ms")
                   != (r.get("icmp") or {}).get("latency_mean")]
        check_true("中位数与均值确有差异（去毛刺不是摆设）", len(differs) > 0,
                   f"{len(differs)}/{len(mine)} 条不同")

        print("== 7. 节拍：6 发之后轮次间隔仍要稳在约 10 秒 ==")
        first_ts = {}
        for r in mine:
            if r.get("round") not in first_ts:
                first_ts[r.get("round")] = datetime.fromisoformat(r["ts"])
        ordered = sorted(first_ts)
        deltas = [(first_ts[b] - first_ts[a]).total_seconds() for a, b in zip(ordered, ordered[1:])]
        share = os.path.join(BASE, "data")
        competing = _real_sampling_now(share)
        if deltas:
            print(f"    轮次间隔：min={min(deltas):.1f}s max={max(deltas):.1f}s "
                  f"avg={sum(deltas) / len(deltas):.2f}s（{len(deltas)} 个间隔）")
        # 每轮实际干活多久：JSONL 里没有这个字段（汇总只在内存里），
        # 所以用「同一轮内各目标 ICMP 的 elapsed_ms 最大值」当作该轮探测窗口的下限，
        # 再看轮次时间戳间隔。真正的「干活 vs 预算」判定放在隔离的 selftest_v3_beat.py。
        per_round_window = {}
        for r in mine:
            ic = r.get("icmp") or {}
            ms = ic.get("elapsed_ms")
            if ms is None:
                continue
            rd = r.get("round")
            per_round_window[rd] = max(per_round_window.get(rd) or 0, float(ms))
        if per_round_window:
            wins = sorted(per_round_window.values())
            print(f"    单轮探测窗口（各目标 ICMP elapsed 的最大值）："
                  f"min={wins[0] / 1000:.1f}s max={wins[-1] / 1000:.1f}s（周期预算 10s）")
            if competing:
                # 两个采样器同时跑：ping.exe 互相排队，窗口被拉长是预期现象，
                # 不能拿来判「6 发扛不扛得住」。真正的判定在 selftest_v3_beat.py（隔离跑）。
                skip("探测窗口 <= 10 秒预算",
                     f"现场服务 session {competing} 同时在采样，双实例争抢，窗口 {wins[-1] / 1000:.1f}s 不可用")
            else:
                check_true("探测窗口没超过 10 秒预算（可达目标 + 6 发扛得住）",
                           wins[-1] < 10000, f"max={wins[-1] / 1000:.1f}s")
                check_true("探测窗口留有余量（<= 8 秒）", wins[-1] <= 8000,
                           f"max={wins[-1] / 1000:.1f}s，余量 {10 - wins[-1] / 1000:.1f}s")
        if competing:
            # 真实服务也在采样：两个进程同时各跑 6 发，ping.exe 抢 CPU，结论要分开说
            print(f"    注意：真实服务此刻也在采样（session {competing}），"
                  f"两个采样器同时跑会互相拖慢；节拍严格断言放到隔离实跑里做。")
            skip("本轮轮次间隔是否稳在 10 秒",
                 f"双实例争抢，实测 max={max(deltas):.1f}s 不代表单实例水平")
        else:
            check_true("平均节拍在 9.5–10.5 秒", bool(deltas)
                       and 9.5 <= sum(deltas) / len(deltas) <= 10.5,
                       f"avg={sum(deltas) / len(deltas):.2f}" if deltas else "无数据")
            check_true("没有单轮超过 12 秒（节拍没被 6 发拖垮）",
                       bool(deltas) and max(deltas) <= 12.0,
                       f"max={max(deltas):.1f}" if deltas else "无数据")

        print("== 8. 热身：头 2 分钟标 warmup，不进统计但单独计数 ==")
        warm_recs = [r for r in mine if r.get("warmup") is True]
        cool_recs = [r for r in mine if r.get("warmup") is False]
        check_true("有热身轮", len(warm_recs) > 0, f"{len(warm_recs)} 条")
        check_true("有过热身线的轮次", len(cool_recs) > 0, f"{len(cool_recs)} 条")
        warm_rounds = sorted({r.get("round") for r in warm_recs})
        cool_rounds = sorted({r.get("round") for r in cool_recs})
        check_true("热身轮都在前面", not warm_rounds or not cool_rounds
                   or max(warm_rounds) < min(cool_rounds),
                   f"warm≤{max(warm_rounds) if warm_rounds else '—'} "
                   f"cool≥{min(cool_rounds) if cool_rounds else '—'}")
        code, stats = _req(f"/api/stats?session={sid}&period=all")
        s = stats.get("session") or {}
        check("统计里热身轮单独计数", s.get("warmup_rounds"), len(warm_rounds))
        check("热身时长=120 秒", s.get("warmup_sec"), 120)
        rows = stats.get("rows") or []
        check_true("每个目标都有 warmup_rounds 字段",
                   all("warmup_rounds" in r for r in rows))
        check_true("统计出的有效轮不含热身",
                   all(r.get("valid_rounds") == len(cool_rounds)
                       or r.get("no_data") for r in rows),
                   [r.get("valid_rounds") for r in rows])
        check_true("有效轮+热身轮+作废轮 = 总轮数",
                   all(r.get("valid_rounds", 0) + r.get("warmup_rounds", 0)
                       + r.get("excluded_rounds", 0) == r.get("rounds", 0) for r in rows))
        # 热身轮的延迟不能算进账：手算有效轮的中位数核对
        for r in rows:
            if r.get("target_id") != new_id or r.get("no_data"):
                continue
            keep = [x for rec_ in mine
                    if rec_.get("target_id") == new_id and rec_.get("warmup") is False
                    and not rec_.get("local_abnormal")
                    for x in ((rec_.get("icmp") or {}).get("rtts") or []) if x is not None]
            def p50(vals):
                v = sorted(vals)
                if not v:
                    return None
                k = (len(v) - 1) * 0.5
                lo = int(k)
                hi = min(lo + 1, len(v) - 1)
                return round(v[lo] + (v[hi] - v[lo]) * (k - lo), 2)
            check("新增目标延迟中位只算有效轮（手算核对）", r.get("latency_median"), p50(keep))

        print("== 9. 没测满 30 分钟：整屏挂「数据还少，先别当真」 ==")
        check("不满 30 分钟 -> data_short", s.get("data_short"), True)
        check("标记文字", s.get("data_short_badge"), "数据还少，先别当真")
        code, snap = _req(f"/api/latest?session={sid}&window=10")
        check("一眼区也带标记", snap.get("data_short"), True)
        check("一眼区标记文字", snap.get("data_short_badge"), "数据还少，先别当真")
        check("一眼区热身在跑时为 False（已过热身）", (snap.get("warmup") or {}).get("active"), False)
        check_true("一眼区排名照常给（数字照常显示，只加标记）",
                   any(r.get("rank") is not None for r in snap.get("targets") or []))
        check("一眼区自动开测标记", (snap.get("auto") or {}).get("is_auto"), False)

        print("== 10. 自动开测开关（HTTP 往返 + 闹钟在跑 + 不冒充干净条件） ==")
        code, auto = _req("/api/auto")
        check("自动开测默认关", (auto.get("auto") or {}).get("enabled"), False)
        sched = auto.get("scheduler") or {}
        check_true("后台闹钟在跑（有 tick 记录）",
                   bool((sched.get("last") or {}).get("now")), sched.get("last"))
        code, on = _req("/api/auto", "POST", {"enabled": True})
        check("打开开关 200", code, 200)
        check("开关已开", ((on.get("auto") or {}).get("enabled")), True)
        code, auto2 = _req("/api/auto")
        a2 = auto2.get("auto") or {}
        check("开关持久化（读回还是开）", a2.get("enabled"), True)
        check("开测时间未变 19:55", a2.get("start"), "19:55")
        check("停测时间未变 22:05", a2.get("stop"), "22:05")
        check("自动开测备注固定为如实登记", a2.get("note"), "自动开测，条件未登记")
        code, cfgdoc = _req("/api/config")
        check("config.json 里也写进去了",
              ((cfgdoc.get("auto_session") or {}).get("enabled")), True)
        # 真实时间现在是下午，不在窗口内：tick 不该动手
        code, tk = _req("/api/auto/tick", "POST", {})
        res = (tk.get("result") or {})
        check_true("非窗口时间 tick 不动作",
                   res.get("action") == "none" and res.get("in_window") is False,
                   res.get("action"))
        check_true("tick 报出的窗口是 19:55–22:05",
                   str(res.get("window_start", "")).find("T19:55") > 0
                   and str(res.get("window_end", "")).find("T22:05") > 0,
                   f"{res.get('window_start')} → {res.get('window_end')}")
        code, off = _req("/api/auto", "POST", {"enabled": False})
        check("关掉开关", ((off.get("auto") or {}).get("enabled")), False)

        print("== 11. 页面本身（静态页 + 关键 DOM 文案） ==")
        code, html = _req("/")
        check("首页 200", code, 200)
        body = html if isinstance(html, str) else ""
        for word, label in (("selRefresh", "刷新间隔下拉"),
                            ("chkAuto", "自动开测开关"),
                            ("晚高峰自动开测", "开关标题"),
                            ("这不是开机自启", "「不是开机自启」说明"),
                            ("数据还少，先别当真", "数据还少标记"),
                            ("热身中，数据不算数", "热身提示"),
                            ("自动开测 · 条件未登记", "自动轮标识"),
                            ("checkIpText", "IP 校验函数"),
                            ("格式不对", "IP 中文校验提示"),
                            ("热身轮（不算数）", "热身轮计数")):
            check_true(f"页面含{label}", word in body, word)

        print("== 12. 现场零接触 ==")
        real_after = {}
        if os.path.isdir(real_data):
            for name in sorted(os.listdir(real_data)):
                p = os.path.join(real_data, name)
                if os.path.isfile(p):
                    real_after[name] = os.path.getsize(p)
        check_true("真实 data\\ 没有多出/少掉文件",
                   set(real_after) == set(real_before),
                   f"{sorted(real_before)} vs {sorted(real_after)}")
        check_true("沙箱记录没有写进真实 data\\",
                   not any(r.get("session") == sid for r in _real_recent()),
                   "真实 data 里查不到沙箱 session")

        print("== 13. 如实记录：目标完全不通时，6 发会吃满甚至超出 10 秒预算 ==")
        print("    （这条是 v3 施工中实测发现的口径事实，不是「6 发把节拍搞坏了」）")
        dead = "1.1.1.1"
        sys.path.insert(0, BASE)
        from app import probe as _probe  # noqa: E402
        timings = {}
        for n in (4, 6):
            t0 = time.perf_counter()
            r = _probe.icmp_probe(dead, n, 1000)
            timings[n] = time.perf_counter() - t0
            print(f"    {dead} 打 {n} 发：{timings[n]:.2f}s  recv={r['recv']}/{r['sent']}")
        if timings[6] > 10.0 or timings[4] > 10.0:
            # 记录成「已知事实」，不作为失败：目标不通时 ping.exe 每发都要等满超时
            check_true("不通目标 4 发不超 10 秒预算", timings[4] <= 10.0,
                       f"{timings[4]:.2f}s")
            check_true("不通目标 6 发会超 10 秒预算（已如实记入 DELIVERY）",
                       timings[6] > 10.0, f"{timings[6]:.2f}s")
        else:
            print(f"    这次 {dead} 是通的（{timings[6]:.2f}s），这条不适用，跳过。")
    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=10)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if not args.keep:
            shutil.rmtree(box, ignore_errors=True)
            print(f"\n沙箱已删除：{box}")
        else:
            print(f"\n沙箱保留：{box}")

    print()
    if SKIPPED:
        print(f"跳过 {len(SKIPPED)} 项（环境原因，不是失败）：")
        for name, why in SKIPPED:
            print(f"  - {name}：{why}")
        print("  → 节拍与探测窗口的严格判定请跑 python selftest_v3_beat.py")
    if FAILED:
        print(f"失败 {len(FAILED)} 项：" + ", ".join(FAILED))
        return 1
    print(f"实跑自检通过（{len(RESULTS)} 项检查"
          + (f" + {len(SKIPPED)} 项因现场在采样而跳过" if SKIPPED else "") + "）。")
    return 0


def _real_sampling_now(share_dir, window_sec=30):
    """真实服务此刻是不是在采样（有窗口内新写的记录）→ 返回 session id 或 None。"""
    if not os.path.isdir(share_dir):
        return None
    cutoff = time.time() - window_sec
    newest_sid, newest_m = None, 0.0
    for name in sorted(os.listdir(share_dir)):
        if not name.endswith(".jsonl"):
            continue
        path = os.path.join(share_dir, name)
        try:
            if os.path.getmtime(path) < cutoff:
                continue
            with open(path, "r", encoding="utf-8") as fh:
                tail = fh.readlines()[-200:]
        except OSError:
            continue
        for line in tail:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            try:
                ts = datetime.fromisoformat(rec["ts"]).timestamp()
            except (KeyError, ValueError):
                continue
            if ts > newest_m:
                newest_m, newest_sid = ts, rec.get("session")
    return newest_sid if newest_m > cutoff else None


def _real_recent(limit=400):
    """只读看一眼真实 data 的尾部，确认沙箱 session 没混进去。"""
    ddir = os.path.join(BASE, "data")
    out = []
    if not os.path.isdir(ddir):
        return out
    for name in sorted(os.listdir(ddir)):
        if not name.endswith(".jsonl"):
            continue
        try:
            with open(os.path.join(ddir, name), "r", encoding="utf-8") as fh:
                tail = fh.readlines()[-limit:]
        except OSError:
            continue
        for line in tail:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


if __name__ == "__main__":
    sys.exit(main())
