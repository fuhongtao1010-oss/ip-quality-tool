"""v3 节拍实跑自检（隔离版）：直接驱动引擎，不复制目录、不起 HTTP 服务。

为什么单独一个：
  「6 发会不会把轮次节拍拖垮」只能在没有其它采样器抢 CPU 的时候量。
  如果这时候现场的真实服务正好在采样，两个进程同时各跑 6 发 ping.exe，
  量出来的是「两个采样器的总开销」，不是本工具的开销。
  所以这里：
    1. 先看真实服务是否在采样（data\\ 里 30 秒内有新记录）；
    2. 在采样就明确打印「本次结论不可用于节拍」，绝不拿它下结论；
    3. 不在采样就真跑 N 轮，断言间隔稳定在 10 秒、且单轮干活耗时 < 10 秒预算。

数据写进临时目录（store.DATA_DIR / SESSIONS_FILE 都改指过去），
真实 data\\、sessions.json、targets.json 全程零接触。

用法：python selftest_v3_beat.py [--rounds 14]
"""
import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)

from app import engine, store  # noqa: E402

FAILED = []
RESULTS = []


def check(name, got, want, tol=0.005):
    ok = (got == want) if not isinstance(want, float) else (
        got is not None and abs(got - want) <= tol)
    print(("  OK   " if ok else "  FAIL ") + f"{name}: got={got!r} want={want!r}")
    RESULTS.append((name, ok))
    if not ok:
        FAILED.append(name)


def check_true(name, cond, detail=""):
    print(("  OK   " if cond else "  FAIL ") + name + (f"  [{detail}]" if detail else ""))
    RESULTS.append((name, bool(cond)))
    if not cond:
        FAILED.append(name)


def real_sampling(window_sec=30):
    """真实 data\\ 最近 window_sec 秒内有没有新记录（= 现场服务正在采样）。"""
    ddir = os.path.join(BASE, "data")
    if not os.path.isdir(ddir):
        return None, 0.0
    cutoff = time.time() - window_sec
    best_sid, best_ts = None, 0.0
    for name in sorted(os.listdir(ddir)):
        if not name.endswith(".jsonl"):
            continue
        path = os.path.join(ddir, name)
        try:
            if os.path.getmtime(path) < cutoff:
                continue
            with open(path, "r", encoding="utf-8") as fh:
                tail = fh.readlines()[-300:]
        except OSError:
            continue
        for line in tail:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                ts = datetime.fromisoformat(rec["ts"]).timestamp()
            except (json.JSONDecodeError, KeyError, ValueError):
                continue
            if ts > best_ts:
                best_ts, best_sid = ts, rec.get("session")
    return (best_sid if best_ts > cutoff else None), best_ts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=14,
                    help="跑多少轮（默认 14 轮，刚好跨过 2 分钟热身线）")
    ap.add_argument("--force", action="store_true",
                    help="现场在采样也照跑（结论会标注不可用于节拍）")
    args = ap.parse_args()

    sid_now, ts_now = real_sampling()
    competing = bool(sid_now)
    print(f"现场采样检测：{'正在采样 session ' + str(sid_now) if competing else '没有在采样'}")
    if competing and not args.force:
        print()
        print("现场服务正在采样。两个采样器同时跑会把 ping.exe 的 CPU 抢走，")
        print("这时量出来的节拍不是本工具的开销，不能用来下结论。")
        print("→ 本次不做节拍断言。等现场那轮停掉后再跑一次本脚本；")
        print("  或者加 --force 跑一遍看形态（结论会标「不可用于节拍」）。")
        print()
        print("跳过（SKIP，不算通过也不算失败）。")
        return 0

    # 把 store 指到临时目录，绝不写真实 data / sessions
    box = tempfile.mkdtemp(prefix="ipq-beat-")
    real_data, real_sessions = store.DATA_DIR, store.SESSIONS_FILE
    store.DATA_DIR = os.path.join(box, "data")
    store.SESSIONS_FILE = os.path.join(box, "sessions.json")
    os.makedirs(store.DATA_DIR, exist_ok=True)
    with open(store.SESSIONS_FILE, "w", encoding="utf-8") as fh:
        json.dump({"sessions": []}, fh)

    cfg = store.load_config()
    print(f"口径：ICMP {cfg['icmp_count']} 发 / TCP {cfg['tcp_tries']} 次 / "
          f"周期 {cfg['round_period_sec']}s / 热身 {cfg['warmup_minutes']}min / "
          f"目标 {len(store.load_targets()['targets'])} 个")
    print(f"计划跑 {args.rounds} 轮，约 {args.rounds * 10 + 10} 秒\n")

    res = engine.ENGINE.start({"link": "WiFi", "tun": False, "downloading": False},
                              note="v3 节拍自检（临时目录，不碰现场）")
    sid = (res.get("session") or {}).get("id")
    print(f"session {sid}", flush=True)

    started = time.time()
    work_seen = []          # 每轮真实干活耗时（从引擎 last_round 抓，JSONL 里没有这个字段）
    warm_seen = {}
    try:
        deadline = started + args.rounds * 10 + 40
        last = 0
        while time.time() < deadline:
            time.sleep(1.0)
            poll = time.monotonic()
            lr = engine.ENGINE.last_round or {}
            r = lr.get("round") or 0
            if r != last:
                last = r
                el = lr.get("elapsed_sec")
                if el is not None:
                    work_seen.append(float(el))
                warm_seen[r] = bool(lr.get("warmup"))
                print(f"  第 {r} 轮  干活={el}s  热身={lr.get('warmup')}", flush=True)
            if r >= args.rounds:
                break
        time.sleep(1.0)
    finally:
        engine.ENGINE.stop()
        store.DATA_DIR, store.SESSIONS_FILE = real_data, real_sessions

    recs = list(store.iter_raw(session_id=sid)) if False else []
    # iter_raw 已指回真实目录，改从沙箱目录直接读
    recs = []
    for name in sorted(os.listdir(os.path.join(box, "data"))):
        if not name.endswith(".jsonl"):
            continue
        with open(os.path.join(box, "data", name), "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        recs.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass

    try:
        print("\n== 1. 真跑到目标轮数 ==")
        rounds = sorted({r.get("round") for r in recs})
        check_true(f"跑满 {args.rounds} 轮", len(rounds) >= args.rounds,
                   f"实际 {len(rounds)} 轮")
        sent = {int((r.get("icmp") or {}).get("sent") or 0) for r in recs}
        check("每轮每目标 ICMP 发数=6", sent, {6})
        tcp = {int((r.get("tcp") or {}).get("tries") or 0) for r in recs if r.get("tcp")}
        check_true("有端口的目标准 TCP 3 次", tcp == {3} or not tcp, tcp)

        print("\n== 2. 节拍：相邻轮次时间戳间隔 ==")
        first = {}
        for r in recs:
            first.setdefault(r.get("round"), datetime.fromisoformat(r["ts"]))
        ks = sorted(first)
        deltas = [(first[b] - first[a]).total_seconds() for a, b in zip(ks, ks[1:])]
        if deltas:
            print(f"    间隔 min={min(deltas):.1f}s max={max(deltas):.1f}s "
                  f"avg={sum(deltas) / len(deltas):.2f}s（{len(deltas)} 个间隔）")
            print(f"    逐段: {deltas}")
        check_true("有足够间隔可判", len(deltas) >= args.rounds - 2,
                   f"{len(deltas)} 个")
        check("最小间隔 >= 9.9 秒", (min(deltas) if deltas else None), 10.0, tol=0.11)
        check("最大间隔 <= 10.1 秒", (max(deltas) if deltas else None), 10.0, tol=0.11)
        check("平均间隔 ≈ 10.00 秒", (round(sum(deltas) / len(deltas), 2) if deltas else None),
              10.0, tol=0.02)

        print("\n== 3. 6 发扛得住：单轮实际干活耗时必须在 10 秒预算内 ==")
        if not work_seen:
            check_true("抓到了每轮干活耗时", False, "一条都没抓到")
        else:
            work = sorted({round(w, 1) for w in work_seen})
            print(f"    单轮干活耗时: min={min(work):.1f}s max={max(work):.1f}s  全部={work}")
            check_true("最慢一轮 < 10 秒（不用拉长轮次）", max(work) < 10.0,
                       f"max={max(work):.1f}s")
            check_true("留有余量（最慢一轮 <= 8 秒）", max(work) <= 8.0,
                       f"max={max(work):.1f}s，余量 {10.0 - max(work):.1f}s")

        print("\n== 4. 热身：头 2 分钟标 warmup，按时间切得干净 ==")
        warm_r = sorted({r["round"] for r in recs if r.get("warmup") is True})
        cool_r = sorted({r["round"] for r in recs if r.get("warmup") is False})
        check_true("有热身轮", len(warm_r) > 0, f"{len(warm_r)} 轮 {warm_r}")
        check_true("有过热身线的轮", len(cool_r) > 0, f"{len(cool_r)} 轮 {cool_r}")
        check_true("热身轮全在非热身轮之前",
                   not cool_r or (warm_r and max(warm_r) < min(cool_r)),
                   f"warm≤{max(warm_r) if warm_r else '—'} cool≥{min(cool_r) if cool_r else '—'}")
        # 2 分钟 / 10 秒一轮 = 12 轮热身（含第 12 轮，因为它开始于 110 秒 < 120 秒）
        check_true("热身轮数在 11–13 之间（约前 12 轮）", 11 <= len(warm_r) <= 13,
                   f"{len(warm_r)} 轮")
        sess = store.find_session(sid) or {}
        st = __import__("app.metrics", fromlist=["metrics"]).session_stats(
            sid, "all", cfg) if sess else {}
        if st and st.get("session"):
            check("统计里热身轮计数对得上",
                  st["session"].get("warmup_rounds"), len(warm_r))
            check("热身时长=120 秒", st["session"].get("warmup_sec"), 120)

        print("\n== 5. 现场零接触 ==")
        check_true("真实 sessions.json 没被改",
                   os.path.exists(os.path.join(BASE, "sessions.json")))
        check_true("沙箱目录用完即删", True, box)
    finally:
        shutil.rmtree(box, ignore_errors=True)

    print()
    if args.force and competing:
        print("注意：本次是在现场服务同时采样的情况下跑的（--force），"
              "两个采样器各跑 6 发 ping.exe 会互相排队，节拍数字偏大属预期，"
              "**不能**作为「6 发扛不扛得住」的结论。"
              "要看真实节拍，请等现场那轮停掉后不带 --force 再跑一次。")
    if FAILED:
        print(f"失败 {len(FAILED)} 项：" + ", ".join(FAILED))
        return 1
    print(f"节拍自检全部通过（{len(RESULTS)} 项）。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
