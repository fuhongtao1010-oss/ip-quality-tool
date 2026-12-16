"""自检脚本：不联网，用合成数据验证统计口径（抖动的定义、最长中断、作废轮、过关线）。

用法：python selftest.py
"""
import json
import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)

from app import metrics, store  # noqa: E402

FAILED = []


def check(name, got, want, tol=0.01):
    ok = (got == want) if not isinstance(want, float) else (
        got is not None and abs(got - want) <= tol)
    print(("  OK   " if ok else "  FAIL ") + f"{name}: got={got!r} want={want!r}")
    if not ok:
        FAILED.append(name)


def rec(ts, rtts, ok=None, abnormal=False, tcp=None, target="t1"):
    icmp = {"sent": len(rtts), "recv": sum(1 for x in rtts if x is not None),
            "rtts": rtts, "loss_pct": round(sum(1 for x in rtts if x is None) / len(rtts) * 100, 2),
            "ok": any(x is not None for x in rtts)}
    return {
        "ts": ts, "target_id": target, "icmp": icmp, "tcp": tcp,
        "ok": icmp["ok"] if ok is None else ok,
        "local_abnormal": abnormal,
        "period": "evening",
    }


def main():
    print("== 1. 分位数 ==")
    vals = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    check("P50", metrics.percentile(vals, 50), 5.5)
    check("P95", metrics.percentile(vals, 95), 9.55)
    check("单值", metrics.percentile([7], 95), 7.0)
    check("空", metrics.percentile([], 95), None)

    print("== 2. 抖动 = 同轮相邻样本差的平均绝对值 ==")
    # rtts 10,20,15 -> |20-10|=10, |15-20|=5 -> (10+5)/2 = 7.5
    check("jitter", metrics.jitter_of_round({"rtts": [10.0, 20.0, 15.0]}), 7.5)
    # 丢包位置跳过：10,None,20 -> 只剩 10,20 -> 10
    check("jitter 含丢包", metrics.jitter_of_round({"rtts": [10.0, None, 20.0]}), 10.0)
    check("jitter 单样本", metrics.jitter_of_round({"rtts": [10.0]}), None)

    print("== 3. 最长连续中断 + 作废轮剔除 + 可用率 ==")
    recs = [
        rec("2026-12-05T20:00:00+08:00", [100, 100, 100, 100], ok=True),
        rec("2026-12-05T20:00:10+08:00", [None] * 4, ok=False),   # 断
        rec("2026-12-05T20:00:20+08:00", [None] * 4, ok=False),   # 断
        rec("2026-12-05T20:00:30+08:00", [None] * 4, ok=False),   # 断
        rec("2026-12-05T20:00:40+08:00", [120, 120, 120, None], ok=True),
        rec("2026-12-05T20:00:50+08:00", [None] * 4, ok=False, abnormal=True),  # 作废
        rec("2026-12-05T20:01:00+08:00", [130, 130, 130, 130], ok=True),
    ]
    cfg = store.load_config()
    st = metrics.compute_target(recs, 10.0, store.parse_ts(recs[-1]))
    check("总轮数", st["rounds"], 7)
    check("有效轮", st["valid_rounds"], 6)
    check("作废轮", st["excluded_rounds"], 1)
    check("通轮", st["ok_rounds"], 3)
    check("可用率", st["availability_pct"], 50.0)
    check("丢包(发24收11)", st["loss_pct"], 54.17)
    check("最长中断秒", st["max_outage_sec"], 30.0)

    print("== 4. 未恢复的中断算到窗口末 ==")
    recs2 = [rec("2026-12-05T20:00:00+08:00", [50] * 4),
             rec("2026-12-05T20:00:10+08:00", [None] * 4, ok=False)]
    st2 = metrics.compute_target(recs2, 10.0, store.parse_ts({"ts": "2026-12-05T20:00:50+08:00"}))
    check("未恢复中断", st2["max_outage_sec"], 40.0)

    print("== 5. 时段归属 ==")
    def per(s):
        return store.period_of(datetime.fromisoformat(s) if isinstance(s, str) else s, cfg)
    from datetime import datetime
    check("10:00 -> day", per(datetime.fromisoformat("2026-12-05T10:00:00+08:00")), "day")
    check("19:59 -> day", per(datetime.fromisoformat("2026-12-05T19:59:00+08:00")), "day")
    check("20:00 -> evening", per(datetime.fromisoformat("2026-12-05T20:00:00+08:00")), "evening")
    check("21:59 -> evening", per(datetime.fromisoformat("2026-12-05T21:59:00+08:00")), "evening")
    check("22:00 -> night", per(datetime.fromisoformat("2026-12-05T22:00:00+08:00")), "night")
    check("03:00 -> night", per(datetime.fromisoformat("2026-12-05T03:00:00+08:00")), "night")

    print("== 6. 过关线（晚高峰丢包 ≤5% 绿 / 超线红 / 非晚高峰不判） ==")
    gate = cfg["gate"]

    def gate_of(loss):
        return "green" if loss <= gate["loss_pct_max"] else "red"
    check("0% 绿", gate_of(0.0), "green")
    check("5.0% 绿", gate_of(5.0), "green")
    check("5.01% 红", gate_of(5.01), "red")

    print("== 7. TCP 与 ICMP 分开算，任一通即通 ==")
    tcp = {"tries": 3, "ok_count": 0, "rtts": [None, None, None], "fail_pct": 100.0, "ok": False}
    r = rec("2026-12-05T20:00:00+08:00", [300, 300, 300, 300], ok=True, tcp=tcp)
    st3 = metrics.compute_target([r], 10.0, store.parse_ts({"ts": r["ts"]}))
    check("ICMP 通即算通(可用率)", st3["availability_pct"], 100.0)
    check("TCP 失败率单列", st3["tcp_fail_pct"], 100.0)
    check("TCP 中位数为空", st3["tcp_median"], None)
    check("ICMP 中位数不受 TCP 影响", st3["latency_median"], 300.0)

    print()
    if FAILED:
        print("失败项：" + ", ".join(FAILED))
        return 1
    print("全部通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
