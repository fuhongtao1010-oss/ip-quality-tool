"""v2 一眼区接口自检（不联网，直接调用 metrics/store）。"""
import json
import os
import sys
import time

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
from app import metrics, store  # noqa: E402

FAILED = []


def check(name, got, want):
    ok = got == want
    print(("  OK   " if ok else "  FAIL ") + f"{name}: got={got!r} want={want!r}")
    if not ok:
        FAILED.append(name)


def main():
    cfg = store.load_config()

    print("== 1. 抖动词阈值（只描述抖动，不做综合评级） ==")
    check("0 -> 稳", metrics.jitter_word(0.0), "稳")
    check("4.99 -> 稳", metrics.jitter_word(4.99), "稳")
    check("5.0 -> 有点抖", metrics.jitter_word(5.0), "有点抖")
    check("15.0 -> 有点抖", metrics.jitter_word(15.0), "有点抖")
    check("15.01 -> 抖得厉害", metrics.jitter_word(15.01), "抖得厉害")
    check("None -> None", metrics.jitter_word(None), None)

    print("== 2. 真实 session 的最新快照 ==")
    sessions = store.load_sessions()
    sid = sessions[-1]["id"]
    t0 = time.perf_counter()
    snap = metrics.latest_snapshot(sid, cfg, 10, store.load_targets().get("targets", []))
    cost = (time.perf_counter() - t0) * 1000
    print(f"  session={sid} round={snap['round']} ts={snap['round_ts']} "
          f"period={snap['period']} targets={len(snap['targets'])} 耗时={cost:.0f}ms")
    want_n = len(store.load_targets().get("targets", []))
    check("目标数", len(snap["targets"]), want_n)
    check("有轮次号", snap["round"] is not None, True)
    states = sorted({r["state"] for r in snap["targets"]})
    print("  states =", states)
    check("state 合法", all(s in ("ok", "loss", "down", "nodata") for s in states), True)
    for r in snap["targets"]:
        ok_shape = (
            isinstance(r["latency_ms"], (int, float)) or r["latency_ms"] is None
        ) and r["jitter_word"] in (None, "稳", "有点抖", "抖得厉害")
        if not ok_shape:
            check("字段形状 " + r["name"], r, "合法")
            break
    else:
        check("字段形状", True, True)

    print("== 3. 边界：window 收敛 / 不存在的 session / 空 session ==")
    snap1 = metrics.latest_snapshot(sid, cfg, 1, [])
    check("window=1 生效", snap1["window"], 1)
    empty = metrics.latest_snapshot("NOPE-000000", cfg, 10, store.load_targets()["targets"])
    check("未知 session 不炸（条数=预置条数）", len(empty["targets"]),
          len(store.load_targets()["targets"]))
    check("未知 session 全部无数据", {r["state"] for r in empty["targets"]}, {"nodata"})
    check("未知 session round 为空", empty["round"], None)

    print("== 4. 大字延迟口径 = 该轮 ICMP 均值（与账本同一函数） ==")
    recs = [{"ts": "2026-12-05T20:00:00+08:00", "round": 1, "period": "evening",
             "target_id": "x", "ok": True, "local_abnormal": False,
             "icmp": {"sent": 4, "recv": 4, "rtts": [10.0, 20.0, 30.0, 40.0],
                      "loss_pct": 0.0, "ok": True}, "tcp": None}]
    mt = metrics.compute_target(recs, 10.0, store.parse_ts(recs[0]))
    check("均值 25.0", mt["latency_mean"], 25.0)
    check("平均 = 样本和/样本数", round((10 + 20 + 30 + 40) / 4, 2), 25.0)

    print("== 5. 排序规则：丢包 → 抖动 → 延迟中位，基准不参赛 ==")

    def t(name, loss, jit, med, role="candidate"):
        return {"name": name, "role": role, "has_data": True,
                "recent_loss_pct": loss, "recent_jitter_ms": jit,
                "recent_latency_median": med}

    # 丢包差异远大于 0.5 → 直接按丢包排，不看抖动/延迟
    rows = [t("A", 3.0, 0.5, 100.0), t("B", 1.0, 20.0, 300.0)]
    ranked = metrics.rank_targets(rows)
    check("丢包低者第一", ranked[0]["name"], "B")
    check("第一名标记", ranked[0]["is_first"], True)
    check("第二名无标记", ranked[1]["is_first"], False)

    # 丢包相差 < 0.5 → 比抖动
    rows = [t("A", 1.0, 9.0, 100.0), t("B", 1.2, 2.0, 300.0)]
    ranked = metrics.rank_targets(rows)
    check("丢包接近时抖得低的胜", ranked[0]["name"], "B")

    # 丢包接近且抖动相同 → 比延迟中位
    rows = [t("A", 1.0, 2.0, 300.0), t("B", 1.2, 2.0, 100.0)]
    ranked = metrics.rank_targets(rows)
    check("再分不出比延迟中位", ranked[0]["name"], "B")

    # 基准不参加排序、排最后、有注明
    rows = [t("基准", 0.0, 0.0, 1.0, role="benchmark"), t("A", 0.0, 1.0, 200.0),
            t("B", 2.0, 1.0, 200.0)]
    ranked = metrics.rank_targets(rows)
    check("基准排最后", ranked[-1]["name"], "基准")
    check("基准不拿第一名", ranked[-1]["is_first"], False)
    check("基准无排名", ranked[-1]["rank"], None)
    check("基准注明不参评", ranked[-1]["not_ranked_note"], "标尺，不参评")
    check("基准无结论", ranked[-1]["verdict"], None)
    check("非基准第一名是 A", ranked[0]["name"], "A")

    print("== 6. 一句话结论（只说最突出的那一项） ==")
    # 丢包 >=5 → 丢包太多
    r = metrics.rank_targets([t("A", 6.0, 1.0, 100.0)])[0]
    check("丢包6% -> 丢包太多", r["verdict"], "丢包太多")
    # 丢包 5.0 边界
    r = metrics.rank_targets([t("A", 5.0, 1.0, 100.0)])[0]
    check("丢包5.0% -> 丢包太多", r["verdict"], "丢包太多")
    # 丢包 2–5，且本组延迟最低 → 快，但丢包偏高
    rows = [t("A", 3.0, 1.0, 50.0), t("B", 0.0, 1.0, 200.0)]
    ranked = metrics.rank_targets(rows)
    a = [x for x in ranked if x["name"] == "A"][0]
    check("丢包3%且最快 -> 快，但丢包偏高", a["verdict"], "快，但丢包偏高")
    # 丢包 2–5，不是最快 → 丢包偏高
    rows = [t("A", 3.0, 1.0, 50.0), t("B", 2.5, 1.0, 200.0), t("C", 0.0, 1.0, 300.0)]
    ranked = metrics.rank_targets(rows)
    b = [x for x in ranked if x["name"] == "B"][0]
    check("丢包2.5%非最快 -> 丢包偏高", b["verdict"], "丢包偏高")
    # 其余 → 稳（非最快）
    rows = [t("A", 0.0, 2.0, 100.0), t("B", 0.0, 3.0, 200.0)]
    ranked = metrics.rank_targets(rows)
    b = [x for x in ranked if x["name"] == "B"][0]
    check("其余 -> 稳", b["verdict"], "稳")
    # 其余且本组延迟最低 → 又快又稳
    rows = [t("A", 0.0, 2.0, 100.0), t("B", 0.0, 1.0, 300.0)]
    ranked = metrics.rank_targets(rows)
    a = [x for x in ranked if x["name"] == "A"][0]
    check("其余且最快 -> 又快又稳", a["verdict"], "又快又稳")
    # 抖动 > 15 → 抖得厉害
    r = metrics.rank_targets([t("A", 0.0, 20.0, 200.0)])[0]
    check("抖动20ms -> 抖得厉害", r["verdict"], "抖得厉害")
    r = metrics.rank_targets([t("A", 0.0, 16.0, 50.0)])[0]
    check("抖动16ms即使最快 -> 抖得厉害", r["verdict"], "抖得厉害")
    # 无数据不参赛、无结论
    r = metrics.rank_targets([{"name": "X", "role": "candidate", "has_data": False,
                               "recent_loss_pct": None, "recent_jitter_ms": None,
                               "recent_latency_median": None}])[0]
    check("无数据不排名", r["rank"], None)
    check("无数据无结论", r["verdict"], None)

    print("== 7. 真实快照里的排序与结论 ==")
    snap = metrics.latest_snapshot(sid, cfg, 10, store.load_targets().get("targets", []))
    bench = [r for r in snap["targets"] if r["role"] == "benchmark"]
    check("恰好一条基准", len(bench), 1)
    check("基准无结论", bench[0]["verdict"], None)
    check("基准注明", bench[0]["not_ranked_note"], "标尺，不参评")
    check("基准排最后", snap["targets"][-1]["role"], "benchmark")
    ranks = [r["rank"] for r in snap["targets"] if r["rank"] is not None]
    check("排名从1连续", ranks, list(range(1, len(ranks) + 1)))
    check("只有一个第一名",
          sum(1 for r in snap["targets"] if r["is_first"]), 1)
    check("规则随接口下发",
          snap["rank_rule"]["loss_tie_pct"], 0.5)
    for r in snap["targets"]:
        if r["rank"] is not None and not r["verdict"]:
            check("有排名必有结论 " + r["name"], r["verdict"], "非空")
            break
    else:
        check("有排名必有结论", True, True)

    print()
    if FAILED:
        print("失败项：" + ", ".join(FAILED))
        return 1
    print("全部通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
