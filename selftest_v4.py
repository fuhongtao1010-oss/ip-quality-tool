"""v4 升级自检（不联网，沙箱隔离）：
1. TCP 失败原因分类（timeout/rst/refused/unreachable/local_err/other）
2. tcp_probe 失败明细 fail_breakdown 与 sample_errors（上限 3 条）
3. 尾延迟 P99（latency_p99 / p99_ms）
4. 单轮最大连续丢包 max_consecutive_loss 与突发连丢轮占比 burst_loss_rounds_pct
5. 聚合统计 tcp_fail_breakdown / 百分比 / top_fail_reason / tcp_fail_summary
6. 向后兼容旧 JSONL（无 fail_breakdown 时默认计入 other）与真历史 session 只读校验

用法：python selftest_v4.py
"""
import errno
import os
import socket
import sys
from unittest import mock

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)

from app import metrics, probe, store  # noqa: E402

FAILED = []


def check(name, got, want, tol=0.01):
    ok = (got == want) if not isinstance(want, float) else (
        got is not None and abs(got - want) <= tol)
    print(("  OK   " if ok else "  FAIL ") + f"{name}: got={got!r} want={want!r}")
    if not ok:
        FAILED.append(name)


def make_win_err(winerr_code, msg="mock winerr"):
    exc = OSError(errno.EIO, msg)
    exc.winerror = winerr_code
    return exc


def rec(ts, rtts, tcp=None, abnormal=False, warm=False, target="t1"):
    recv = sum(1 for x in rtts if x is not None)
    icmp = {
        "sent": len(rtts),
        "recv": recv,
        "rtts": rtts,
        "loss_pct": round((len(rtts) - recv) / len(rtts) * 100.0, 2) if rtts else 100.0,
        "ok": recv > 0,
    }
    ok = icmp["ok"] or bool(tcp and tcp.get("ok"))
    return {
        "ts": ts,
        "target_id": target,
        "icmp": icmp,
        "tcp": tcp,
        "ok": ok,
        "local_abnormal": abnormal,
        "warmup": warm,
        "period": "evening",
    }


def main():
    print("== 1. TCP 错误分类器 classify_tcp_error ==")
    check("TimeoutError -> timeout", probe.classify_tcp_error(TimeoutError("timed out")), "timeout")
    check("socket.timeout -> timeout", probe.classify_tcp_error(socket.timeout("timed out")), "timeout")
    check("WSAETIMEDOUT(10060) -> timeout", probe.classify_tcp_error(make_win_err(10060)), "timeout")
    check("ConnectionResetError -> rst", probe.classify_tcp_error(ConnectionResetError()), "rst")
    check("WSAECONNRESET(10054) -> rst", probe.classify_tcp_error(make_win_err(10054)), "rst")
    check("ConnectionRefusedError -> refused", probe.classify_tcp_error(ConnectionRefusedError()), "refused")
    check("WSAECONNREFUSED(10061) -> refused", probe.classify_tcp_error(make_win_err(10061)), "refused")
    check("ENETUNREACH -> unreachable", probe.classify_tcp_error(OSError(errno.ENETUNREACH, "net")), "unreachable")
    check("WSAEHOSTUNREACH(10065) -> unreachable", probe.classify_tcp_error(make_win_err(10065)), "unreachable")
    check("EMFILE -> local_err", probe.classify_tcp_error(OSError(errno.EMFILE, "too many open files")), "local_err")
    check("WSAENOBUFS(10055) -> local_err", probe.classify_tcp_error(make_win_err(10055)), "local_err")
    check("PermissionError -> local_err", probe.classify_tcp_error(PermissionError("blocked")), "local_err")
    check("RuntimeError -> other", probe.classify_tcp_error(RuntimeError("weird")), "other")

    print("== 2. tcp_probe 输出 fail_breakdown 与 sample_errors（最多3条） ==")
    errs = [
        TimeoutError("t1"),
        ConnectionResetError("r1"),
        ConnectionRefusedError("ref1"),
        OSError(errno.EMFILE, "fd"),
    ]
    it = iter(errs)

    def fake_conn(*args, **kwargs):
        raise next(it)

    with mock.patch("socket.create_connection", side_effect=fake_conn):
        tp = probe.tcp_probe("1.2.3.4", 443, tries=4, timeout_ms=200)
    check("tries=4", tp["tries"], 4)
    check("ok_count=0", tp["ok_count"], 0)
    check("fail_breakdown timeout=1", tp["fail_breakdown"]["timeout"], 1)
    check("fail_breakdown rst=1", tp["fail_breakdown"]["rst"], 1)
    check("fail_breakdown refused=1", tp["fail_breakdown"]["refused"], 1)
    check("fail_breakdown local_err=1", tp["fail_breakdown"]["local_err"], 1)
    check("fail_breakdown unreachable=0", tp["fail_breakdown"]["unreachable"], 0)
    check("fail_breakdown other=0", tp["fail_breakdown"]["other"], 0)
    check("sample_errors 上限 3 条", len(tp["sample_errors"]), 3)

    print("== 3. P99 延迟与单轮最大连续丢包 / 突发连丢占比 ==")
    check("连丢 [10,None,None,12,None,11] -> 2",
          metrics.max_consecutive_loss_of_round({"rtts": [10.0, None, None, 12.0, None, 11.0]}), 2)
    check("偶发非连续 [None,10,None,11,None,12] -> 1",
          metrics.max_consecutive_loss_of_round({"rtts": [None, 10.0, None, 11.0, None, 12.0]}), 1)
    check("全通 -> 0",
          metrics.max_consecutive_loss_of_round({"rtts": [10.0] * 6}), 0)

    # 构造 4 轮：第 1 轮偶发 1 丢，第 2 轮突发 3 连丢，第 3/4 轮全通
    recs = [
        rec("2026-12-07T20:00:00+08:00", [10.0, None, 20.0, 30.0, 40.0, 50.0]),
        rec("2026-12-07T20:00:10+08:00", [60.0, None, None, None, 70.0, 80.0]),
        rec("2026-12-07T20:00:20+08:00", [90.0, 100.0, 110.0, 120.0, 130.0, 140.0]),
        rec("2026-12-07T20:00:30+08:00", [150.0, 160.0, 170.0, 180.0, 190.0, 200.0]),
    ]
    st = metrics.compute_target(recs, 10.0, store.parse_ts(recs[-1]))
    want_p99 = metrics.percentile([10.0 * i for i in range(1, 21)], 99)
    check("latency_p99 与 percentile(99) 一致", st["latency_p99"], want_p99)
    check("p99_ms 同步存在", st["p99_ms"], want_p99)
    check("max_consecutive_loss=3", st["max_consecutive_loss"], 3)
    check("burst_loss_rounds=1", st["burst_loss_rounds"], 1)
    check("burst_loss_rounds_pct=25.0", st["burst_loss_rounds_pct"], 25.0)

    print("== 4. TCP 失败原因聚合 + 旧 JSONL 兼容（缺 fail_breakdown 归入 other） ==")
    r_new_1 = rec("2026-12-07T20:00:00+08:00", [100.0] * 6, tcp={
        "tries": 3, "ok_count": 0, "rtts": [None, None, None], "fail_pct": 100.0, "ok": False,
        "fail_breakdown": {"timeout": 2, "rst": 1, "refused": 0, "unreachable": 0, "local_err": 0, "other": 0},
        "sample_errors": ["timeout:TimeoutError(t1)", "rst:ConnectionResetError(r1)"],
    })
    # 旧格式记录：没有 fail_breakdown，tries=3, ok_count=1 -> 2 次失败归入 other
    r_old_2 = rec("2026-12-07T20:00:10+08:00", [100.0] * 6, tcp={
        "tries": 3, "ok_count": 1, "rtts": [200.0, None, None], "fail_pct": 66.67, "ok": True,
    })
    st_tcp = metrics.compute_target([r_new_1, r_old_2], 10.0, store.parse_ts(r_old_2))
    check("tcp_tries=6", st_tcp["tcp_tries"], 6)
    check("tcp_fails=5", st_tcp["tcp_fails"], 5)
    check("timeout=2", st_tcp["tcp_fail_breakdown"]["timeout"], 2)
    check("other=2 (旧数据兼容)", st_tcp["tcp_fail_breakdown"]["other"], 2)
    check("rst=1", st_tcp["tcp_fail_breakdown"]["rst"], 1)
    check("timeout 占比 40.0%", st_tcp["tcp_fail_pct_breakdown"]["timeout"], 40.0)
    check("top_fail_reason=timeout", st_tcp["top_fail_reason"], "timeout")
    check("tcp_fail_summary 包含 超时 40%", "超时 40%" in st_tcp["tcp_fail_summary"], True)

    print("== 5. 无端口目标（ICMP only）不受污染 ==")
    st_icmp = metrics.compute_target([rec("2026-12-07T20:00:00+08:00", [10.0] * 6)], 10.0, store.parse_ts({"ts": "2026-12-07T20:00:00+08:00"}))
    check("tcp_fail_breakdown=None", st_icmp["tcp_fail_breakdown"], None)
    check("top_fail_reason=None", st_icmp["top_fail_reason"], None)
    check("tcp_fail_summary=None", st_icmp["tcp_fail_summary"], None)

    print("== 6. 历史真实 session 20261207-082528 只读兼容验证 ==")
    cfg = store.load_config()
    if store.find_session("20261207-082528"):
        hs = metrics.session_stats("20261207-082528", "all", cfg)
        check("session_stats 无 error", "error" in hs, False)
        check("rows 非空", len(hs.get("rows") or []) > 0, True)
        first_row = hs["rows"][0]
        check("row 含 latency_p99", "latency_p99" in first_row, True)
        check("row 含 max_consecutive_loss", "max_consecutive_loss" in first_row, True)
        check("row 含 burst_loss_rounds_pct", "burst_loss_rounds_pct" in first_row, True)

    print()
    if FAILED:
        print("失败项：" + ", ".join(FAILED))
        return 1
    print("全部通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
