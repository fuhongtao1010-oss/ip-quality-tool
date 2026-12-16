"""ICMP / TCP 探测层（Python 3 标准库 only）。

- ICMP: 调用系统 ping.exe（Windows 自带，无需管理员权限）
- TCP : socket.create_connection 测三次握手耗时
两个通道各自独立，任一通即视为该轮该目标「通」。
"""
from __future__ import annotations

import errno
import os
import re
import socket
import subprocess
import time

TCP_FAIL_REASONS = ("timeout", "rst", "refused", "unreachable", "local_err", "other")
_TIMEOUT_ERRNOS = {x for x in (getattr(errno, "ETIMEDOUT", None), 10060) if x is not None}
_RST_ERRNOS = {x for x in (getattr(errno, "ECONNRESET", None), 10054) if x is not None}
_REFUSED_ERRNOS = {x for x in (getattr(errno, "ECONNREFUSED", None), 10061) if x is not None}
_UNREACH_ERRNOS = {
    x for x in (
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "EHOSTUNREACH", None),
        10051, 10065,
    ) if x is not None
}
_LOCAL_ERRNOS = {
    x for x in (
        getattr(errno, "EMFILE", None),
        getattr(errno, "ENFILE", None),
        getattr(errno, "ENOBUFS", None),
        getattr(errno, "ENOMEM", None),
        getattr(errno, "EADDRNOTAVAIL", None),
        getattr(errno, "EADDRINUSE", None),
        getattr(errno, "EACCES", None),
        getattr(errno, "EPERM", None),
        getattr(errno, "EINVAL", None),
        getattr(errno, "EBADF", None),
        getattr(errno, "ENOTSOCK", None),
        getattr(errno, "EAFNOSUPPORT", None),
        getattr(errno, "EPROTONOSUPPORT", None),
        10013, 10022, 10024, 10038, 10043, 10047, 10048, 10049, 10055, 10093,
    ) if x is not None
}

IS_WIN = os.name == "nt"
CREATE_NO_WINDOW = 0x08000000 if IS_WIN else 0

# "Reply from 1.2.3.4: bytes=32 time=9ms TTL=56"
# "来自 1.2.3.4 的回复: 字节=32 时间=9ms TTL=56"
_TIME_RE = re.compile(r"(?:time|时间)\s*([=＝<])\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)
_TTL_RE = re.compile(r"ttl\s*[=＝]\s*\d+", re.I)

# 明确的「这一次没有回包」的行
_LOSS_HINTS = (
    "请求超时", "超时", "timed out", "无法访问目标主机", "无法访问",
    "unreachable", "一般故障", "general failure", "传输失败", "transmit failed",
    "bad option", "无效参数",
)

PING_EXE = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "PING.EXE")
if not os.path.isfile(PING_EXE):
    PING_EXE = "ping"


def _decode(raw: bytes) -> str:
    """Windows 中文控制台是 OEM 代码页，逐级降级解码。"""
    for enc in ("oem", "mbcs", "gbk", "utf-8"):
        try:
            return raw.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", "replace")


def _median(values: list) -> float | None:
    """有效样本的中位数（偶数取中间两个的平均，与统计层的线性插值 P50 一致）。"""
    vals = sorted(float(x) for x in values if x is not None)
    if not vals:
        return None
    n = len(vals)
    mid = n // 2
    if n % 2:
        return round(vals[mid], 2)
    return round((vals[mid - 1] + vals[mid]) / 2.0, 2)


def _mean(values: list) -> float | None:
    vals = [float(x) for x in values if x is not None]
    if not vals:
        return None
    return round(sum(vals) / len(vals), 2)


def _max_consecutive_loss(rtts: list) -> int:
    best = cur = 0
    for x in rtts:
        if x is None:
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


def classify_tcp_error(exc: BaseException) -> str:
    """把 TCP 探测异常归类为固定枚举之一。"""
    winerr = getattr(exc, "winerror", None)
    err_no = getattr(exc, "errno", None)
    codes = {c for c in (winerr, err_no) if c is not None}

    if isinstance(exc, (TimeoutError, socket.timeout)) or (codes & _TIMEOUT_ERRNOS):
        return "timeout"
    if isinstance(exc, ConnectionResetError) or (codes & _RST_ERRNOS):
        return "rst"
    if isinstance(exc, ConnectionRefusedError) or (codes & _REFUSED_ERRNOS):
        return "refused"
    if codes & _UNREACH_ERRNOS:
        return "unreachable"
    if isinstance(exc, (PermissionError, MemoryError)) or (codes & _LOCAL_ERRNOS):
        return "local_err"
    return "other"


def icmp_probe(ip: str, count: int = 6, timeout_ms: int = 1000) -> dict:
    """跑一次 ICMP 探测，返回每一发的耗时列表（丢包位置为 None）。"""
    ip_flag = "-6" if ":" in ip else "-4"
    cmd = [PING_EXE, "-n", str(count), "-w", str(timeout_ms), ip_flag, ip]
    rtts: list = []
    stdout_text = ""
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=max(10.0, count * timeout_ms / 1000.0 + 6.0),
            creationflags=CREATE_NO_WINDOW,
        )
        stdout_text = _decode(proc.stdout or b"")
    except subprocess.TimeoutExpired as exc:
        stdout_text = _decode(exc.stdout or b"")
    except OSError as exc:  # ping.exe 缺失 / 被拦
        return {
            "sent": count,
            "recv": 0,
            "rtts": [None] * count,
            "loss_pct": 100.0,
            "ok": False,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "error": f"ping 无法执行: {exc}",
        }

    for line in stdout_text.splitlines():
        m = _TIME_RE.search(line)
        if m and _TTL_RE.search(line):
            val = float(m.group(2).replace(",", "."))
            if m.group(1) == "<":  # 时间<1ms
                val = 0.5
            rtts.append(val)
            continue
        low = line.lower()
        if any(h in low for h in _LOSS_HINTS):
            rtts.append(None)

    # 结果条数与发数对齐（多截少补）
    if len(rtts) < count:
        rtts.extend([None] * (count - len(rtts)))
    rtts = rtts[:count]

    recv = sum(1 for x in rtts if x is not None)
    return {
        "sent": count,
        "recv": recv,
        "rtts": rtts,
        "loss_pct": round((count - recv) / count * 100.0, 2) if count else 100.0,
        "max_consecutive_loss": _max_consecutive_loss(rtts),
        "ok": recv > 0,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        # v3 新增：该轮代表值取中位数（v1/v2 时代记的是均值，字段名不同，老字段含义未动）
        "latency_ms": _median(rtts),
        "latency_mean": _mean(rtts),
    }


def tcp_probe(ip: str, port: int, tries: int = 3, timeout_ms: int = 2000) -> dict:
    """TCP 握手耗时：连上立刻断开，只计 connect() 的时间。"""
    timeout = max(0.05, timeout_ms / 1000.0)
    rtts: list = []
    err = None
    fail_breakdown = {k: 0 for k in TCP_FAIL_REASONS}
    sample_errors: list[str] = []
    t0 = time.perf_counter()
    for _ in range(tries):
        start = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                rtts.append(round((time.perf_counter() - start) * 1000.0, 2))
        except Exception as exc:
            rtts.append(None)
            reason = classify_tcp_error(exc)
            fail_breakdown[reason] += 1
            if err is None:
                err = type(exc).__name__
            if len(sample_errors) < 3:
                msg = str(exc).strip()
                short = f"{reason}:{type(exc).__name__}" + (f"({msg})" if msg else "")
                if len(short) > 100:
                    short = short[:97] + "..."
                sample_errors.append(short)
    ok_count = sum(1 for x in rtts if x is not None)
    out = {
        "tries": tries,
        "ok_count": ok_count,
        "rtts": rtts,
        "fail_pct": round((tries - ok_count) / tries * 100.0, 2) if tries else 100.0,
        "ok": ok_count > 0,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "fail_breakdown": fail_breakdown,
        "sample_errors": sample_errors,
    }
    if err and ok_count == 0:
        out["error"] = err
    # v3 新增：TCP 该轮代表值同样取中位数（tries 仍为 3，口径未变）
    out["latency_ms"] = _median(rtts)
    out["latency_mean"] = _mean(rtts)
    return out


def probe_target(target: dict, icmp_count: int, ping_timeout_ms: int,
                 tcp_tries: int, tcp_timeout_ms: int) -> dict:
    """一个目标的一轮探测：ICMP 与 TCP 并发跑（同一小段时间内取数）。

    网络里最常见的是「ICMP 被限速/丢弃但 TCP 正常」，两个通道分开测、分开记，
    再按「任一通即算通」合成判定。
    """
    import threading

    ip = target["ip"]
    port = target.get("tcp_port")
    box: dict = {}

    def do_icmp() -> None:
        box["icmp"] = icmp_probe(ip, icmp_count, ping_timeout_ms)

    def do_tcp() -> None:
        box["tcp"] = tcp_probe(ip, int(port), tcp_tries, tcp_timeout_ms)

    ths = [threading.Thread(target=do_icmp, daemon=True)]
    if port:
        ths.append(threading.Thread(target=do_tcp, daemon=True))
    for th in ths:
        th.start()
    for th in ths:
        th.join()

    icmp = box.get("icmp") or {"sent": icmp_count, "recv": 0,
                               "rtts": [None] * icmp_count, "loss_pct": 100.0,
                               "ok": False, "error": "icmp timeout"}
    tcp = box.get("tcp") if port else None
    return {"icmp": icmp, "tcp": tcp, "ok": bool(icmp.get("ok") or (tcp and tcp.get("ok")))}
