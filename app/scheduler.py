"""晚高峰自动开测（v3）。

用户口径：
  - 页面上的开关，**默认关**，用户自己打开才生效；
  - 打开后每天 **19:55 自动开始**一轮 session，**22:05 自动停止**；
  - 自动开的 session 在条件登记里如实写「自动开测，条件未登记」，不许冒充手动登记；
  - **不是开机自启**：只在程序（服务进程）运行期间定时。程序没开着就什么都不做。

实现要点：
  - 只对「自动开的那一轮」自动停：用户手动开的 session 在 22:05 不会被这个模块掐掉。
  - 19:55 时如果已经有 session 在跑（手动开的），不打断、不抢；当天这个窗口就算过了。
  - 判断时间用本机时钟（store.now()），一个 tick 默认 15 秒看一次。
"""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta

from . import engine, store

AUTO_NOTE = engine.AUTO_NOTE
TICK_SECONDS = 15.0


def _parse_hhmm(text: str, fallback: tuple[int, int]) -> tuple[int, int]:
    try:
        hh, mm = str(text).strip().split(":")
        h, m = int(hh), int(mm)
        if 0 <= h <= 23 and 0 <= m <= 59:
            return h, m
    except (ValueError, AttributeError):
        pass
    return fallback


def window_for(cfg: dict, day: datetime) -> tuple[datetime, datetime]:
    """返回 day 这一天的自动开测窗口 [开始, 结束)（本机时区）。"""
    auto = cfg.get("auto_session") or {}
    sh, sm = _parse_hhmm(auto.get("start") or "19:55", (19, 55))
    eh, em = _parse_hhmm(auto.get("stop") or "22:05", (22, 5))
    start = day.replace(hour=sh, minute=sm, second=0, microsecond=0)
    end = day.replace(hour=eh, minute=em, second=0, microsecond=0)
    if end <= start:  # 跨零点（例如 23:00 → 01:00）
        end += timedelta(days=1)
    return start, end


def _already_auto_ran_today(sessions: list, start: datetime) -> bool:
    """今天这个窗口是不是已经自动开过了（避免服务重启后又开一轮）。"""
    for s in sessions:
        if not s.get("auto_started") and s.get("trigger") != "auto":
            continue
        try:
            started = datetime.fromisoformat(s.get("started_at"))
        except (TypeError, ValueError):
            continue
        if started >= start:
            return True
    return False


def tick(now: datetime | None = None) -> dict:
    """看一次表，该开就开、该停就停。返回这一步做了什么（给自检和接口用）。"""
    cfg = store.load_config()
    auto = cfg.get("auto_session") or {}
    enabled = bool(auto.get("enabled"))
    now = now or store.now()
    start, end = window_for(cfg, now)
    in_window = start <= now < end

    status = {
        "enabled": enabled,
        "in_window": in_window,
        "window_start": store.iso(start),
        "window_end": store.iso(end),
        "action": "none",
        "now": store.iso(now),
    }
    if not enabled:
        return status

    running = bool(engine.ENGINE.session and not engine.ENGINE.session.get("ended_at"))
    cur_auto = bool(running and (engine.ENGINE.session.get("auto_started")
                                 or engine.ENGINE.session.get("trigger") == "auto"))

    if not in_window:
        # 出了窗口：只收拾「自己开的那一轮」，用户手动的绝不碰
        if cur_auto:
            engine.ENGINE.stop(note="22:05 自动停止（自动开测窗口结束）。")
            status["action"] = "stopped"
        return status

    if running:
        return status

    if _already_auto_ran_today(store.load_sessions(), start):
        status["action"] = "already_ran"
        return status

    res = engine.ENGINE.start(
        {"link": (auto.get("link") or "未登记"), "tun": None, "downloading": None,
         "note": AUTO_NOTE},
        note=AUTO_NOTE, trigger="auto")
    status["action"] = "started" if res.get("ok") else "start_failed"
    status["result"] = {k: v for k, v in res.items() if k != "session"}
    return status


def describe(now: datetime | None = None) -> dict:
    """给页面开关用的状态快照（不许承诺开机自启，页面文字自己写）。"""
    cfg = store.load_config()
    auto = dict(cfg.get("auto_session") or {})
    now = now or store.now()
    start, end = window_for(cfg, now)
    if now >= end:
        next_start = window_for(cfg, now + timedelta(days=1))[0]
    else:
        next_start = start
    sessions = store.load_sessions()
    ran_today = _already_auto_ran_today(sessions, start)
    auto_sessions = [s.get("id") for s in sessions
                     if s.get("auto_started") or s.get("trigger") == "auto"]
    return {
        "enabled": bool(auto.get("enabled")),
        "start": auto.get("start") or "19:55",
        "stop": auto.get("stop") or "22:05",
        "link": auto.get("link") or "未登记",
        "note": AUTO_NOTE,
        "in_window": start <= now < end,
        "window_start": store.iso(start),
        "window_end": store.iso(end),
        "next_start": store.iso(next_start),
        "ran_today": ran_today,
        "auto_session_ids": auto_sessions,
        "now": store.iso(now),
    }


class Scheduler:
    """后台小闹钟：只在本进程活着的时候走，不是开机自启。"""

    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.last: dict | None = None
        self.last_error: str | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="ipq-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.last = tick()
                self.last_error = None
            except Exception as exc:  # 定时器出错不能拖垮服务
                self.last_error = repr(exc)
            self._stop.wait(TICK_SECONDS)


SCHEDULER = Scheduler()
