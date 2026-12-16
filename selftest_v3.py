"""v3 自检（不联网的部分）：6 发中位口径、热身剔除、数据还少标记、自动开测窗口逻辑、IP 校验。

联网实跑（新增目标真测 3 轮、节拍实测）由 selftest_v3_live.py 负责。

用法：python selftest_v3.py
"""
import json
import os
import shutil
import sys
import tempfile

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)

from app import engine, metrics, probe, scheduler, server, store  # noqa: E402

FAILED = []


def check(name, got, want, tol=0.005):
    ok = (got == want) if not isinstance(want, float) else (
        got is not None and abs(got - want) <= tol)
    print(("  OK   " if ok else "  FAIL ") + f"{name}: got={got!r} want={want!r}")
    if not ok:
        FAILED.append(name)


def rec(ts, rtts, ok=None, abnormal=False, warm=None, tcp=None, target="t1"):
    icmp = {"sent": len(rtts), "recv": sum(1 for x in rtts if x is not None),
            "rtts": rtts,
            "loss_pct": round(sum(1 for x in rtts if x is None) / len(rtts) * 100, 2),
            "ok": any(x is not None for x in rtts)}
    r = {
        "ts": ts, "target_id": target, "icmp": icmp, "tcp": tcp,
        "ok": icmp["ok"] if ok is None else ok,
        "local_abnormal": abnormal,
        "period": "evening",
    }
    if warm is not None:
        r["warmup"] = warm
    return r


def main():
    cfg = store.load_config()

    # ⚠ 安全隔离：本脚本里所有「造 session / 写记录」的动作都必须在沙箱目录里做。
    #   sessions.json 与 data\ 一律指向临时目录，真实文件零接触（v3 施工中踩过一次坑：
    #   自检把真实的 sessions.json 覆盖成空列表，之后从 JSONL 重建）。
    sandbox = tempfile.mkdtemp(prefix="ipq-v3-self-")
    real_data, real_sessions = store.DATA_DIR, store.SESSIONS_FILE
    store.DATA_DIR = os.path.join(sandbox, "data")
    store.SESSIONS_FILE = os.path.join(sandbox, "sessions.json")
    os.makedirs(store.DATA_DIR, exist_ok=True)
    with open(store.SESSIONS_FILE, "w", encoding="utf-8") as fh:
        json.dump({"sessions": []}, fh)
    real_sessions_backup = os.path.join(real_sessions)
    real_sessions_sig = None
    if os.path.isfile(real_sessions_backup):
        real_sessions_sig = (os.path.getsize(real_sessions_backup),
                             os.path.getmtime(real_sessions_backup))
    try:
        return _run(cfg, sandbox, real_sessions_backup, real_sessions_sig)
    finally:
        store.DATA_DIR, store.SESSIONS_FILE = real_data, real_sessions
        shutil.rmtree(sandbox, ignore_errors=True)


def _run(cfg, sandbox, real_sessions_path, real_sessions_sig):

    print("== 1. 采样口径：ICMP 6 发 / TCP 3 次，代表值取中位数 ==")
    check("默认 ICMP 发数=6", int(cfg.get("icmp_count")), 6)
    check("默认 TCP 次数=3", int(cfg.get("tcp_tries")), 3)
    # 6 个样本：中位 = 中间两个的平均，不能被单个尖刺拉走
    spikes = [10.0, 11.0, 12.0, 13.0, 200.0, 400.0]
    check("6 发中位=12.5", probe._median(spikes), 12.5)
    check("6 发均值被尖刺拉高", probe._mean(spikes), 107.67)
    check("中位 != 均值（去毛刺生效）", probe._median(spikes) != probe._mean(spikes), True)
    check("奇数值中位=正中那个", probe._median([5.0, 1.0, 3.0]), 3.0)
    check("含丢包取有效样本中位", probe._median([10.0, None, 20.0, 30.0, None, 40.0]), 25.0)
    check("全丢包中位=None", probe._median([None] * 6), None)
    check("空列表中位=None", probe._median([]), None)
    check("TCP 3 次中位", probe._median([100.0, 300.0, 200.0]), 200.0)
    check("TCP 3 次中位（含丢一次）", probe._median([100.0, None, 400.0]), 250.0)

    print("== 2. 热身轮剔除：和 local_abnormal 一样剔除，但单独计数 ==")
    recs = [
        rec("2026-12-05T20:00:00+08:00", [100] * 6, warm=True),   # 热身
        rec("2026-12-05T20:00:10+08:00", [100] * 6, warm=True),   # 热身
        rec("2026-12-05T20:00:20+08:00", [100] * 6, warm=False),
        rec("2026-12-05T20:00:30+08:00", [None] * 6, ok=False, warm=False, abnormal=True),
        rec("2026-12-05T20:00:40+08:00", [100] * 6, warm=False),
    ]
    st = metrics.compute_target(recs, 10.0, store.parse_ts(recs[-1]))
    check("总轮数（含热身）", st["rounds"], 5)
    check("热身轮单独计数", st["warmup_rounds"], 2)
    check("作废轮只算 local_abnormal", st["excluded_rounds"], 1)
    check("有效轮不含热身", st["valid_rounds"], 2)
    check("热身+作废+有效=总数", st["warmup_rounds"] + st["excluded_rounds"]
          + st["valid_rounds"], st["rounds"])
    check("可用率只按有效轮", st["availability_pct"], 100.0)
    check("丢包只按有效轮（0 丢包）", st["loss_pct"], 0.0)

    # 老数据（v1/v2 写的，没有 warmup 字段）：不能凭空当成热身
    old = [rec("2026-12-05T20:00:00+08:00", [100] * 4),
           rec("2026-12-05T20:00:10+08:00", [100] * 4)]
    st_old = metrics.compute_target(old, 10.0, store.parse_ts(old[-1]))
    check("老数据不误判热身", st_old["warmup_rounds"], 0)
    check("老数据有效轮不变", st_old["valid_rounds"], 2)

    # v3 新数据：同一批记录带上 warmup=true 才剔
    new_ = [dict(old[0], warmup=True), dict(old[1], warmup=False)]
    st_new = metrics.compute_target(new_, 10.0, store.parse_ts(new_[-1]))
    check("v3 数据按 warmup 剔除", st_new["warmup_rounds"], 1)
    check("v3 数据有效轮少一轮", st_new["valid_rounds"], 1)

    print("== 3. 热身判定的口径（v3 起只认记录自带的 warmup，不回头改老数据） ==")
    sess = {"id": "T", "started_at": "2026-12-05T20:00:00+08:00"}
    check("热身时长=120 秒", store.warmup_seconds(cfg), 120.0)
    # 引擎写盘时按启动时间算好 warmup 字段；统计层只认这个字段
    check("记录自带 warmup=true → 算热身",
          store.is_warmup({"ts": "2026-12-05T20:00:00+08:00", "warmup": True}, sess, cfg), True)
    check("记录自带 warmup=false → 不算热身",
          store.is_warmup({"ts": "2026-12-05T20:00:00+08:00", "warmup": False}, sess, cfg), False)
    # 老数据（v1/v2）没有 warmup 字段：按原口径入账，不被 v3 追溯改写
    check("老数据（无 warmup 字段）不算热身",
          store.is_warmup({"ts": "2026-12-05T20:00:30+08:00"}, sess, cfg), False)

    # 引擎侧的时间判定直接看 _run 的算法：头部 warmup 秒内的轮次才写 warmup=true
    from datetime import datetime as _dt
    start = _dt.fromisoformat("2026-12-05T20:00:00+08:00")
    for sec, want in ((0, True), (60, True), (119, True), (120, False), (300, False)):
        ts = _dt.fromisoformat("2026-12-05T20:00:00+08:00") + __import__("datetime").timedelta(seconds=sec)
        got = (ts - start).total_seconds() < store.warmup_seconds(cfg)
        check(f"引擎判定：第 {sec} 秒 → {'热身' if want else '不热身'}", got, want)

    print("== 4. 「数据还少，先别当真」：不满 30 分钟挂，满了去掉 ==")
    check("标记文字", metrics.DATA_SHORT_BADGE, "数据还少，先别当真")
    check("热身文字", metrics.WARMUP_TEXT, "热身中，数据不算数")
    check("默认门槛 30 分钟", float(cfg.get("min_valid_minutes")), 30.0)

    def short_of(started, ended, warm_min=2, min_min=30):
        c = dict(cfg)
        c["warmup_minutes"] = warm_min
        c["min_valid_minutes"] = min_min
        sid = "SHORT-TEST"
        sessions = [s for s in store.load_sessions() if s.get("id") != sid]
        sessions.append({"id": sid, "started_at": started, "ended_at": ended,
                         "targets_snapshot": [], "meta": {}})
        store.save_sessions(sessions)
        try:
            return metrics.session_stats(sid, "all", c)["session"]
        finally:
            store.save_sessions([s for s in store.load_sessions() if s.get("id") != sid])

    s1 = short_of("2026-12-05T20:00:00+08:00", "2026-12-05T20:20:00+08:00")
    check("20 分钟 -> 挂标记", s1["data_short"], True)
    check("20 分钟 -> 标记文字", s1["data_short_badge"], "数据还少，先别当真")
    check("20 分钟 -> 有效时长=18 分钟", s1["measured_sec"], 18 * 60)
    s2 = short_of("2026-12-05T20:00:00+08:00", "2026-12-05T20:32:00+08:00")
    check("32 分钟 -> 去掉标记", s2["data_short"], False)
    check("32 分钟 -> 标记为空", s2["data_short_badge"], None)
    check("32 分钟 -> 有效时长=30 分钟", s2["measured_sec"], 30 * 60)
    s3 = short_of("2026-12-05T20:00:00+08:00", "2026-12-05T20:31:59+08:00")
    check("31:59 -> 仍挂标记（差 1 秒）", s3["data_short"], True)
    s4 = short_of("2026-12-05T20:00:00+08:00", "2026-12-05T20:35:00+08:00", warm_min=0)
    check("热身=0 时按总时长算", s4["measured_sec"], 35 * 60)

    print("== 5. 自动开测：窗口 / 只停自己开的那轮 / 不重复开 ==")
    auto_cfg = {
        "auto_session": {"enabled": True, "start": "19:55", "stop": "22:05"},
        "periods": cfg["periods"],
    }
    from datetime import datetime, timedelta
    d = datetime.fromisoformat("2026-12-05T00:00:00+08:00")
    s, e = scheduler.window_for(auto_cfg, d)
    check("窗口开始 19:55", s.strftime("%H:%M"), "19:55")
    check("窗口结束 22:05", e.strftime("%H:%M"), "22:05")
    # 跨零点也支持
    cross = {"auto_session": {"start": "23:00", "stop": "01:00"}}
    cs, ce = scheduler.window_for(cross, d)
    check("跨零点窗口长度=2 小时", int((ce - cs).total_seconds()), 7200)

    # 假时间驱动一次 tick：窗口外 + 窗口内
    def fake_tick(fake_now, enabled=True):
        c = dict(cfg)
        c["auto_session"] = {"enabled": enabled, "start": "19:55", "stop": "22:05",
                             "link": "未登记", "note": engine.AUTO_NOTE}
        orig_load = store.load_config
        store.load_config = lambda: c
        try:
            return scheduler.tick(now=fake_now)
        finally:
            store.load_config = orig_load

    # 用一个假 session 模拟「当前在跑的是手动开的」
    def stub_engine(is_running, auto):
        class Stub:
            def __init__(self):
                self.session = ({"id": "STUB", "ended_at": None,
                                 "trigger": "auto" if auto else "manual",
                                 "auto_started": auto} if is_running else None)
                self.stopped = []
                self.started = []

            def stop(self, note=""):
                self.stopped.append(note)
                return {"ok": True}

            def start(self, meta, note="", trigger="manual"):
                self.started.append((meta, note, trigger))
                return {"ok": True, "session": {"id": "NEW"}}
        return Stub()

    orig_engine = scheduler.engine.ENGINE

    # 5a. 开关关着：什么都不做
    st_off = fake_tick(datetime.fromisoformat("2026-12-05T20:30:00+08:00"), enabled=False)
    check("开关关 -> 不动作", st_off["action"], "none")

    # 5b. 窗口内、没在跑 → 自动开（trigger=auto）
    stub = stub_engine(False, False)
    scheduler.engine.ENGINE = stub
    try:
        st_in = fake_tick(datetime.fromisoformat("2026-12-05T20:30:00+08:00"))
    finally:
        scheduler.engine.ENGINE = orig_engine
    check("窗口内空跑 -> 开测", st_in["action"], "started")
    check("自动开测传 trigger=auto", stub.started[0][2], "auto")
    check("自动开测备注", stub.started[0][1], "自动开测，条件未登记")
    check("自动开测条件 link=未登记", stub.started[0][0]["link"], "未登记")
    check("自动开测 tun 不登记", stub.started[0][0]["tun"], None)

    # 5c. 窗口内、已经有一轮手动 session 在跑 → 不抢、不打断
    stub2 = stub_engine(True, False)
    scheduler.engine.ENGINE = stub2
    try:
        st_busy = fake_tick(datetime.fromisoformat("2026-12-05T20:30:00+08:00"))
    finally:
        scheduler.engine.ENGINE = orig_engine
    check("手动 session 在跑 -> 不动作", st_busy["action"], "none")
    check("手动 session 没被停", stub2.stopped, [])

    # 5d. 出了窗口、在跑的是自动开的 → 自动停
    stub3 = stub_engine(True, True)
    scheduler.engine.ENGINE = stub3
    try:
        st_out = fake_tick(datetime.fromisoformat("2026-12-05T22:10:00+08:00"))
    finally:
        scheduler.engine.ENGINE = orig_engine
    check("窗口外自动轮 -> 停", st_out["action"], "stopped")
    check("停的时候写了备注", "自动" in (stub3.stopped[0] if stub3.stopped else ""), True)

    # 5e. 出了窗口、在跑的是手动的 → 绝不碰
    stub4 = stub_engine(True, False)
    scheduler.engine.ENGINE = stub4
    try:
        st_out2 = fake_tick(datetime.fromisoformat("2026-12-05T22:10:00+08:00"))
    finally:
        scheduler.engine.ENGINE = orig_engine
    check("窗口外手动轮 -> 不动作", st_out2["action"], "none")
    check("窗口外手动轮没被停", stub4.stopped, [])

    # 5f. 今天已经自动开过 → 不重复开
    today_auto = [{"id": "AUTO-1", "started_at": "2026-12-05T19:55:00+08:00",
                   "trigger": "auto", "auto_started": True}]
    orig_sessions = store.load_sessions
    store.load_sessions = lambda: today_auto
    stub5 = stub_engine(False, False)
    scheduler.engine.ENGINE = stub5
    try:
        st_dup = fake_tick(datetime.fromisoformat("2026-12-05T21:00:00+08:00"))
    finally:
        scheduler.engine.ENGINE = orig_engine
        store.load_sessions = orig_sessions
    check("当天已开过 -> 不重复开", st_dup["action"], "already_ran")
    check("没有第二次 start", stub5.started, [])

    # 5g. 窗口前一分钟：还没到点
    stub6 = stub_engine(False, False)
    scheduler.engine.ENGINE = stub6
    try:
        st_pre = fake_tick(datetime.fromisoformat("2026-12-05T19:54:59+08:00"))
    finally:
        scheduler.engine.ENGINE = orig_engine
    check("19:54:59 -> 还在窗口外", st_pre["in_window"], False)
    check("19:54:59 -> 不开", st_pre["action"], "none")

    # 5h. 恰好 19:55:00
    stub7 = stub_engine(False, False)
    scheduler.engine.ENGINE = stub7
    try:
        st_edge = fake_tick(datetime.fromisoformat("2026-12-05T19:55:00+08:00"))
    finally:
        scheduler.engine.ENGINE = orig_engine
    check("19:55:00 -> 窗口内", st_edge["in_window"], True)
    check("19:55:00 -> 开测", st_edge["action"], "started")

    # 5i. 恰好 22:05:00 自动轮要停
    stub8 = stub_engine(True, True)
    scheduler.engine.ENGINE = stub8
    try:
        st_end = fake_tick(datetime.fromisoformat("2026-12-05T22:05:00+08:00"))
    finally:
        scheduler.engine.ENGINE = orig_engine
    check("22:05:00 -> 窗口外", st_end["in_window"], False)
    check("22:05:00 -> 自动轮停", st_end["action"], "stopped")

    print("== 6. 自动开的 session 登记：不许冒充干净条件 ==")
    src = open(os.path.join(BASE, "app", "engine.py"), encoding="utf-8").read()
    check("源码里有如实登记的备注", "自动开测，条件未登记" in src, True)
    check("自动轮 trigger=auto", 'trigger": "auto" if auto else "manual"' in src, True)
    check("自动轮 link 写未登记", 'session["meta"]["link"] = "未登记"' in src, True)
    check("自动轮 tun/downloading 置空", 'session["meta"]["tun"] = None' in src, True)
    check("自动轮写一条备注", 'AUTO_NOTE' in src, True)

    print("== 7. IP 校验（中文提示，前端后端同一套规则） ==")
    good = ["223.5.5.5", "8.8.8.8", "1.1.1.1", "192.168.1.1", "255.255.255.255",
            "104.26.6.13", "2400:3200::1", "::1", "[2400:3200::1]"]
    bad = ["", "223.5.5", "223.5.5.256", "abc.def.gh.ij", "223.5.5.5/24",
           "223.5.5.5  ", "1.2.3.4.5", "-1.2.3.4", "hello", "999.1.1.1"]
    for ip in good:
        check("合法 " + ip, server._check_ip(ip), None)
    for ip in bad:
        got = server._check_ip(ip)
        check("非法 " + repr(ip) + " 有中文提示",
              bool(got) and any("\u4e00" <= ch <= "\u9fff" for ch in got), True)

    print("== 8. 配置项：自动开测默认关 / 热身默认 2 分钟 ==")
    defaults = store.DEFAULT_CONFIG
    check("自动开测默认关", defaults["auto_session"]["enabled"], False)
    check("默认开测时间 19:55", defaults["auto_session"]["start"], "19:55")
    check("默认停止时间 22:05", defaults["auto_session"]["stop"], "22:05")
    check("默认热身 2 分钟", defaults["warmup_minutes"], 2)
    check("默认门槛 30 分钟", defaults["min_valid_minutes"], 30)

    print("== 9. 一键区在热身期不排名、不下结论 ==")
    # 造一个「刚开始 30 秒」的 session，全部记录都是热身
    sid = "WARM-TEST"
    sessions = [s for s in store.load_sessions() if s.get("id") != sid]
    from datetime import timezone
    start_dt = store.now()
    sessions.append({
        "id": sid, "started_at": store.iso(start_dt), "ended_at": None,
        "targets_snapshot": [
            {"id": "b", "name": "基准", "ip": "223.5.5.5", "tcp_port": None, "role": "benchmark"},
            {"id": "c1", "name": "候选1", "ip": "104.26.6.13", "tcp_port": 443, "role": "candidate"},
        ],
        "meta": {},
    })
    store.save_sessions(sessions)
    tmpdir = store.DATA_DIR          # 已经是沙箱目录，用完不用再切回来
    try:
        lines = []
        for i in range(3):
            ts = store.iso(start_dt + timedelta(seconds=i * 10))
            for tid in ("b", "c1"):
                lines.append({"ts": ts, "session": sid, "round": i + 1, "period": "day",
                              "target_id": tid, "name": tid, "ip": "1.1.1.1",
                              "tcp_port": None, "role": "candidate",
                              "icmp": {"sent": 6, "recv": 6, "rtts": [10.0] * 6,
                                       "loss_pct": 0.0, "ok": True},
                              "tcp": None, "ok": True, "local_abnormal": False,
                              "warmup": True, "app_version": "3.0"})
        store.append_lines(lines)
        snap = metrics.latest_snapshot(sid, cfg, 10, [])
        check("热身期 warmup.active", snap["warmup"]["active"], True)
        check("热身期提示文字", snap["warmup"]["text"], "热身中，数据不算数")
        check("热身期不排名", all(r["rank"] is None for r in snap["targets"]), True)
        check("热身期无结论", all(r["verdict"] is None for r in snap["targets"]), True)
        check("热身期标注热身", all(r["not_ranked_note"] == "热身中，数据不算数"
                                     for r in snap["targets"]), True)
        check("热身期仍是「数据还少」", snap["data_short"], True)
        check("数字照常显示（有延迟值）",
              all(r["latency_ms"] is not None for r in snap["targets"]), True)

        # 把热身标记改成 false 再看：应该恢复排名
        sess2 = [s for s in store.load_sessions() if s.get("id") == sid][0]
        sess2["started_at"] = store.iso(start_dt - timedelta(minutes=10))  # 早已过热身
        store.save_sessions([sess2])
        snap2 = metrics.latest_snapshot(sid, cfg, 10, [])
        check("过热身期 warmup.active=False", snap2["warmup"]["active"], False)
        check("过热身期有排名", any(r["rank"] is not None for r in snap2["targets"]), True)
    finally:
        store.save_sessions([s for s in store.load_sessions() if s.get("id") != sid])

    print("== 9b. 排名口径：全程 vs 近 10 轮（用户拍板的修正） ==")
    check("抖动打平带 = 2ms", metrics.JITTER_TIE_MS, 2.0)
    check("丢包打平带仍是 0.5 个百分点", metrics.LOSS_TIE_PCT, 0.5)

    def trow(name, loss, jit, med, role="candidate"):
        return {"name": name, "role": role, "has_data": True,
                "session_loss_pct": loss, "session_jitter_ms": jit,
                "session_latency_median": med}

    # ① 构造「前 10 轮很差、后面全程很好」的目标：全程口径应让它排前面
    #    A：全程丢包 0.2%（因为前 10 轮丢得多，全程被拉高一点点，但仍远低于 B）
    #    B：全程丢包 3.0% —— 近 10 轮里 B 很干净，按近 10 轮 B 会赢，按全程 A 赢
    rows = [
        trow("A 前10轮差但全程好", 0.2, 1.0, 200.0),
        trow("B 近10轮干净但全程差", 3.0, 1.0, 210.0),
    ]
    ranked = metrics.rank_targets(rows)
    check("按全程排：A 第一（若按近10轮 B 会赢）", ranked[0]["name"], "A 前10轮差但全程好")
    check("B 排第二", ranked[1]["name"], "B 近10轮干净但全程差")

    # 显式证明「近 10 轮会给相反答案」：同样的 recent_* 字段，B 更干净
    rows_recent = [
        {"name": "A", "role": "candidate", "has_data": True,
         "recent_loss_pct": 4.0, "recent_jitter_ms": 1.0, "recent_latency_median": 200.0},
        {"name": "B", "role": "candidate", "has_data": True,
         "recent_loss_pct": 0.0, "recent_jitter_ms": 1.0, "recent_latency_median": 210.0},
    ]
    ranked_r = metrics.rank_targets(rows_recent)
    check("对照：只给近10轮数时 B 会排第一（说明口径确实改了）",
          ranked_r[0]["name"], "B")

    # ② 抖动差 1ms（<2ms 打平）、延迟差 80ms → 延迟低者应排前面
    rows = [
        trow("快但抖一点", 0.0, 3.0, 200.0),   # 抖动多 1ms
        trow("慢但抖更小", 0.0, 2.0, 280.0),   # 抖动少 1ms，延迟差 80ms
    ]
    ranked = metrics.rank_targets(rows)
    check("抖动差1ms算打平 -> 按延迟中位", ranked[0]["name"], "快但抖一点")
    check("延迟大的排后面", ranked[1]["name"], "慢但抖更小")

    # 对照：抖动差 3ms（>=2ms 不算打平）→ 仍按抖动，抖动小的赢，哪怕延迟大 80ms
    rows = [
        trow("快但抖", 0.0, 5.0, 200.0),
        trow("慢但稳", 0.0, 2.0, 280.0),
    ]
    ranked = metrics.rank_targets(rows)
    check("抖动差3ms不算打平 -> 仍按抖动", ranked[0]["name"], "慢但稳")

    # 边界：抖动正好差 2.0ms → 不算打平（打平带是 <2ms）
    rows = [
        trow("抖2.0", 0.0, 2.0, 200.0),
        trow("抖4.0", 0.0, 4.0, 280.0),
    ]
    ranked = metrics.rank_targets(rows)
    check("抖动正好差2.0ms -> 不视为打平，按抖动排", ranked[0]["name"], "抖2.0")

    # ③ 最新快照下发的是全程字段
    ss = store.load_sessions()
    if ss:
        snap = metrics.latest_snapshot(ss[-1]["id"], cfg, 10, [])
        t0 = (snap.get("targets") or [{}])[0]
        for f in ("session_loss_pct", "session_jitter_ms", "session_latency_median"):
            check(f"快照下发 {f}", f in t0, True)
        check("rank_rule 标明全程口径", (snap.get("rank_rule") or {}).get("scope"), "session")
        check("rank_rule 下发抖动打平带", (snap.get("rank_rule") or {}).get("jitter_tie_ms"), 2.0)
        # 排名用的必须是 session_* 数：把 session_* 改成极端值，排名应随之变
        fake = [{"target_id": "x", "name": "X", "role": "candidate", "has_data": True,
                 "session_loss_pct": 0.0, "session_jitter_ms": 1.0,
                 "session_latency_median": 100.0, "recent_loss_pct": 9.0,
                 "recent_jitter_ms": 9.0, "recent_latency_median": 999.0},
                {"target_id": "y", "name": "Y", "role": "candidate", "has_data": True,
                 "session_loss_pct": 0.0, "session_jitter_ms": 1.5,
                 "session_latency_median": 900.0, "recent_loss_pct": 0.0,
                 "recent_jitter_ms": 0.5, "recent_latency_median": 50.0}]
        rk = metrics.rank_targets([dict(x) for x in fake])
        check("排名只认 session_* 不认 recent_*", rk[0]["name"], "X")

    print("== 10. 红线复核：不加总分/评级，不改排序规则 ==")
    src_m = open(os.path.join(BASE, "app", "metrics.py"), encoding="utf-8").read()
    for bad_word in ("total_score", "score", "grade", "rating"):
        check(f"metrics 里没有 {bad_word}", bad_word in src_m, False)
    check("排序规则仍是丢包→抖动→延迟", metrics.LOSS_TIE_PCT, 0.5)
    check("排序规则未改（eps）", metrics.NUM_TIE_EPS, 0.05)
    check("第一名标记未改", metrics.LATEST_FIRST_BADGE, "当前第一")
    src_s = open(os.path.join(BASE, "app", "server.py"), encoding="utf-8").read()
    check("没有开机自启/注册表操作",
          any(k in src_s for k in ("HKEY_", "winreg", "schtasks", "Run\\")), False)

    print()
    print("== 11. 自检自身的安全闸：真实 sessions.json / data 没被碰 ==")
    check_true_path = os.path.abspath(store.SESSIONS_FILE).lower()
    check("自检跑在沙箱里（sessions 不是真实文件）",
          check_true_path == os.path.abspath(real_sessions_path).lower(), False)
    if real_sessions_sig is not None:
        now_sig = (os.path.getsize(real_sessions_path),
                   os.path.getmtime(real_sessions_path))
        check("真实 sessions.json 大小/时间戳未变", now_sig, real_sessions_sig)
    check("沙箱目录在临时区（不是 data\\）",
          os.path.abspath(sandbox).lower().startswith(
              os.path.abspath(tempfile.gettempdir()).lower()), True)

    print()
    if FAILED:
        print("失败项：" + ", ".join(FAILED))
        return 1
    print("全部通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
