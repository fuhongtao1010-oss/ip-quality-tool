"""统计口径（写死，不产生任何综合总分/评级）。

每个目标、每个 session、每个时段各算一份：
  - 延迟中位数、P95、平均数（ICMP 主机 RTT）
  - TCP 握手耗时的中位数、P95（有端口的目标准独一列，不与 ICMP 混合）
  - 抖动 = 同一轮内相邻 ping 样本延迟差的平均绝对值
  - 丢包率 = ICMP 未回包数 / 发送数
  - TCP 握手失败率 = TCP 失败次数 / 尝试次数（独立口径）
  - 最长连续中断（秒）
  - 可用率 = 通轮数 / 有效轮数（已剔除 local_abnormal 轮）

v3 起：session 头 2 分钟的热身轮与 local_abnormal 轮一样整轮剔除，
但单独计数（warmup_rounds），不混进作废轮的账。

过关线只有：晚高峰（可配）丢包率 ≤ 阈值标绿，超了标红；其余数字原样呈现。
"""
from __future__ import annotations

from datetime import datetime, timedelta

from . import store

PERIOD_LABELS = {"all": "全部", "day": "白天", "evening": "晚高峰 20:00–22:00", "night": "深夜"}

TCP_FAIL_REASONS = ("timeout", "rst", "refused", "unreachable", "local_err", "other")
TCP_FAIL_LABELS = {
    "timeout": "超时",
    "rst": "RST",
    "refused": "拒绝",
    "unreachable": "不可达",
    "local_err": "本机",
    "other": "其他",
}

# v3 页面上统一用的两句提示，前端和后端取同一份字符串，避免两边写法漂移
DATA_SHORT_BADGE = "数据还少，先别当真"
WARMUP_TEXT = "热身中，数据不算数"
AUTO_BADGE = "自动开测 · 条件未登记"


def percentile(values: list, pct: float) -> float | None:
    """线性插值分位数（与 numpy 默认一致）。"""
    if not values:
        return None
    data = sorted(values)
    if len(data) == 1:
        return float(data[0])
    k = (len(data) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(data) - 1)
    frac = k - lo
    return round(float(data[lo] + (data[hi] - data[lo]) * frac), 2)


def _median(values: list) -> float | None:
    return percentile(values, 50)


def _mean(values: list) -> float | None:
    if not values:
        return None
    return round(sum(values) / len(values), 2)


def jitter_of_round(icmp: dict) -> float | None:
    """同一轮内相邻 ping 样本差值的平均绝对值；丢包位置跳过。"""
    series = [x for x in (icmp.get("rtts") or []) if x is not None]
    if len(series) < 2:
        return None
    diffs = [abs(series[i + 1] - series[i]) for i in range(len(series) - 1)]
    return round(sum(diffs) / len(diffs), 2)


def max_consecutive_loss_of_round(icmp: dict) -> int:
    """单轮内最长连续丢包数（rtts 中连续 None 的最大长度）。"""
    rtts = icmp.get("rtts") or []
    if not rtts:
        sent = int(icmp.get("sent") or 0)
        recv = int(icmp.get("recv") or 0)
        return max(0, sent - recv) if recv == 0 else 0
    best = cur = 0
    for x in rtts:
        if x is None:
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


def _round_ts(rec: dict) -> datetime:
    return store.parse_ts(rec)


def compute_target(records: list, period_sec: float, window_end: datetime,
                   warmup=None) -> dict:
    """records: 同一目标、同一 session、已按时间排序的原始记录。

    warmup: 可选的判定函数 rec -> bool。给了就用它判热身轮，不给就只看记录自带的
    `warmup` 字段（v1/v2 写的老数据没有该字段，按 False 处理，口径不受影响）。
    热身轮与 local_abnormal 轮一样整轮剔除，但单独计数，不混进作废轮。
    """
    def is_warm(rec: dict) -> bool:
        if warmup is not None:
            return bool(warmup(rec))
        return bool(rec.get("warmup"))

    total_rounds = len(records)
    # 只对「v3 之后采到的数据」执行热身剔除：老数据没有 warmup 字段，仍按原口径入账，
    # 避免 v3 上线后把 v1/v2 时代已交付的历史 session 数字悄悄改掉。
    warm_recs = [r for r in records if "warmup" in r and is_warm(r)]
    after_warm = [r for r in records if not ("warmup" in r and is_warm(r))]
    valid = [r for r in after_warm if not r.get("local_abnormal")]
    excluded = len(after_warm) - len(valid)

    icmp_samples: list = []
    tcp_samples: list = []
    jitters: list = []
    sent = recv = 0
    tcp_tries = tcp_fails = 0
    tcp_fail_counts = {k: 0 for k in TCP_FAIL_REASONS}
    tcp_sample_errors: list = []
    max_consec_loss = 0 if valid else None
    burst_loss_rounds = 0
    ok_rounds = 0

    for r in valid:
        ic = r.get("icmp") or {}
        sent += int(ic.get("sent") or 0)
        recv += int(ic.get("recv") or 0)
        for x in (ic.get("rtts") or []):
            if x is not None:
                icmp_samples.append(float(x))
        j = jitter_of_round(ic)
        if j is not None:
            jitters.append(j)
        mcl = max_consecutive_loss_of_round(ic)
        if max_consec_loss is not None and mcl > max_consec_loss:
            max_consec_loss = mcl
        if mcl >= 2:
            burst_loss_rounds += 1

        tc = r.get("tcp")
        if tc:
            tries = int(tc.get("tries") or 0)
            ok_cnt = int(tc.get("ok_count") or 0)
            fails = max(0, tries - ok_cnt)
            tcp_tries += tries
            tcp_fails += fails
            bd = tc.get("fail_breakdown")
            if isinstance(bd, dict):
                matched = 0
                for k in TCP_FAIL_REASONS:
                    v = int(bd.get(k) or 0)
                    if v > 0:
                        tcp_fail_counts[k] += v
                        matched += v
                if fails > matched:
                    tcp_fail_counts["other"] += (fails - matched)
            elif fails > 0:
                # 兼容旧 JSONL：无 fail_breakdown 时默认计入 other
                tcp_fail_counts["other"] += fails
            for se in (tc.get("sample_errors") or []):
                if se and se not in tcp_sample_errors and len(tcp_sample_errors) < 3:
                    tcp_sample_errors.append(str(se))
            for x in (tc.get("rtts") or []):
                if x is not None:
                    tcp_samples.append(float(x))

        if r.get("ok"):
            ok_rounds += 1

    # 最长连续中断：连续失败轮从第一轮的 ts，到恢复成功那一轮的 ts（未恢复则算到窗口末）
    longest = 0.0
    streak_start = None
    last_ts = None
    for r in valid:
        ts = _round_ts(r)
        last_ts = ts
        failed = not r.get("ok")
        if failed and streak_start is None:
            streak_start = ts
        elif not failed and streak_start is not None:
            longest = max(longest, (ts - streak_start).total_seconds())
            streak_start = None
    if streak_start is not None:
        end = max(window_end, last_ts or streak_start)
        longest = max(longest, (end - streak_start).total_seconds())

    p99 = percentile(icmp_samples, 99)
    if tcp_tries > 0:
        bd_out = dict(tcp_fail_counts)
        if tcp_fails > 0:
            pct_out = {k: round(tcp_fail_counts[k] / tcp_fails * 100.0, 1)
                       for k in TCP_FAIL_REASONS}
            ranked_reasons = sorted(
                [k for k in TCP_FAIL_REASONS if tcp_fail_counts[k] > 0],
                key=lambda k: (-tcp_fail_counts[k], TCP_FAIL_REASONS.index(k)),
            )
            top_reason = ranked_reasons[0] if ranked_reasons else None
            parts = []
            for k in ranked_reasons:
                pct_val = tcp_fail_counts[k] / tcp_fails * 100.0
                pct_txt = "<1%" if 0 < pct_val < 0.5 else f"{round(pct_val)}%"
                parts.append(f"{TCP_FAIL_LABELS[k]} {pct_txt}")
            fail_summary = " · ".join(parts)
        else:
            pct_out = {k: 0.0 for k in TCP_FAIL_REASONS}
            top_reason = None
            fail_summary = None
    else:
        bd_out = None
        pct_out = None
        top_reason = None
        fail_summary = None

    d = {
        "rounds": total_rounds,
        "valid_rounds": len(valid),
        "excluded_rounds": excluded,
        "warmup_rounds": len(warm_recs),
        "ok_rounds": ok_rounds,
        "latency_median": _median(icmp_samples),
        "latency_p95": percentile(icmp_samples, 95),
        "latency_p99": p99,
        "p99_ms": p99,
        "latency_mean": _mean(icmp_samples),
        "latency_min": round(min(icmp_samples), 2) if icmp_samples else None,
        "latency_max": round(max(icmp_samples), 2) if icmp_samples else None,
        "latency_samples": len(icmp_samples),
        "jitter": _mean(jitters),
        "loss_pct": round((sent - recv) / sent * 100.0, 2) if sent else None,
        "loss_sent": sent,
        "loss_recv": recv,
        "max_consecutive_loss": max_consec_loss,
        "burst_loss_rounds": burst_loss_rounds if valid else 0,
        "burst_loss_rounds_pct": round(burst_loss_rounds / len(valid) * 100.0, 2) if valid else None,
        "tcp_median": _median(tcp_samples),
        "tcp_p95": percentile(tcp_samples, 95),
        "tcp_samples": len(tcp_samples),
        "tcp_fail_pct": round(tcp_fails / tcp_tries * 100.0, 2) if tcp_tries else None,
        "tcp_tries": tcp_tries,
        "tcp_fails": tcp_fails,
        "tcp_fail_breakdown": bd_out,
        "tcp_fail_pct_breakdown": pct_out,
        "top_fail_reason": top_reason,
        "tcp_fail_summary": fail_summary,
        "tcp_sample_errors": tcp_sample_errors,
        "max_outage_sec": round(longest, 1),
        "availability_pct": round(ok_rounds / len(valid) * 100.0, 2) if valid else None,
        "first_ts": store.iso(_round_ts(valid[0])) if valid else None,
        "last_ts": store.iso(_round_ts(valid[-1])) if valid else None,
    }
    return d


def build_series(records: list, max_points: int = 720, warmup=None) -> dict:
    """给前端 canvas 用的曲线数据（已剔除 local_abnormal 轮）。

    v3：热身轮仍然画出来，但打 warm=true 让页面画成虚/灰，不假装是正式数据。
    """
    def is_warm(rec: dict) -> bool:
        if warmup is not None:
            return bool(warmup(rec))
        return bool(rec.get("warmup"))

    pts = []
    for r in records:
        if r.get("local_abnormal"):
            continue
        ic = r.get("icmp") or {}
        vals = [float(x) for x in (ic.get("rtts") or []) if x is not None]
        tc = r.get("tcp") or {}
        tvals = [float(x) for x in (tc.get("rtts") or []) if x is not None]
        pts.append({
            "t": r.get("ts"),
            "rtt": round(sum(vals) / len(vals), 2) if vals else None,
            "tcp": round(sum(tvals) / len(tvals), 2) if tvals else None,
            "loss": ic.get("loss_pct") if ic else None,
            "ok": bool(r.get("ok")),
            "warm": bool("warmup" in r and is_warm(r)),
        })
    if len(pts) > max_points:  # 长 session 抽稀，避免前端卡顿（保留丢包点）
        step = len(pts) / float(max_points)
        picked, i = [], 0.0
        while int(i) < len(pts):
            chunk = pts[int(i):int(i) + max(1, int(step))]
            bad = [p for p in chunk if (not p["ok"]) or (p["loss"] or 0) > 0]
            good = [p for p in chunk if p not in bad]
            picked.extend(bad[:6] or good[:1])
            i += step
        pts = picked
    return {"points": pts}


def session_stats(session_id: str, period: str, cfg: dict) -> dict:
    session = store.find_session(session_id)
    if not session:
        return {"error": "session_not_found"}
    start, end = store.session_bounds(session)
    snapshot = session.get("targets_snapshot") or []
    by_id = {t["id"]: t for t in snapshot}
    period_sec = float(cfg.get("round_period_sec") or 10)
    warm_span = store.warmup_seconds(cfg)

    def is_warm(rec: dict) -> bool:
        return store.is_warmup(rec, session, cfg)

    grouped: dict = {}
    all_recs: list = []
    for rec in store.iter_raw(session_id=session_id):
        if period != "all" and rec.get("period") != period:
            continue
        tid = rec.get("target_id")
        if tid not in by_id:
            continue
        grouped.setdefault(tid, []).append(rec)
        all_recs.append(rec)

    for recs in grouped.values():
        recs.sort(key=lambda r: r.get("ts") or "")

    # 轮次按 round 编号去重（同一轮每个目标各一行）
    round_ids = {r.get("round") for r in all_recs}
    total_rounds_seen = len(round_ids)
    local_abn_rounds = len({r.get("round") for r in all_recs if r.get("local_abnormal")})
    warm_rounds = len({r.get("round") for r in all_recs if is_warm(r)})

    gate_cfg = cfg.get("gate") or {}
    gate_period = gate_cfg.get("period", "evening")
    gate_max = float(gate_cfg.get("loss_pct_max", 5.0))

    rows = []
    for tid, meta in by_id.items():
        recs = grouped.get(tid, [])
        target_end = end
        if period != "all" and recs:
            target_end = min(end, _round_ts(recs[-1]) + timedelta(seconds=period_sec))
        stats = compute_target(recs, period_sec, target_end, warmup=is_warm)
        stats.update({
            "target_id": tid,
            "name": meta.get("name") or recs[0].get("name") if recs else meta.get("name"),
            "ip": meta.get("ip"),
            "tcp_port": meta.get("tcp_port"),
            "role": meta.get("role"),
            "profile": meta.get("profile") or "",
        })
        if not recs:
            stats["no_data"] = True
        rows.append(stats)

    gate_applies = (period == gate_period) or (period == "all" and gate_period == "all")
    for row in rows:
        row["gate_applies"] = gate_applies
        if gate_applies and row.get("loss_pct") is not None:
            row["gate"] = "green" if row["loss_pct"] <= gate_max else "red"
        else:
            row["gate"] = "none"

    ended = session.get("ended_at")
    duration = (datetime.fromisoformat(ended) - start).total_seconds() if ended \
        else (store.now() - start).total_seconds()

    # v3：session 满没满 min_valid_minutes（默认 30 分钟），不满就整屏挂「数据还少」
    min_minutes = float(cfg.get("min_valid_minutes", 30) or 0)
    measured_sec = max(0.0, duration - warm_span)   # 热身那段时间不算「测过多久」
    data_short = (min_minutes > 0 and measured_sec < min_minutes * 60.0)

    return {
        "session": {
            "id": session_id,
            "started_at": session.get("started_at"),
            "ended_at": session.get("ended_at"),
            "running": not session.get("ended_at"),
            "duration_sec": int(max(0, duration)),
            "rounds": total_rounds_seen,
            "local_abnormal_rounds": local_abn_rounds,
            "warmup_rounds": warm_rounds,
            "warmup_sec": int(warm_span),
            "warmup_active": bool(not ended and warm_span > 0
                                  and duration < warm_span),
            "measured_sec": int(measured_sec),
            "min_valid_minutes": min_minutes,
            "data_short": data_short,
            "data_short_badge": DATA_SHORT_BADGE if data_short else None,
            # v3：自动开测的 session 必须一眼看得出来
            "trigger": session.get("trigger") or "manual",
            "auto_started": bool(session.get("auto_started")
                                 or session.get("trigger") == "auto"),
            "conditions_unregistered": bool(session.get("conditions_unregistered")),
            "meta": session.get("meta") or {},
            "notes": session.get("notes") or [],
        },
        "period": period,
        "period_label": PERIOD_LABELS.get(period, period),
        "gate": {"period": gate_period, "period_label": PERIOD_LABELS.get(gate_period, gate_period),
                 "loss_pct_max": gate_max, "applies": gate_applies},
        "rows": rows,
    }


# ---------------------------------------------------------------- 一眼区（v2 界面）
# 只负责「取数 + 翻译成人话」，口径全部复用 compute_target，不新增任何计算方式。
JITTER_WORD_STABLE_BELOW = 5.0    # < 5 ms  → 稳
JITTER_WORD_SHAKY_ABOVE = 15.0    # > 15 ms → 抖得厉害；5–15 ms（含两端）→ 有点抖


def jitter_word(value: float | None) -> str | None:
    """把抖动数值翻成一个词。只描述抖动这一项，不做综合评级。"""
    if value is None:
        return None
    if value < JITTER_WORD_STABLE_BELOW:
        return "稳"
    if value <= JITTER_WORD_SHAKY_ABOVE:
        return "有点抖"
    return "抖得厉害"


# 排序规则（对应用户定的老规矩：稳定性优先于延迟），页面上一眼区上方明写同一套数字
LOSS_TIE_PCT = 0.5        # 丢包相差 < 0.5 个百分点 → 视为「打平」，改比抖动
JITTER_TIE_MS = 2.0       # v3.2：抖动相差 < 2ms → 视为「打平」，直接改比延迟中位
NUM_TIE_EPS = 0.05        # 延迟视为「还分不出」的数值容差
LATEST_FIRST_BADGE = "当前第一"


def _num(v) -> float:
    return float("inf") if v is None else float(v)


def _pick(row: dict, *names):
    """按顺序取第一个非 None 的字段值。

    v3.2 起排序/结论吃「全程」口径（字段名 session_*），
    老的 recent_* 字段仍然下发给外部看，同时兼容旧调用方只给 recent_* 的情况。
    """
    for n in names:
        if n in row and row.get(n) is not None:
            return row.get(n)
    for n in names:                     # 全都缺失/为 None 时，返回第一个存在的键值
        if n in row:
            return row.get(n)
    return None


def rank_targets(rows: list) -> list:
    """按「丢包 → 抖动 → 延迟中位」给非基准目标排名；基准不参加排序。

    v3.2 口径（用户拍板）：
      - 比的是**全程**数（当前 session 全部有效轮，剔除热身轮与本地异常轮），
        不再是近 10 轮——测 4 小时就按 4 小时的全部数据排。
      - 丢包打平带 < 0.5 个百分点（原规则保留）。
      - **抖动打平带 < 2ms**：抖动相差不到 2ms 视作打平，直接比延迟中位。

    返回排好序的列表，每项补充 rank / is_first / verdict。
    """
    ranked = [r for r in rows if r.get("role") != "benchmark" and r.get("has_data")]
    rest = [r for r in rows if not (r.get("role") != "benchmark" and r.get("has_data"))]

    def loss_of(r):
        return _num(_pick(r, "session_loss_pct", "recent_loss_pct"))

    def jitter_of(r):
        return _num(_pick(r, "session_jitter_ms", "recent_jitter_ms"))

    def median_of(r):
        return _pick(r, "session_latency_median", "recent_latency_median")

    # 本组最低延迟中位（用于「快，但丢包偏高」「又快又稳」）
    medians = [m for m in (median_of(r) for r in ranked) if m is not None]
    lowest_median = min(medians) if medians else None

    # 第一层：按丢包升序排好，再把「丢包打平」的切成一簇
    ordered = sorted(ranked, key=lambda r: (loss_of(r), str(r.get("name") or "")))
    clusters: list = []
    for r in ordered:
        if not clusters:
            clusters.append([r])
            continue
        anchor = loss_of(clusters[-1][0])
        if loss_of(r) - anchor < LOSS_TIE_PCT:   # 与簇首相差 < 0.5 个百分点 → 同一簇
            clusters[-1].append(r)
        else:
            clusters.append([r])

    # 第二层：簇内先比抖动，但抖动相差 < 2ms 算打平 → 打平的人再按延迟中位排
    def by_jitter_band(group: list) -> list:
        jordered = sorted(group, key=lambda r: (jitter_of(r), str(r.get("name") or "")))
        bands: list = []
        for r in jordered:
            if not bands:
                bands.append([r])
                continue
            anchor = jitter_of(bands[-1][0])
            if jitter_of(r) - anchor < JITTER_TIE_MS:   # 与带首相差 < 2ms → 打平
                bands[-1].append(r)
            else:
                bands.append([r])
        out = []
        for band in bands:
            out.extend(sorted(band, key=lambda r: (_num(median_of(r)),
                                                   str(r.get("name") or ""))))
        return out

    ranked = [r for c in clusters for r in by_jitter_band(c)]

    for i, r in enumerate(ranked):
        r["rank"] = i + 1
        r["is_first"] = (i == 0)
        loss = _pick(r, "session_loss_pct", "recent_loss_pct")
        jit = _pick(r, "session_jitter_ms", "recent_jitter_ms")
        med = median_of(r)
        is_fast = (med is not None and lowest_median is not None
                   and med <= lowest_median + NUM_TIE_EPS)
        if loss is not None and loss >= 5.0:
            verdict = "丢包太多"
        elif loss is not None and loss >= 2.0:
            verdict = "快，但丢包偏高" if is_fast else "丢包偏高"
        elif jit is not None and jit > JITTER_WORD_SHAKY_ABOVE:
            verdict = "抖得厉害"
        else:
            verdict = "又快又稳" if is_fast else "稳"
        r["verdict"] = verdict

    for r in rest:
        r["rank"] = None
        r["is_first"] = False
        if r.get("role") == "benchmark":
            r["verdict"] = None
            r["not_ranked_note"] = "标尺，不参评"
        elif not r.get("has_data"):
            r["verdict"] = None
            r["not_ranked_note"] = "本轮无数据，不参评"
        else:
            r["verdict"] = None
            r["not_ranked_note"] = "不参评"

    return ranked + rest


def latest_snapshot(session_id: str, cfg: dict, window: int = 10,
                    targets_fallback: list | None = None) -> dict:
    """一眼区数据：每个目标「现在多少 ms」+ 状态点 + 全程丢包 / 抖动 / 排序结论。

    两种口径各管一段，页面上已写明：
      - **大字延迟 = 最新那一轮**（「现在」多少 ms）、**状态点 = 当前这一轮**通/丢包/中断；
      - **排名、结论、卡片小字（丢包 / 抖动）= 全程**（当前 session 全部有效轮，
        剔除热身轮与本地异常轮，与下方统计账本同一口径）。
        v3.2 改：不再是「近 10 轮」——测 4 小时就按 4 小时的全部数据排。

    - 最新一轮取最后一条「非本地异常」记录所在的轮次（作废轮不上卡片，避免全红误判）
    - 大字延迟 = 该轮 ICMP 有效样本中位数（v3 起；v1/v2 用的是均值）
    - 全程丢包 / 抖动 = 该目标全部有效轮的丢包率、抖动均值（与账本同一函数）
    - 排序规则见 rank_targets；`recent_*` 字段仍按「近 N 轮」下发，供别处使用，含义未变
    - v3：热身期内卡片照常显示数字，但不排名、不给结论，整屏标「热身中，数据不算数」
    - v3：session 不满 min_valid_minutes 时，一眼区统一挂「数据还少，先别当真」
    """
    window = max(1, int(window or 10))
    session = store.find_session(session_id) if session_id else None
    targets = (session or {}).get("targets_snapshot") or (targets_fallback or [])
    period_sec = float(cfg.get("round_period_sec") or 10)
    warm_span = store.warmup_seconds(cfg)

    def is_warm(rec: dict) -> bool:
        # 只认记录自带的 warmup（v3 引擎写的）；老数据没有该字段 → 不算热身
        return bool(rec.get("warmup"))

    recs = list(store.iter_raw(session_id=session_id)) if session_id else []
    grouped: dict = {}
    for rec in recs:
        grouped.setdefault(rec.get("target_id"), []).append(rec)
    for rows in grouped.values():
        rows.sort(key=lambda r: (r.get("ts") or "", r.get("round") or 0))

    warmup_active = False
    measured_sec = 0.0
    data_short = False
    if session:
        started = store.parse_ts({"ts": session.get("started_at")})
        running = not session.get("ended_at")
        elapsed = ((store.now() if running else store.parse_ts({"ts": session["ended_at"]}))
                   - started).total_seconds()
        warmup_active = bool(running and warm_span > 0 and elapsed < warm_span)
        measured_sec = max(0.0, elapsed - warm_span)
        min_minutes = float(cfg.get("min_valid_minutes", 30) or 0)
        data_short = bool(min_minutes > 0 and measured_sec < min_minutes * 60.0)

    valid = [r for r in recs if not r.get("local_abnormal")]
    latest_round = latest_ts = latest_period = None
    latest_is_abnormal = False
    if recs:
        newest = max(recs, key=lambda r: (r.get("ts") or ""))
        latest_is_abnormal = bool(newest.get("local_abnormal"))
    if valid:
        newest_valid = max(valid, key=lambda r: (r.get("ts") or ""))
        latest_round = newest_valid.get("round")
        latest_ts = newest_valid.get("ts")
        latest_period = newest_valid.get("period")

    out_rows = []
    for meta in targets:
        tid = meta.get("id")
        own = grouped.get(tid, [])
        own_valid = [r for r in own if not r.get("local_abnormal")]
        cur = None
        for r in reversed(own_valid):
            if r.get("round") == latest_round:
                cur = r
                break

        # 热身期内为了「看得见在动」用热身数据展示；热身结束后热身轮不再进统计
        src = own_valid if warmup_active else [r for r in own_valid if not is_warm(r)]
        cur_src = cur if (warmup_active or not (cur and is_warm(cur))) else None

        # 这里只是「把这一轮/这几轮的数字显示出来」，热身剔除已在上面做完，
        # 所以展示口径显式关掉 warmup 过滤，免得热身期卡片上一片「—」。
        def _no_filter(_r):
            return False

        round_stats = (compute_target([cur_src], period_sec, store.parse_ts(cur_src),
                                      warmup=_no_filter) if cur_src else None)
        # 近 N 轮（老口径，字段含义不变，继续下发）
        recent = src[-window:]
        recent_stats = None
        if recent:
            win_end = store.parse_ts(recent[-1]) + timedelta(seconds=period_sec)
            recent_stats = compute_target(recent, period_sec, win_end, warmup=_no_filter)
        # v3.2 全程口径：当前 session 全部有效轮（剔除热身 + 本地异常），供排名/结论/卡片小字
        session_stats = None
        if src:
            sess_end = store.parse_ts(src[-1]) + timedelta(seconds=period_sec)
            session_stats = compute_target(src, period_sec, sess_end, warmup=_no_filter)

        if cur is None:
            state = "nodata"
        elif not cur.get("ok"):
            state = "down"
        elif ((cur.get("icmp") or {}).get("loss_pct") or 0) > 0:
            state = "loss"
        else:
            state = "ok"

        jitter = session_stats.get("jitter") if session_stats else None
        median = round_stats.get("latency_median") if round_stats else None
        out_rows.append({
            "target_id": tid,
            "name": meta.get("name") or tid,
            "ip": meta.get("ip"),
            "tcp_port": meta.get("tcp_port"),
            "role": meta.get("role") or "candidate",
            "has_data": cur is not None,
            "latency_ms": median,          # 兼容老字段名，值改为该轮中位数
            "latency_median_ms": median,
            "latency_mean_ms": round_stats.get("latency_mean") if round_stats else None,
            "round_loss_pct": round_stats.get("loss_pct") if round_stats else None,
            "state": state,
            "warmup": bool(warmup_active),
            # ---- 全程口径（v3.2：排名 / 结论 / 卡片小字都用这一组）----
            "session_rounds": session_stats.get("valid_rounds") if session_stats else 0,
            "session_loss_pct": session_stats.get("loss_pct") if session_stats else None,
            "session_jitter_ms": jitter,
            "session_latency_median": (session_stats.get("latency_median")
                                       if session_stats else None),
            "session_latency_p95": session_stats.get("latency_p95") if session_stats else None,
            # ---- 近 N 轮口径（老字段，含义未变，继续下发）----
            "window": window,
            "recent_rounds": len(recent),
            "recent_loss_pct": recent_stats.get("loss_pct") if recent_stats else None,
            "recent_jitter_ms": recent_stats.get("jitter") if recent_stats else None,
            "recent_latency_median": (recent_stats.get("latency_median")
                                      if recent_stats else None),
            "jitter_word": jitter_word(jitter),
            "round_ts": cur.get("ts") if cur else None,
        })

    if warmup_active:
        # 热身期不算数：不排名、不给结论，页面原话「热身中，数据不算数」
        for i, r in enumerate(out_rows):
            r["rank"] = None
            r["is_first"] = False
            r["verdict"] = None
            r["not_ranked_note"] = WARMUP_TEXT
            r["warmup"] = True
        ordered = out_rows
    else:
        ordered = rank_targets(out_rows)

    return {
        "session": session_id or None,
        "round": latest_round,
        "round_ts": latest_ts,
        "period": latest_period,
        "period_label": PERIOD_LABELS.get(latest_period or "", None),
        "round_is_abnormal": latest_is_abnormal,
        "running": bool(session and not session.get("ended_at")),
        "window": window,
        "now": store.iso(store.now()),
        "warmup": {
            "active": warmup_active,
            "minutes": round(warm_span / 60.0, 1),
            "text": WARMUP_TEXT,
        },
        "data_short": data_short,
        "data_short_badge": DATA_SHORT_BADGE if data_short else None,
        "measured_sec": int(measured_sec),
        "min_valid_minutes": float(cfg.get("min_valid_minutes", 30) or 0),
        "auto": {
            "trigger": (session or {}).get("trigger") or "manual",
            "is_auto": bool(session and (session.get("auto_started")
                                         or session.get("trigger") == "auto")),
            "badge": AUTO_BADGE,
            "conditions_unregistered": bool(session and session.get("conditions_unregistered")),
        },
        "rank_rule": {
            "scope": "session",              # v3.2：排名/结论吃全程口径
            "scope_label": "全程（本 session 全部有效轮）",
            "loss_tie_pct": LOSS_TIE_PCT,
            "jitter_tie_ms": JITTER_TIE_MS,
            "num_tie_eps": NUM_TIE_EPS,
            "first_badge": LATEST_FIRST_BADGE,
        },
        "targets": ordered,
    }


def series_for(session_id: str, period: str, target_id: str) -> dict:
    session = store.find_session(session_id)
    recs = [r for r in store.iter_raw(session_id=session_id)
            if r.get("target_id") == target_id and (period == "all" or r.get("period") == period)]
    recs.sort(key=lambda r: r.get("ts") or "")
    return build_series(recs, warmup=(lambda r: store.is_warmup(r, session, store.load_config()))
                        if session else None)


def all_series(session_id: str, period: str) -> dict:
    cfg = store.load_config()
    session = store.find_session(session_id)
    warm = (lambda r: store.is_warmup(r, session, cfg)) if session else None
    grouped: dict = {}
    for rec in store.iter_raw(session_id=session_id):
        if period != "all" and rec.get("period") != period:
            continue
        grouped.setdefault(rec.get("target_id"), []).append(rec)
    out = {}
    for tid, recs in grouped.items():
        recs.sort(key=lambda r: r.get("ts") or "")
        out[tid] = build_series(recs, warmup=warm)
    return out
