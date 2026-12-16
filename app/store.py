"""配置 / 目标 / session / 原始 JSONL 的读写层（标准库 only）。"""
from __future__ import annotations

import json
import os
import threading
from collections import OrderedDict
from datetime import datetime, timedelta

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE, "data")
TARGETS_FILE = os.path.join(BASE, "targets.json")
CONFIG_FILE = os.path.join(BASE, "config.json")
SESSIONS_FILE = os.path.join(BASE, "sessions.json")

_lock = threading.RLock()

DEFAULT_CONFIG = {
    "bind": "127.0.0.1",
    "port": 8898,
    "round_period_sec": 10,
    "icmp_count": 6,
    "ping_timeout_ms": 1000,
    "tcp_tries": 3,
    "tcp_timeout_ms": 2000,
    "gate": {"period": "evening", "loss_pct_max": 5.0},
    "periods": {"day": [6, 20], "evening": [20, 22], "night": [22, 6]},
    "recommended_minutes": 30,
    # v3：热身期（session 头 N 分钟）不计入任何统计，单独计数
    "warmup_minutes": 2,
    # v3：不满这个分钟数时，一眼区排名/结论统一挂「数据还少，先别当真」
    "min_valid_minutes": 30,
    # v3：晚高峰自动开测（默认关，用户打开才生效；不是开机自启）
    "auto_session": {
        "enabled": False,
        "start": "19:55",
        "stop": "22:05",
        "link": "未登记",
        "note": "自动开测，条件未登记",
    },
}


def now() -> datetime:
    return datetime.now().astimezone()


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _read_json(path: str, default):
    try:
        # utf-8-sig: 记事本/PowerShell 另存会带 BOM，别因此把用户改的 targets.json 判成坏了
        with open(path, "r", encoding="utf-8-sig") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default
    except json.JSONDecodeError:
        # 文件坏了：备份后回默认值，绝不静默覆盖用户数据
        backup = path + ".broken-" + datetime.now().strftime("%Y%m%d%H%M%S")
        try:
            os.replace(path, backup)
        except OSError:
            pass
        return default


def _write_json(path: str, payload) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


# ---------------------------------------------------------------- config
def load_config() -> dict:
    cfg = _read_json(CONFIG_FILE, None)
    if not isinstance(cfg, dict):
        cfg = {}
    merged = json.loads(json.dumps(DEFAULT_CONFIG))
    for k, v in cfg.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k].update(v)
        else:
            merged[k] = v
    return merged


# ---------------------------------------------------------------- targets
def load_targets() -> dict:
    data = _read_json(TARGETS_FILE, {"version": 1, "targets": []})
    if not isinstance(data, dict):
        data = {"version": 1, "targets": []}
    data.setdefault("targets", [])
    for t in data["targets"]:
        t.setdefault("role", "candidate")
        t.setdefault("profile", "")
        t.setdefault("tcp_port", None)
        if t.get("tcp_port") in ("", 0, "0"):
            t["tcp_port"] = None
        elif t.get("tcp_port") is not None:
            t["tcp_port"] = int(t["tcp_port"])
    return data


def save_targets(data: dict) -> None:
    with _lock:
        _write_json(TARGETS_FILE, data)


def benchmark_target(targets: list) -> dict | None:
    for t in targets:
        if t.get("role") == "benchmark":
            return t
    for t in targets:
        if t.get("ip") == "223.5.5.5":
            return t
    return None


# ---------------------------------------------------------------- sessions
def load_sessions() -> list:
    data = _read_json(SESSIONS_FILE, {"sessions": []})
    if isinstance(data, list):
        data = {"sessions": data}
    return data.get("sessions", [])


def save_sessions(sessions: list) -> None:
    with _lock:
        _write_json(SESSIONS_FILE, {"sessions": sessions})


def find_session(session_id: str) -> dict | None:
    for s in load_sessions():
        if s.get("id") == session_id:
            return s
    return None


def update_session(session_id: str, **fields) -> dict | None:
    with _lock:
        sessions = load_sessions()
        for s in sessions:
            if s.get("id") == session_id:
                s.update(fields)
                save_sessions(sessions)
                return s
    return None


# ---------------------------------------------------------------- raw jsonl
def data_file(dt: datetime) -> str:
    os.makedirs(DATA_DIR, exist_ok=True)
    return os.path.join(DATA_DIR, dt.strftime("%Y-%m-%d") + ".jsonl")


def append_lines(lines: list) -> None:
    """把一轮的原始记录追加到当天文件；追加写，永不覆盖。"""
    if not lines:
        return
    dt = now()
    path = data_file(dt)
    with _lock, open(path, "a", encoding="utf-8", newline="\n") as fh:
        for line in lines:
            fh.write(json.dumps(line, ensure_ascii=False, separators=(",", ":")))
            fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())


# 追加式增量缓存：data\YYYY-MM-DD.jsonl 只追加、永不覆盖（append_lines 用 "a" + fsync），
# 所以同一个文件只需解析「上次之后新增的那段字节」。
# 缓存条目 = (已解析的记录列表, 已解析到的字节偏移, 上次看到的文件大小, 上次 mtime_ns)。
# 文件变短或偏移对不上 → 整份重读，不会拿到脏数据。
_raw_cache: "OrderedDict[str, tuple]" = OrderedDict()
_RAW_CACHE_MAX = 6            # 只热存最近几个文件，别把整段历史常驻内存
_cache_lock = threading.RLock()


def _parse_block(chunk: bytes) -> list:
    out = []
    for raw in chunk.split(b"\n"):
        raw = raw.strip()
        if not raw:
            continue
        try:
            out.append(json.loads(raw.decode("utf-8")))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue    # 半行/坏行：跳过，不影响其余记录
    return out


def load_records(path: str) -> list:
    """读出一个 jsonl 文件的全部记录（带追加式增量缓存）。返回的列表是共享对象，调用方只读。"""
    with _cache_lock:
        try:
            st = os.stat(path)
        except OSError:
            _raw_cache.pop(path, None)
            return []
        size, mtime = st.st_size, st.st_mtime_ns
        ent = _raw_cache.get(path)
        if ent is not None and ent[1] <= size:
            records, parsed = ent[0], ent[1]
            if parsed == size:            # 追加写：偏移追平即已读全
                _raw_cache.move_to_end(path)
                _raw_cache[path] = (records, parsed, size, mtime)
                return records
            try:
                with open(path, "rb") as fh:
                    fh.seek(parsed)
                    tail = fh.read()
            except OSError:
                _raw_cache.pop(path, None)
                return []
            cut = tail.rfind(b"\n")       # 末尾没换行 = 可能刚写半行，留给下次
            if cut >= 0:
                records.extend(_parse_block(tail[:cut + 1]))
                parsed += cut + 1
            _raw_cache[path] = (records, parsed, size, mtime)
            _raw_cache.move_to_end(path)
            return records
        # 新文件 / 变短 / 缓存作废 → 全量重读
        try:
            with open(path, "rb") as fh:
                blob = fh.read()
        except OSError:
            return []
        records = _parse_block(blob)
        nl = blob.rfind(b"\n")
        _raw_cache[path] = (records, nl + 1 if nl >= 0 else 0, size, mtime)
        _raw_cache.move_to_end(path)
        while len(_raw_cache) > _RAW_CACHE_MAX:
            _raw_cache.popitem(last=False)
        return records


def cache_clear() -> None:
    with _cache_lock:
        _raw_cache.clear()


def session_dates(session_id: str) -> set | None:
    """该 session 可能写到哪几个日期文件里（跨零点的 session 会覆盖两天以上）。
    找不到这个 session 就返回 None，表示「不裁剪，全扫」——宁可慢，不要漏数据。"""
    target = None
    for s in load_sessions():
        if s.get("id") == session_id:
            target = s
            break
    if not target:
        return None
    try:
        start = datetime.fromisoformat(target["started_at"])
    except (KeyError, TypeError, ValueError):
        return None
    try:
        end = datetime.fromisoformat(target["ended_at"]) if target.get("ended_at") else now()
    except (TypeError, ValueError):
        end = now()
    if end < start:
        start, end = end, start
    days = set()
    cursor = start
    for _ in range(400):                  # 防呆上限，够覆盖任何现实 session
        days.add(cursor.strftime("%Y-%m-%d"))
        if cursor.date() >= end.date():
            break
        cursor += timedelta(days=1)
    days.add(end.strftime("%Y-%m-%d"))
    return days


def iter_raw(session_id: str | None = None, date_prefix: str | None = None):
    # 只查某个 session 时，先按它的起止日期把无关的日文件剪掉：
    # 历史攒到几十 MB 之后，这一步就是「每个请求扫全史」和「只扫那几天」的差别。
    allowed = session_dates(session_id) if session_id else None
    if not os.path.isdir(DATA_DIR):
        return
    for name in sorted(os.listdir(DATA_DIR)):
        if not name.endswith(".jsonl"):
            continue
        if date_prefix and not name.startswith(date_prefix):
            continue
        if allowed is not None and name[:-6] not in allowed:
            continue
        path = os.path.join(DATA_DIR, name)
        try:
            records = load_records(path)
        except Exception:
            continue
        for rec in records:
            if session_id and rec.get("session") != session_id:
                continue
            yield rec


def period_of(dt: datetime, cfg: dict) -> str:
    """时段归属：白天 / 晚高峰 20:00–22:00 / 深夜。"""
    h = dt.hour + dt.minute / 60.0
    evening = cfg["periods"]["evening"]
    if evening[0] <= h < evening[1]:
        return "evening"
    day = cfg["periods"]["day"]
    if day[0] <= h < day[1]:
        return "day"
    return "night"


def parse_ts(rec: dict) -> datetime:
    try:
        return datetime.fromisoformat(rec["ts"])
    except (KeyError, ValueError):
        return now()


def session_bounds(session: dict) -> tuple[datetime, datetime]:
    start = datetime.fromisoformat(session["started_at"])
    end_raw = session.get("ended_at")
    end = datetime.fromisoformat(end_raw) if end_raw else now()
    return start, end + timedelta(seconds=1)


# ---------------------------------------------------------------- 热身（v3）
def warmup_seconds(cfg: dict) -> float:
    """session 头多少秒算热身（不计入统计）。默认 2 分钟。"""
    try:
        minutes = float(cfg.get("warmup_minutes", 2) or 0)
    except (TypeError, ValueError):
        minutes = 2.0
    return max(0.0, minutes) * 60.0


def is_warmup(rec: dict, session: dict, cfg: dict) -> bool:
    """该条记录是否落在 session 头部热身窗口里。

    判定顺序：
      1. 记录自己带 `warmup` 字段（v3 引擎写盘时按启动时间算好）→ 直接用它；
      2. 老数据（v1/v2 引擎写的，没有该字段）→ **不算热身**。

    第 2 条是刻意的：v1/v2 时代交付过的 session，统计数字已经按当时的账对外给过。
    v3 只对「v3 之后采到的数据」执行热身剔除，不回头改历史 session 的账
    （`data\\` 文件本身也一个字节没动）。这样老报告重算出来还是原来的数。
    """
    if "warmup" in rec:
        return bool(rec.get("warmup"))
    return False



def reconcile_unfinished() -> list:
    """服务启动时收尾：上次进程被杀/崩溃留下的未结束 session 标记为中断。

    不删数据，只在 session 里写 ended_at（取当天数据文件里该 session 最后一条记录的时间）
    和一条备注，避免界面上出现一个永远「进行中」、时长无限增长的幽灵 session。
    """
    sessions = load_sessions()
    changed = []
    for s in sessions:
        if s.get("ended_at"):
            continue
        last = None
        for rec in iter_raw(session_id=s.get("id")):
            last = rec.get("ts") or last
        end_ts = last or now().isoformat(timespec="seconds")
        s["ended_at"] = end_ts
        s.setdefault("notes", []).append({
            "ts": end_ts,
            "text": "服务进程退出，session 被自动收尾（最后一条记录时间作为结束时间）。",
        })
        s["interrupted"] = True
        changed.append(s)
    if changed:
        save_sessions(sessions)
    return changed
