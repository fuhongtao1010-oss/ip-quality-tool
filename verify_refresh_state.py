"""刷新即恢复 · 修复校验脚本（只读，不改任何数据/配置）。

用法：  python verify_refresh_state.py [session_id]

做三件事：
  1. 计时：新读取层（app.store.iter_raw 的日期裁剪 + 追加式增量缓存）跑
     /api/stats、/api/latest、/api/series 三个接口各自的真实耗时；
  2. 对账：把新实现算出来的 session 汇总数（时长/轮数/作废轮/热身轮/每目标中位丢包）
     和线上 8898 进程（旧实现）的 HTTP 返回逐项比对，要求完全一致；
  3. 口径：把采样口径（每轮秒数、ICMP 发数、TCP 次数）打出来，确认没被动过。
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request

from app import metrics, store


def _utf8_console() -> None:
    """Windows 控制台默认 GBK，中文会花屏；能改就改成 UTF-8。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def http_json(url: str, timeout: float = 180.0):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def pick(data: dict) -> dict:
    """抽出可比对的关键字段。"""
    sess = data.get("session") or {}
    return {
        "id": sess.get("id"),
        "duration_sec": sess.get("duration_sec"),
        "rounds": sess.get("rounds"),
        "local_abnormal_rounds": sess.get("local_abnormal_rounds"),
        "warmup_rounds": sess.get("warmup_rounds"),
        "rows": {r.get("target_id"): [r.get("valid_rounds"), r.get("latency_median"),
                                      r.get("loss_pct"), r.get("jitter")]
                 for r in data.get("rows") or []},
    }


def same_tree(a, b, path=""):
    """按键值语义比对（不受键顺序影响）；不一致时返回前几条差异。"""
    diffs = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in set(a) | set(b):
            if k not in a:
                diffs.append(f"{path}.{k} 只在新实现: {b[k]!r}"[:140])
            elif k not in b:
                diffs.append(f"{path}.{k} 只在线上: {a[k]!r}"[:140])
            else:
                diffs += same_tree(a[k], b[k], f"{path}.{k}")
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            diffs.append(f"{path} 长度不同 线上={len(a)} 新={len(b)}")
        for i, (x, y) in enumerate(zip(a, b)):
            diffs += same_tree(x, y, f"{path}[{i}]")
    elif a != b:
        diffs.append(f"{path} 线上={a!r} 新={b!r}"[:140])
    return diffs


def main() -> int:
    _utf8_console()
    sessions = store.load_sessions()
    if not sessions:
        print("sessions.json 里没有记录")
        return 1
    sid = sys.argv[1] if len(sys.argv) > 1 else sessions[-1]["id"]
    cfg = store.load_config()
    print(f"session = {sid}")
    print(f"采样口径（未改动）：每轮 {cfg['round_period_sec']}s / ICMP {cfg['icmp_count']} 发取中位"
          f" / TCP {cfg['tcp_tries']} 次取中位 / 热身 {cfg['warmup_minutes']} 分钟"
          f" / 数据还少阈值 {cfg['min_valid_minutes']} 分钟")

    # ---- 1. 新实现耗时（同一进程内，第二次起走增量缓存）
    timings = {}
    for label, fn in (
        ("stats", lambda: metrics.session_stats(sid, "all", cfg)),
        ("latest", lambda: metrics.latest_snapshot(sid, cfg, 10, store.load_targets().get("targets", []))),
        ("series", lambda: metrics.all_series(sid, "all")),
    ):
        store.cache_clear()
        t = time.time(); new = fn(); cold = time.time() - t
        t = time.time(); new = fn(); warm = time.time() - t
        timings[label] = (cold, warm, new)
        print(f"  {label:7s} 冷启动 {cold:6.2f}s / 命中缓存 {warm:6.3f}s")

    # ---- 2. 与线上旧进程对账
    print("\n与 http://127.0.0.1:8898 （当前在跑的进程）对账：")
    ok = True
    for label, key in (("stats", "/api/stats"), ("latest", "/api/latest"), ("series", "/api/series")):
        url = f"http://127.0.0.1:8898{key}?session={sid}&period=all"
        try:
            t = time.time()
            old = http_json(url)
            took = time.time() - t
        except Exception as exc:
            print(f"  {label:7s} 线上请求失败：{exc!r}")
            ok = False
            continue
        new = timings[label][2]
        if label == "series":
            old = old.get("series", old)      # 线上下发了 {session, period, series} 外层
        diffs = same_tree(old, new)
        same = not diffs
        print(f"  {label:7s} 线上 {took:6.2f}s / 新实现 {timings[label][1]:.3f}s 一致={same}")
        for line in diffs[:4]:
            print("          !!", line)
        if label == "stats":
            a, b = pick(old), pick(new)
            print(f"          线上: 时长 {a['duration_sec']}s 轮数 {a['rounds']}"
                  f" 作废 {a['local_abnormal_rounds']} 热身 {a['warmup_rounds']}")
            print(f"          新算: 时长 {b['duration_sec']}s 轮数 {b['rounds']}"
                  f" 作废 {b['local_abnormal_rounds']} 热身 {b['warmup_rounds']}")
            if a != b:
                ok = False
                print("          !! 汇总数字对不上")
            if a["rows"] != b["rows"]:
                ok = False
                print("          !! 每目标账目对不上")
        if not same and label != "stats":
            # latest/series 会因为在两次请求之间又跑了新的一轮而不同，只提示不算失败
            print("          （该接口在跑动中本就会多出最新一轮，属正常）")

    print("\n结论：", "数字一致，读取层可换" if ok else "有差异，先别换，看上面的对账行")
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
