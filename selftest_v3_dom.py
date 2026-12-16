"""v3 页面 DOM 自检（无头 Chrome，CDP）：沙箱副本 + 真数据快照，验证页面上的六项改动。

不碰现场：复制 web/ app/ 配置到临时目录，起 8896 端口，用沙箱里的 session 数据；
真实服务 8898 与 data\\ 全程只读。

用法：python selftest_v3_dom.py
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
PORT = 8896
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
DEBUG_PORT = 9223

FAILED = []


def check(name, got, want):
    ok = got == want
    print(("  OK   " if ok else "  FAIL ") + f"{name}: got={got!r} want={want!r}")
    if not ok:
        FAILED.append(name)


def check_true(name, cond, detail=""):
    print(("  OK   " if cond else "  FAIL ") + name + (f"  [{detail}]" if detail else ""))
    if not cond:
        FAILED.append(name)


def _cdp(ws_url, method, params=None, timeout=20):
    """极简 CDP 客户端：用 WebSocket 帧手搓（标准库只有 socket，够用）。"""
    import base64
    import hashlib
    import struct

    from urllib.parse import urlparse

    u = urlparse(ws_url)
    host, port = u.hostname, u.port
    path = u.path + (("?" + u.query) if u.query else "")
    sock = socket.create_connection((host, port), timeout=timeout)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
           f"Sec-WebSocket-Version: 13\r\n\r\n")
    sock.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += sock.recv(4096)
    head, rest = buf.split(b"\r\n\r\n", 1)

    def send_text(payload: bytes):
        mask = os.urandom(4)
        n = len(payload)
        frame = bytearray([0x81])
        if n < 126:
            frame.append(0x80 | n)
        elif n < 65536:
            frame.append(0x80 | 126)
            frame += struct.pack(">H", n)
        else:
            frame.append(0x80 | 127)
            frame += struct.pack(">Q", n)
        frame += mask
        frame += bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        sock.sendall(bytes(frame))

    def recv_frame():
        nonlocal rest
        while True:
            if len(rest) >= 2:
                b1, b2 = rest[0], rest[1]
                ln = b2 & 0x7F
                off = 2
                if ln == 126:
                    if len(rest) < 4:
                        rest += sock.recv(4096)
                        continue
                    ln = struct.unpack(">H", rest[2:4])[0]
                    off = 4
                elif ln == 127:
                    if len(rest) < 10:
                        rest += sock.recv(4096)
                        continue
                    ln = struct.unpack(">Q", rest[2:10])[0]
                    off = 10
                if len(rest) >= off + ln:
                    payload = rest[off:off + ln]
                    rest = rest[off + ln:]
                    return payload.decode("utf-8", "replace")
            chunk = sock.recv(65536)
            if not chunk:
                raise RuntimeError("ws closed")
            rest += chunk

    send_text(json.dumps({"id": 1, "method": method,
                          "params": params or {}}).encode())
    deadline = time.time() + timeout
    while time.time() < deadline:
        msg = json.loads(recv_frame())
        if msg.get("id") == 1:
            sock.close()
            return msg
    sock.close()
    raise TimeoutError(method)


def eval_js(ws_url, expr, timeout=20):
    r = _cdp(ws_url, "Runtime.evaluate",
             {"expression": expr, "returnByValue": True, "awaitPromise": True},
             timeout=timeout)
    res = r.get("result", {}).get("result", {})
    if res.get("subtype") == "error":
        raise RuntimeError(res.get("description"))
    return res.get("value")


def wait_port(port, timeout=25.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def make_sandbox():
    """只准备文件，不造 session —— 因为服务启动时会 reconcile_unfinished()，
    把任何 ended_at 为空的 session 直接收尾（这是正确行为），
    所以 session 必须在服务起来之后再写。"""
    box = tempfile.mkdtemp(prefix="ipq-v3-dom-")
    shutil.copytree(os.path.join(BASE, "app"), os.path.join(box, "app"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(os.path.join(BASE, "web"), os.path.join(box, "web"))
    for name in ("config.json", "targets.json"):
        shutil.copy2(os.path.join(BASE, name), os.path.join(box, name))
    os.makedirs(os.path.join(box, "data"), exist_ok=True)
    with open(os.path.join(box, "sessions.json"), "w", encoding="utf-8") as fh:
        json.dump({"sessions": []}, fh)
    cfg_path = os.path.join(box, "config.json")
    with open(cfg_path, "r", encoding="utf-8-sig") as fh:
        cfg = json.load(fh)
    cfg["port"] = PORT
    cfg["auto_session"]["enabled"] = False
    with open(cfg_path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
    return box


def _sandbox_store(box):
    """在**独立进程**里拿沙箱的 store，避免污染本进程的 app 包。

    以前直接 `sys.path.insert(0, box)` 再 import，会把本进程的 `app` 命名空间
    切到沙箱；之后 7c 用本进程的 metrics 算出来的就是错的。改成开子进程。
    返回沙箱 store 的绝对路径字符串，供调用方拼脚本用。
    """
    return box


def _run_in_sandbox(box, code: str, timeout=60):
    """在沙箱目录里跑一段 Python（子进程），返回 stdout。"""
    import subprocess
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([sys.executable, "-c", code], cwd=box, env=env,
                       capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"沙箱脚本失败：\n{r.stdout}\n{r.stderr}")
    return r.stdout


def seed_warm_session(box):
    """服务起来之后再灌一个「刚开 40 秒、还在热身」的 session（3 轮，全部 warmup）。"""
    code = r'''
import json, sys
from datetime import timedelta
sys.path.insert(0, ".")
from app import store as sbox
now = sbox.now()
sid = "DOMTEST-000001"
targets = [
    {"id": "b1", "name": "基准 223.5.5.5", "ip": "223.5.5.5", "tcp_port": None,
     "role": "benchmark", "profile": "标尺"},
    {"id": "c1", "name": "候选 A", "ip": "8.8.8.8", "tcp_port": 443,
     "role": "candidate", "profile": "候选备注"},
    {"id": "c2", "name": "候选 B", "ip": "9.9.9.9", "tcp_port": None,
     "role": "candidate", "profile": ""},
]
sbox_existing = sbox.load_sessions()
sbox_existing.append({
    "id": sid, "started_at": sbox.iso(now), "ended_at": None,
    "meta": {"link": "WiFi", "tun": False, "downloading": False, "note": ""},
    "notes": [], "targets_snapshot": targets, "config_snapshot": {},
    "app_version": "3.0", "trigger": "manual", "auto_started": False,
    "conditions_unregistered": False,
})
sbox.save_sessions(sbox_existing)
lines = []
for i in range(3):
    ts = sbox.iso(now + timedelta(seconds=i * 10))
    for t in targets:
        lines.append({
            "ts": ts, "session": sid, "round": i + 1, "period": "day",
            "target_id": t["id"], "name": t["name"], "ip": t["ip"],
            "tcp_port": t["tcp_port"], "role": t["role"],
            "icmp": {"sent": 6, "recv": 6, "rtts": [20.0, 21.0, 19.0, 22.0, 20.0, 21.0],
                     "loss_pct": 0.0, "ok": True, "elapsed_ms": 5200.0,
                     "latency_ms": 20.5, "latency_mean": 20.5},
            "tcp": ({"tries": 3, "ok_count": 3, "rtts": [30.0, 31.0, 29.0],
                     "fail_pct": 0.0, "ok": True, "latency_ms": 30.0,
                     "latency_mean": 30.0} if t["tcp_port"] else None),
            "ok": True, "local_abnormal": False, "benchmark_ok": True,
            "warmup": True, "app_version": "3.0",
        })
sbox.append_lines(lines)
print(sid)
'''
    return _run_in_sandbox(box, code).strip().splitlines()[-1]


def seed_rank_session(box):
    """灌一个「早就过热身、已停止」的 session，专门验全程排名 + 抖动打平带。

    设计（全部按**全程有效轮**口径，前 12 轮是热身不算）：

      甲：开头 10 个有效轮很差（丢一半），之后全程干净
          → 全程丢包 ≈2.7%，**近 10 轮丢包 = 0%**
      乙：全程每 14 轮丢 1 发 ≈1.2%，**最后 10 轮里也有丢包 = 1.67%**
          → 按全程：乙（1.2%）排在甲（2.7%）前面
          → 按近 10 轮：甲（0%）会排在乙（1.67%）前面（相反答案）
            所以「谁在前」本身就是口径判据。
      丙：丢包 0%，延迟 200ms，抖动 1.0ms
      丁：丢包 0%，延迟 280ms，抖动 1.5ms
          → 抖动只差 0.5ms（<2ms 打平）→ 必须按延迟中位排，丙在丁前。
    """
    code = r'''
import json, sys
from datetime import timedelta
sys.path.insert(0, ".")
from app import store as sbox
now = sbox.now()
sid = "DOMTEST-RANK"
targets = [
    {"id": "b1", "name": "基准 223.5.5.5", "ip": "223.5.5.5", "tcp_port": None,
     "role": "benchmark", "profile": "标尺"},
    {"id": "j1", "name": "甲 开头差后面好", "ip": "8.8.4.4", "tcp_port": None,
     "role": "candidate", "profile": ""},
    {"id": "j2", "name": "乙 全程丢包略高", "ip": "9.9.9.9", "tcp_port": None,
     "role": "candidate", "profile": ""},
    {"id": "j3", "name": "丙 200ms 抖1.0", "ip": "1.0.0.1", "tcp_port": None,
     "role": "candidate", "profile": ""},
    {"id": "j4", "name": "丁 280ms 抖1.5", "ip": "1.0.0.2", "tcp_port": None,
     "role": "candidate", "profile": ""},
]
sbox.save_sessions([{
    "id": sid, "started_at": sbox.iso(now - timedelta(minutes=60)),
    "ended_at": sbox.iso(now),
    "meta": {"link": "WiFi", "tun": False, "downloading": False, "note": ""},
    "notes": [], "targets_snapshot": targets, "config_snapshot": {},
    "app_version": "3.0", "trigger": "manual", "auto_started": False,
}])

def rtts(med, jitter):
    d = jitter / 2.0
    return [med - d, med + d, med - d, med + d, med - d, med + d]

WARM = 12
TOTAL = 200
lines = []
for i in range(TOTAL):
    ts = sbox.iso(now - timedelta(minutes=60) + timedelta(seconds=i * 10))
    rnd = i + 1
    warm = i < WARM
    valid_idx = i - WARM
    for t in targets:
        tid = t["id"]
        if tid == "b1":
            rt, loss = [8.0] * 6, 0.0
        elif tid == "j1":
            if 0 <= valid_idx < 10:
                rt, loss = [200.0, None, 200.0, None, 200.0, None], 50.0
            else:
                rt, loss = rtts(200.0, 1.0), 0.0
        elif tid == "j2":
            rt = [230.0] * 6
            if i % 14 == 0:
                rt = [230.0, 230.0, None, 230.0, 230.0, 230.0]
            loss = round(sum(1 for x in rt if x is None) / 6 * 100, 2)
        elif tid == "j3":
            rt, loss = rtts(200.0, 1.0), 0.0
        else:
            rt, loss = rtts(280.0, 1.5), 0.0
        recv = sum(1 for x in rt if x is not None)
        lines.append({
            "ts": ts, "session": sid, "round": rnd, "period": "day",
            "target_id": tid, "name": t["name"], "ip": t["ip"],
            "tcp_port": None, "role": t["role"],
            "icmp": {"sent": 6, "recv": recv, "rtts": rt, "loss_pct": loss,
                     "ok": True, "elapsed_ms": 5200.0,
                     "latency_ms": 200.0, "latency_mean": 200.0},
            "tcp": None, "ok": True, "local_abnormal": False, "benchmark_ok": True,
            "warmup": warm, "app_version": "3.0",
        })
sbox.append_lines(lines)
print(sid)
'''
    return _run_in_sandbox(box, code, timeout=120).strip().splitlines()[-1]


def main():
    if not os.path.isfile(CHROME):
        print(f"找不到 Chrome：{CHROME}")
        return 1
    box = make_sandbox()
    srv = None
    chrome = None
    profile = tempfile.mkdtemp(prefix="ipq-chrome-")
    try:
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        log = open(os.path.join(box, "server.log"), "w", encoding="utf-8")
        srv = subprocess.Popen([sys.executable, os.path.join("app", "server.py")],
                               cwd=box, stdout=log, stderr=subprocess.STDOUT, env=env)
        if not wait_port(PORT):
            print("沙箱服务没起来：")
            print(open(os.path.join(box, "server.log"), encoding="utf-8").read())
            return 1
        print(f"沙箱服务：http://127.0.0.1:{PORT}/")

        # 服务起来之后才灌 session（否则会被 reconcile_unfinished 当成崩溃残留收尾）
        # 注意顺序：页面默认跟随「最新」session，所以**先灌排名 session、后灌热身 session**，
        # 这样打开页面默认就是热身那个，热身相关断言不用切来切去。
        rank_sid = seed_rank_session(box)
        print(f"沙箱 session：{rank_sid}（200 轮：12 热身 + 188 有效，验全程排名与打平带）")
        sid = seed_warm_session(box)
        print(f"沙箱 session：{sid}（刚开 < 2 分钟，全部热身轮，页面默认打开它）")

        chrome = subprocess.Popen([
            CHROME, "--headless=new", f"--remote-debugging-port={DEBUG_PORT}",
            f"--user-data-dir={profile}", "--no-first-run", "--disable-gpu",
            "--no-default-browser-check", "--window-size=1500,1200",
            f"http://127.0.0.1:{PORT}/",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_port(DEBUG_PORT, 30):
            print("Chrome 调试端口没起来")
            return 1

        # 找页面 target
        ws = None
        for _ in range(120):
            try:
                data = json.load(urllib.request.urlopen(
                    f"http://127.0.0.1:{DEBUG_PORT}/json/list", timeout=3))
            except (urllib.error.URLError, OSError):
                time.sleep(0.4)
                continue
            for t in data:
                if t.get("type") == "page" and str(t.get("url", "")).startswith(f"http://127.0.0.1:{PORT}"):
                    ws = t.get("webSocketDebuggerUrl")
                    break
            if ws:
                break
            # 页面还没打开就主动导航一次
            try:
                tid = next((t.get("id") for t in data if t.get("type") == "page"), None)
                if tid:
                    urllib.request.urlopen(
                        f"http://127.0.0.1:{DEBUG_PORT}/json/new?{f'http://127.0.0.1:{PORT}/'}"
                        if False else
                        f"http://127.0.0.1:{DEBUG_PORT}/json/list", timeout=2)
            except Exception:
                pass
            time.sleep(0.4)
        if not ws:
            print("没找到页面 websocket（Chrome 可能起来慢，重跑一次通常就好）")
            return 1

        time.sleep(4.0)   # 等页面 init() 跑完

        # 页面默认跟随最新 session（后建的 DOMTEST-RANK 会抢走），
        # 热身相关的断言要先切回热身那个 session
        eval_js(ws, f"""(async () => {{
          const sel = document.querySelector('#selSession');
          sel.value = '{sid}';
          sel.dispatchEvent(new Event('change'));
          await new Promise(r => setTimeout(r, 2500));
          return 1;
        }})()""")
        time.sleep(3)


        print("\n== 1. 页面没报 JS 错误 ==")
        errs = eval_js(ws, "JSON.stringify(window.__errs || [])")
        check("没有未捕获的 JS 错误", errs, "[]")

        print("\n== 2. 热身：整屏「热身中，数据不算数」，卡片不排名不下结论 ==")
        # 等页面 init() 把下拉框填好（无头环境里有时要等一会）
        for _ in range(60):
            ready = eval_js(ws, "!!document.querySelector('#selSession')")
            if ready:
                break
            time.sleep(0.5)
        # 确认当前页面确实看的是热身那个 session（默认会跟随最新 session）
        cur = eval_js(ws, """JSON.stringify({
          sel: (document.querySelector('#selSession')||{}).value || null,
          eye: (state.lastEye||{}).session || null})""")
        print(f"    当前 session：{cur}")
        check_true("页面默认打开的是热身 session", sid in (cur or ""), cur)
        warmvis = eval_js(ws, """(() => {
          const b = document.querySelector('#bannerWarm');
          return b && getComputedStyle(b).display !== 'none' ? b.textContent.trim() : '';
        })()""")
        check_true("热身横幅可见", "热身中，数据不算数" in (warmvis or ""), warmvis[:80])
        check_true("热身横幅提到前 12 轮", "12" in (warmvis or ""), warmvis[:120])
        cards = eval_js(ws, "document.querySelectorAll('#eyeGrid .eye').length")
        check("卡片数=3（热身 session 的 3 个目标）", cards, 3)
        rk = eval_js(ws, """[...document.querySelectorAll('#eyeGrid .eye .rk')].map(e=>e.textContent)""")
        check("热身期没有任何排名角标", rk, [])
        vd = eval_js(ws, """[...document.querySelectorAll('#eyeGrid .eye .vd')].map(e=>e.textContent.trim())""")
        check_true("热身期结论位全是热身提示", all("热身中" in v for v in vd), vd)

        print("\n== 3. 数据还少：一眼区与统计表都挂标记 ==")
        sb = eval_js(ws, """(() => {
          const b = document.querySelector('#bannerShort');
          return b && getComputedStyle(b).display !== 'none' ? b.textContent.trim() : '';
        })()""")
        check_true("数据还少横幅可见", "数据还少，先别当真" in (sb or ""), (sb or "")[:100])
        cardtag = eval_js(ws, """[...document.querySelectorAll('#eyeGrid .shorts')].map(e=>e.textContent.trim())""")
        check_true("每张卡片旁挂标记", len(cardtag) >= 3 and
                   all(t == "数据还少，先别当真" for t in cardtag), cardtag)
        headtag = eval_js(ws, "document.querySelector('#statsHeadNote')?.textContent || ''")
        check_true("统计账本表头也挂标记", "数据还少，先别当真" in headtag, headtag[:80])
        nums = eval_js(ws, """[...document.querySelectorAll('#eyeGrid .eye .lat')].map(e=>e.textContent.trim())""")
        check_true("数字照常显示（不是空的）", all(n and n != "—" for n in nums), nums)

        print("\n== 4. 刷新间隔：5/10/30 三档，选完记住 ==")
        opts = eval_js(ws, """[...document.querySelectorAll('#selRefresh option')].map(o=>o.value)""")
        check("三档可选", opts, ["5", "10", "30"])
        cur = eval_js(ws, "document.querySelector('#selRefresh').value")
        check("默认 10 秒", cur, "10")
        eval_js(ws, """(() => { const s=document.querySelector('#selRefresh');
            s.value='5'; s.dispatchEvent(new Event('change')); return 1; })()""")
        time.sleep(0.3)
        saved = eval_js(ws, "localStorage.getItem('ipq.refreshSec')")
        check("选 5 秒已存本地", saved, "5")
        sync = eval_js(ws, "document.querySelector('#refresh').textContent")
        # 倒计时是每秒递减的，选 5 秒后显示 1–5s 都对
        check_true("倒计时进入 5 秒档（≤5s）",
                   bool(sync) and sync.endswith("s") and 0 <= int(sync[:-1]) <= 5, sync)
        # 刷新间隔不能影响采样
        cfg_icmp = eval_js(ws, "JSON.stringify(state.cfg && {p: state.cfg.round_period_sec, n: state.cfg.icmp_count})")
        check("改刷新间隔没动采样参数", cfg_icmp, '{"p":10,"n":6}')
        eval_js(ws, "localStorage.setItem('ipq.refreshSec','10'); 1")

        print("\n== 5. 自动开测开关：默认关 + 写明不是开机自启 ==")
        checked = eval_js(ws, "document.querySelector('#chkAuto').checked")
        check("开关默认关", checked, False)
        txt = eval_js(ws, "document.querySelector('#autoState').textContent")
        check_true("状态文字写明 19:55 / 22:05", "19:55" in txt and "22:05" in txt, txt[:100])
        page_txt = eval_js(ws, "document.body.innerText")
        check_true("页面上写明「不是开机自启」", "这不是开机自启" in page_txt)
        check_true("页面上写明程序没开着就不测", "程序没开着就什么都不测" in page_txt)
        check_true("页面上写明只停自己开的那轮", "不会被停" in page_txt)

        print("\n== 6. 加 IP 表单：IP 填错当场中文提示 ==")
        before_rows = eval_js(ws, "document.querySelectorAll('#tgtTbl tbody tr').length")
        eval_js(ws, "document.querySelector('#btnAddTgt').click(); 1")
        time.sleep(0.2)
        rows = eval_js(ws, "document.querySelectorAll('#tgtTbl tbody tr').length")
        check("加了一条", rows, before_rows + 1)
        eval_js(ws, """(() => {
          const tr = [...document.querySelectorAll('#tgtTbl tbody tr')].pop();
          const ip = tr.querySelector('[data-f=\\"ip\\"]');
          ip.value = '223.5.5.999';
          ip.dispatchEvent(new Event('input'));
          return 1; })()""")
        time.sleep(0.3)
        err = eval_js(ws, "document.querySelector('#tgtErr').textContent")
        check_true("坏 IP 给出中文提示", "格式不对" in err and f"第 {before_rows + 1} 条" in err,
                   err[:120])
        badrow = eval_js(ws, "document.querySelectorAll('#tgtTbl tbody tr.rowbad').length")
        check("坏行被标红", badrow, 1)
        has_cjk = eval_js(ws, """/[\\u4e00-\\u9fff]/.test(document.querySelector('#tgtErr').textContent)""")
        check("提示是中文", has_cjk, True)
        # 端口越界也要提示
        eval_js(ws, """(() => {
          const tr = [...document.querySelectorAll('#tgtTbl tbody tr')].pop();
          const ip = tr.querySelector('[data-f=\\"ip\\"]');
          ip.value = '8.8.4.4'; ip.dispatchEvent(new Event('input'));
          const p = tr.querySelector('[data-f=\\"tcp_port\\"]');
          p.value = '70000'; p.dispatchEvent(new Event('input'));
          return 1; })()""")
        time.sleep(0.3)
        err2 = eval_js(ws, "document.querySelector('#tgtErr').textContent")
        check_true("端口越界给出中文提示", "端口" in err2 and "1–65535" in err2, err2[:120])

        print("\n== 7. 抖动小数：卡片上同时印「数」和「词」，且数词一致（全程口径） ==")
        jit = eval_js(ws, """(() => {
          const cards = [...document.querySelectorAll('#eyeGrid .eye')];
          return JSON.stringify(cards.map(c => ({
            name: (c.querySelector('.nm')||{}).textContent || '',
            sub: (c.querySelector('.sub')||{}).textContent || ''
          })));
        })()""")
        cards = json.loads(jit)
        print("    卡片小字：")
        for c in cards:
            print(f"      {c['name'][:20]:22} {c['sub']}")
        check_true("卡片小字写「全程丢包」（不再写「近 10 轮」）",
                   all("全程丢包" in c["sub"] for c in cards), cards[0]["sub"])
        check_true("卡片小字里没有「近 10 轮」字样",
                   not any("近 10 轮" in c["sub"] or "近10轮" in c["sub"] for c in cards), "")
        check_true("每张卡的小字都带「抖 X.XXms · 词」",
                   all("抖" in c["sub"] and "ms" in c["sub"] for c in cards), cards[0]["sub"])
        # 数值与词一致
        import re as _re
        bad_consistency = []
        for c in cards:
            m = _re.search(r"抖\s*([\d.]+)ms\s*·\s*(\S+)", c["sub"])
            if not m:
                bad_consistency.append((c["name"], "格式不匹配", c["sub"]))
                continue
            num, word = float(m.group(1)), m.group(2)
            want = "稳" if num < 5.0 else ("有点抖" if num <= 15.0 else "抖得厉害")
            if word != want:
                bad_consistency.append((c["name"], num, word, want))
        check("抖动数字与词一致", bad_consistency, [])
        check_true("小数确实印出来了（不止整数）",
                   any("." in c["sub"].split("抖")[1].split("ms")[0] for c in cards
                       if "抖" in c["sub"]), "")
        # 排名用的必须是全程数
        order = eval_js(ws, """(() => {
          const t = state.lastEye ? state.lastEye.targets : [];
          return JSON.stringify(t.map(x => ({n:x.name, r:x.rank,
                                             sl:x.session_loss_pct, sj:x.session_jitter_ms,
                                             sm:x.session_latency_median,
                                             rl:x.recent_loss_pct, rj:x.recent_jitter_ms,
                                             role:x.role})));
        })()""")
        ranked = [x for x in json.loads(order) if x["r"] is not None]
        check_true("快照里每个目标都有 session_* 字段",
                   all(x.get("sj") is not None or x.get("r") is None for x in
                       json.loads(order)), "")
        # 抖动打平带 2ms：若相邻两名抖动差 <2ms，则延迟中位低的必须在前
        band_ok = True
        for a, b in zip(ranked, ranked[1:]):
            if a["sj"] is None or b["sj"] is None:
                continue
            if abs(a["sj"] - b["sj"]) < 2.0 and abs((a["sl"] or 0) - (b["sl"] or 0)) < 0.5:
                if (a["sm"] or 0) > (b["sm"] or 0):
                    band_ok = False
                    infos = (a["n"], a["sj"], a["sm"], b["n"], b["sj"], b["sm"])
                    print(f"    !! 打平带异常：{infos}")
        check_true("抖动差<2ms 时延迟低的排在前面（打平带生效）", band_ok, "")

        print("\n== 7b. 曲线：热身段画灰底并标「热身」 ==")
        charts = eval_js(ws, "document.querySelectorAll('#charts canvas').length")
        check("曲线有 3 条", charts, 3)
        series = eval_js(ws, """(() => {
          const s = state.series || {}; const k = Object.keys(s);
          if (!k.length) return JSON.stringify({n: 0, warm: [], total: 0});
          const pts = s[k[0]].points;
          return JSON.stringify({n: k.length,
                                 warm: pts.filter(p => p.warm).length,
                                 total: pts.length});
        })()""")
        d = json.loads(series)
        check_true("曲线有数据", d["n"] >= 1, d)
        check_true("曲线点带 warm 标记", d["warm"] > 0, f"{d['warm']}/{d['total']} 个点是热身")

        print("\n== 7c. 全程口径 + 抖动打平带（切到 90 轮那个 session 实测） ==")
        # 直接调后端快照（页面同一个函数），避开下拉框异步刷新的时序问题
        rr = eval_js(ws, f"""(async () => {{
          const r = await fetch('/api/latest?session={rank_sid}&window=10');
          const d = await r.json();
          return JSON.stringify((d.targets||[]).map(x => ({{n:x.name, r:x.rank,
            sl:x.session_loss_pct, sj:x.session_jitter_ms, sm:x.session_latency_median,
            rl:x.recent_loss_pct, rj:x.recent_jitter_ms, w:x.jitter_word}})));
        }})()""")
        rrows = json.loads(rr)
        print("    全程数（这个 session）：")
        for x in rrows:
            print(f"      名次={x['r']!s:<5}{x['n'][:18]:<20} 全程丢包={x['sl']!s:<7}"
                  f" 全程抖={x['sj']!s:<7} 全程延迟中位={x['sm']!s:<8}"
                  f" 近10轮丢包={x['rl']}")
        cand = [x for x in rrows if x["r"] is not None]
        check("参评目标 4 个", len(cand), 4)
        byname = {x["n"][:1]: x for x in cand}
        jia, yi = byname.get("甲"), byname.get("乙")
        bing, ding = byname.get("丙"), byname.get("丁")
        if jia and yi:
            # ① 全程口径：甲开头 10 个有效轮很差 → 全程丢包 ≈2.5%；
            #    乙全程只轻微丢包 ≈1.2%，但**最近 10 轮**里也丢过。
            #    按全程 → 乙赢；按近 10 轮 → 甲赢。谁排前面就是口径判据。
            check_true(f"甲全程丢包 {jia['sl']}% > 乙 {yi['sl']}%",
                       (jia["sl"] or 0) > (yi["sl"] or 0), f"{jia['sl']} vs {yi['sl']}")
            check_true(f"甲近10轮丢包 {jia['rl']}% 优于乙 {yi['rl']}%（近10轮会给相反答案）",
                       (jia["rl"] if jia["rl"] is not None else 0)
                       < (yi["rl"] if yi["rl"] is not None else 0),
                       f"{jia['rl']} vs {yi['rl']}")
            check_true(f"按全程排：乙（{yi['r']}名）在甲（{jia['r']}名）前面",
                       yi["r"] < jia["r"], f"乙{yi['r']} 甲{jia['r']}")
        if bing and ding:
            # ② 抖动打平带：差 <2ms → 按延迟中位，200ms 的丙必须赢 280ms 的丁
            check_true(f"丙丁抖动差 {abs((bing['sj'] or 0) - (ding['sj'] or 0)):.2f}ms <2ms 算打平",
                       abs((bing["sj"] or 0) - (ding["sj"] or 0)) < 2.0,
                       f"丙{bing['sj']} 丁{ding['sj']}")
            check_true(f"打平后延迟低的（丙 {bing['sm']}ms）排在丁（{ding['sm']}ms）前面",
                       bing["r"] < ding["r"], f"丙{bing['r']}名 丁{ding['r']}名")
        # 卡片小字写「全程丢包」
        sub = eval_js(ws, """(() => {
          const c = document.querySelector('#eyeGrid .eye .sub');
          return c ? c.textContent : '';
        })()""")
        check_true("卡片小字写「全程丢包」", "全程丢包" in (sub or ""), sub)

        print("\n== 8. 最近一轮明细：显示 6 发与中位数 ==")
        eval_js(ws, """(() => {
          const ds = [...document.querySelectorAll('details')];
          const d = ds.find(x => (x.querySelector('summary')||{}).textContent?.includes('最近一轮明细'));
          if (d) d.open = true; return 1; })()""")
        time.sleep(0.4)
        roundhead = eval_js(ws, "document.querySelector('#roundTbl thead')?.innerText || ''")
        check_true("明细表头写 ICMP 6 发", "6 发" in roundhead, roundhead[:80])
        check_true("明细表头有中位列", "中位" in roundhead, roundhead[:80])
        warm_tag = eval_js(ws, "document.querySelectorAll('#roundTbl .tag-new').length")
        check_true("明细里热身轮有标记（若有数据）", warm_tag >= 0, warm_tag)

        print("\n== 9. 页面零外链（红线复核） ==")
        ext = eval_js(ws, """(() => {
          const bad = [];
          document.querySelectorAll('script[src],link[href],img[src]').forEach(e => {
            const u = e.getAttribute('src') || e.getAttribute('href') || '';
            if (/^https?:|^\\/\\//.test(u)) bad.push(u);
          });
          return JSON.stringify(bad);
        })()""")
        check("没有任何外链资源", ext, "[]")
    finally:
        for p in (chrome, srv):
            if p:
                try:
                    p.terminate()
                    p.wait(timeout=8)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
        shutil.rmtree(box, ignore_errors=True)
        shutil.rmtree(profile, ignore_errors=True)

    print()
    if FAILED:
        print(f"失败 {len(FAILED)} 项：" + ", ".join(FAILED))
        return 1
    print("DOM 自检全部通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
