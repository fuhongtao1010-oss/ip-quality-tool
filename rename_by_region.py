# -*- coding: utf-8 -*-
"""按离线 MMDB 给目标补地区名（全程本机，IP 不出机器）。

用法：
    python rename_by_region.py            # 只看方案，不落盘
    python rename_by_region.py --apply    # 备份 targets.json 后经 /api/targets 写入

规矩：
- 只改 name 就等于裸 IP 的那些（人肉标过的：布法罗 / 坦帕 / 拉斯维加斯 / 东京 / 标尺，一律不碰）。
- 地区取 GeoLite2-Country 的 zh-CN 国名；运营商取 GeoLite2-ASN 的机构名（去掉公司后缀）。
- 重名时给后一条加 IP 末两段做区分（账本行只显示名字，重名看不出是谁）。
- profile 填「AS号 · 运营商原文」，写清判定依据，方便日后复核。
"""
from __future__ import annotations

import copy
import io
import json
import os
import re
import shutil
import sys
import urllib.request

if hasattr(sys.stdout, "buffer"):      # Windows 控制台默认 GBK，中文会糊
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app.mmdb import MMDB, default_paths  # noqa: E402

API = "http://127.0.0.1:8898"
BACKUP = "targets.json.bak-20261208-regions"

# 伪国别码（metacubex 定制库里塞的特殊 iso_code，不是真国家）
SPECIAL = {
    "CLOUDFLARE": "Cloudflare 任播",
    "GOOGLE": "Google",
    "PRIVATE": "内网",
    "AMZN": "AWS",
    "faceb00c": "Meta",
    "Fastly": "Fastly",
}
# 运营商名里要剥掉的法律/业务后缀
DROP = {"inc", "llc", "ltd", "sti", "srl", "pte", "corp", "corporation", "co",
        "gmbh", "limited", "company", "technologies", "internet", "services",
        "networks", "solutions", "sistema", "operador"}


def short_org(org: str) -> str:
    toks = [t for t in re.split(r"[\s,]+", org or "") if t]
    while toks and toks[-1].lower().strip(".,") in DROP:
        toks.pop()
    return " ".join(toks) or (org or "").strip()


def region(mc: MMDB, ma: MMDB, ip: str) -> tuple:
    """返回 (名字, ASN简述)。查不到就返回空串，由调用方保留原样。"""
    c = mc.lookup(ip) or {}
    a = ma.lookup(ip) or {}
    cc = c.get("country") or {}
    iso = cc.get("iso_code") or ""
    zh = ((cc.get("names") or {}).get("zh-CN")
          or (cc.get("names") or {}).get("en") or "")
    org = short_org(a.get("autonomous_system_organization") or "")
    asn = a.get("autonomous_system_number")
    if iso in SPECIAL:
        name = SPECIAL[iso]
        org = org or SPECIAL[iso]
    else:
        name = " · ".join(x for x in (zh or iso, org) if x)
    prof = f"AS{asn} · {a.get('autonomous_system_organization')}" if asn else ""
    return name, prof


def main() -> int:
    apply_it = "--apply" in sys.argv
    paths = default_paths()
    if "country" not in paths or "asn" not in paths:
        print("本机没找到 Country.mmdb / ASN.mmdb，先确认 Clash Verge 的 geo 库在位。")
        return 2
    mc, ma = MMDB(paths["country"]), MMDB(paths["asn"])
    print(f"库：{paths['country']}\n    {paths['asn']}")

    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "targets.json"),
              encoding="utf-8") as fh:
        doc = json.load(fh)
    targets = copy.deepcopy(doc["targets"])

    plan, kept = {}, 0
    for t in targets:
        if t["name"].strip() != t["ip"].strip():
            kept += 1                      # 人肉标过，不动
            plan[t["ip"]] = None
            continue
        name, prof = region(mc, ma, t["ip"])
        plan[t["ip"]] = (name or t["ip"], prof)

    taken = {t["name"] for t in targets if plan[t["ip"]] is None}
    for t in targets:
        got = plan[t["ip"]]
        if not got:
            continue
        name, prof = got
        base = name
        n = 1
        while name in taken:               # 重名加 IP 末两段
            octs = t["ip"].split(".")
            name = f"{base} {octs[-2]}.{octs[-1]}" if n == 1 else f"{base}-{n}"
            n += 1
        taken.add(name)
        t["name"], t["profile"] = name, prof

    for a, b in zip(doc["targets"], targets):
        if a["name"] != b["name"]:
            print(f"  {a['ip']:<16} {a['name']:<18} -> {b['name']}")
    print(f"共 {len(targets)} 条：改名 {sum(1 for v in plan.values() if v)} 条，保留人肉标注 {kept} 条")

    if not apply_it:
        print("\n（试算，未写入。加 --apply 才会落盘。）")
        return 0
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "targets.json")
    if not os.path.exists(os.path.join(os.path.dirname(src), BACKUP)):
        shutil.copy2(src, os.path.join(os.path.dirname(src), BACKUP))
        print(f"已备份 -> {BACKUP}")
    req = urllib.request.Request(
        API + "/api/targets",
        data=json.dumps({"targets": targets}, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        print("POST /api/targets:", resp.status, resp.read().decode("utf-8")[:200])
    return 0


if __name__ == "__main__":
    sys.exit(main())
