"""离线 IP 归属地查询（纯标准库，不联网，IP 不出本机）。

本机 Clash Verge 自带两份 MaxMind 格式的库：

    Country.mmdb  -> GeoLite2-Country（含 zh-CN 中文国名）
    ASN.mmdb      -> GeoLite2-ASN（自治系统号 + 运营商 / 机房名）

MaxMind DB 布局：文件头 -> 搜索树（每节点 left/right 两条 record）->
数据段（分隔符 + 元数据）-> 元数据。这里手写最小解码器：
只做「IP -> 记录」的树查找 + MMDB 数据类型解码，不做写入。

注意：这两份库的分隔符是 `\\xab\\xcd\\xef` + 厂商名（标准写法是
`\\xab\\xbc\\xcd\\xeb\\xbb\\xbb\\x00\\x00Metadata`），两种都认。
"""
from __future__ import annotations

import ipaddress
import os
import struct

# MMDB 数据类型编号
_T_POINTER, _T_UTF8, _T_DOUBLE, _T_BYTES, _T_UINT16, _T_UINT32, _T_MAP = 1, 2, 3, 4, 5, 6, 7
_T_INT32, _T_UINT64, _T_UINT128, _T_ARRAY, _T_BOOLEAN, _T_FLOAT = 8, 9, 10, 11, 14, 15

_STD_MARKER = b"\xab\xbc\xcd\xeb\xbb\xbb\x00\x00Metadata"
_ALT_MARKER = b"\xab\xcd\xef"


class MMDBError(Exception):
    pass


class MMDB:
    """只读 MMDB。整份读进内存（country 7MB / asn 12MB），查找全程本地。"""

    def __init__(self, path: str) -> None:
        if not os.path.isfile(path):
            raise MMDBError(f"找不到库文件：{path}")
        with open(path, "rb") as fh:
            self.buf = fh.read()
        self.data_section_start = 0        # 第一遍：指针还解不了
        self.tree_end = 0
        self.pointer_base = 0
        self.node_count = 0
        self.record_size = 24
        self._pbase = 0                    # 当前段内部的 pointer 基址，见下
        meta_at = self.buf.rfind(_STD_MARKER)
        if meta_at >= 0:
            meta_at += 16
        else:
            i = self.buf.rfind(_ALT_MARKER)
            if i < 0:
                raise MMDBError("元数据分隔符缺失，文件可能不是 MMDB")
            j = i + len(_ALT_MARKER)
            while j < len(self.buf) and 0x20 <= self.buf[j] < 0x7F:
                j += 1                     # 跳过厂商名，例如 MaxMind.com
            meta_at = j
        meta, _ = self._decode(meta_at, 0)
        if not isinstance(meta, dict):
            raise MMDBError("元数据解不出来")
        head = self.buf[:6]
        self.node_count = int(meta.get("node_count") or int.from_bytes(head[:4], "big"))
        self.record_size = int(meta.get("record_size") or (((head[4] >> 5) * 4) + 8))
        if self.record_size not in (24, 28, 32):
            raise MMDBError(f"不支持的 record_size={self.record_size}")
        # 第二遍：数据段起点已知，元数据里的字符串指针（languages 等）才解得开
        # 树尾 = node_count * (record_size/4)；数据值从树尾 +16（分隔符）之后开始。
        #
        # 两个基址不是一回事（与 maxminddb 参考实现一致）：
        #   搜索树里的数据记录：绝对偏移 = node + (树尾 - node_count)
        #   记录内部的 pointer ：绝对偏移 = 指针值 + 数据段起点（树尾 + 16）
        self.tree_end = self.node_count * (self.record_size // 4)
        self.data_section_start = self.tree_end + 16
        self.record_base = self.tree_end - self.node_count
        self.pointer_base = self.data_section_start
        # 元数据 map 里的 pointer 相对元数据段起点，不是数据段（参考实现同款）。
        self._pbase = meta_at
        meta, _ = self._decode(meta_at, 0)
        self._pbase = self.pointer_base
        self.metadata = meta
        self.ip_version = int(meta.get("ip_version") or (((head[4] & 0x1F) << 8) | head[5]))
        self.database_type = meta.get("database_type") or "?"
        self._cache: dict = {}

    # ------------------------------------------------------------ 数据段解码
    def _decode(self, off: int, depth: int):
        """返回 (值, 下一处偏移)。指针要在算长度之前处理：它的低位是偏移的一部分。"""
        buf = self.buf
        if depth > 24:
            raise MMDBError("嵌套过深")
        if off < self.tree_end - self.node_count or off >= len(buf):
            raise MMDBError(f"偏移越界：{off}")
        ctrl = buf[off]
        dtype = ctrl >> 5
        p = off + 1                        # 载荷/附加字节从这里开始
        if dtype == 0:                     # 扩展类型：下一字节 = 真实类型 - 7
            dtype = buf[p] + 7
            p += 1
        if dtype == _T_POINTER:
            return self._pointer(ctrl, p)
        size = ctrl & 0x1F
        if size < 29:
            length = size
        elif size == 29:
            length = 29 + buf[p]
            p += 1
        elif size == 30:
            length = 285 + int.from_bytes(buf[p:p + 2], "big")
            p += 2
        else:
            length = 65821 + int.from_bytes(buf[p:p + 3], "big")
            p += 3

        if dtype == _T_UTF8:
            return buf[p:p + length].decode("utf-8", "replace"), p + length
        if dtype == _T_BYTES:
            return buf[p:p + length], p + length
        if dtype in (_T_UINT16, _T_UINT32, _T_UINT64, _T_UINT128, _T_INT32):
            return int.from_bytes(buf[p:p + length], "big"), p + length
        if dtype == _T_DOUBLE:
            return struct.unpack(">d", buf[p:p + 8])[0], p + 8
        if dtype == _T_FLOAT:
            return struct.unpack(">f", buf[p:p + 4])[0], p + 4
        if dtype == _T_BOOLEAN:
            return bool(length), p
        if dtype == _T_MAP:
            out, cur = {}, p
            for _ in range(length):
                key, cur = self._decode(cur, depth + 1)
                val, cur = self._decode(cur, depth + 1)
                out[self._real(key, depth + 1)] = self._real(val, depth + 1)
            return out, cur
        if dtype == _T_ARRAY:
            out, cur = [], p
            for _ in range(length):
                val, cur = self._decode(cur, depth + 1)
                out.append(self._real(val, depth + 1))
            return out, cur
        return None, p + length

    def _pointer(self, ctrl: int, p: int):
        size = ctrl & 0x1F
        n = (size >> 3) + 1               # 指针占用 1/2/3/4 字节
        high = size & 0x7                 # 这三个位是指针值的高位
        val = int.from_bytes(self.buf[p:p + n], "big")
        if n < 4:
            val |= high << (n << 3)
            val += (0, 0, 2048, 526336)[n]
        return {"__pointer__": val}, p + n

    def _real(self, val, depth: int):
        """解引用指针：目标 = 当前段的 pointer 基址 + 指针值。"""
        while isinstance(val, dict) and "__pointer__" in val:
            if depth > 24:
                return None
            try:
                val, _ = self._decode(self._pbase + val["__pointer__"], depth + 1)
            except (MMDBError, IndexError, ValueError, struct.error):
                return None
            depth += 1
        return val

    def _real_at(self, off: int):
        """解码 + 解引用（返回真正的值）。"""
        val, _ = self._decode(off, 0)
        return self._real(val, 0)

    # ------------------------------------------------------------ 搜索树
    def _record(self, node: int, which: int) -> int:
        base = node * (self.record_size // 4) + (self.record_size // 8 if which else 0)
        buf = self.buf
        if self.record_size == 24:
            return int.from_bytes(buf[base:base + 3], "big")
        if self.record_size == 32:
            return int.from_bytes(buf[base:base + 4], "big")
        # 28 位：每 7 字节存两条 record，第 4 字节高 4 位属于 left
        if which == 0:
            return int.from_bytes(buf[base:base + 3], "big") + ((buf[base + 3] & 0xF0) << 20)
        return int.from_bytes(buf[base + 4:base + 7], "big") + ((buf[base + 3] & 0x0F) << 24)

    def lookup(self, ip: str):
        ip = str(ip).strip()
        if ip in self._cache:
            return self._cache[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 4 and self.ip_version == 6:
            packed = b"\x00" * 12 + addr.packed        # IPv4 映射到 ::ffff:a.b.c.d
        elif addr.version == 6 and self.ip_version == 4:
            addr = addr.ipv4_mapped or addr.ipv6_compress()
            if addr.version != 4:
                return None
            packed = addr.packed
        else:
            packed = addr.packed
        bits = "".join(f"{b:08b}" for b in packed)

        node, value = 0, None
        for bit in bits:
            node = self._record(node, int(bit))
            if node == self.node_count:
                value = None
                break
            if node > self.node_count:
                # 数据记录：绝对偏移 = node + (树尾 - node_count)
                value = self._real_at(self.record_base + node)
                break
        else:
            value = None
        self._cache[ip] = value
        return value


# ---------------------------------------------------------------- 本机库定位
def default_paths() -> dict:
    """在本机找那两份库（Clash Verge 目录，其次常见下载位置）。"""
    import glob
    homes = [os.path.expanduser("~")]
    roots = []
    for h in homes:
        roots.append(os.path.join(h, "AppData", "Roaming",
                                  "io.github.clash-verge-rev.clash-verge-rev"))
        roots += glob.glob(os.path.join(h, "AppData", "Roaming", "*clash*"))
        roots += glob.glob(os.path.join(h, "AppData", "Local", "*clash*"))
    out = {}
    for kind in ("country", "asn"):
        fname = "Country.mmdb" if kind == "country" else "ASN.mmdb"
        for r in roots:
            p = os.path.join(r, fname)
            if os.path.isfile(p):
                out[kind] = p
                break
    return out
