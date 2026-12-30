#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
比对 dfwd 输出的 pcap 与 gen_pcap.py 生成的 expected.json，只用 Python 标准库。

输出报文按 tag（最内层 IP 头的 IPv4 Identification / IPv6 Flow Label）对应回输入报文。
每个场景检查：每个输出口出现了哪些报文、各出现几次、长度、以太类型、完整字节。
任何缺失、多余、内容不符、无法归属的报文都算失败，并打印细节。

用法：check_pcap.py --dir DIR [--expected FILE] [--rule-stats DIR] [-v]
  DIR 下应有 expected.json 里 ports 列出的输出文件（默认 out1.pcap、out2.pcap）。
  --rule-stats DIR：再核对 DIR/stats-<用户>.json（REST 命中统计响应）里的 pkts、bytes。
退出码：0 全部符合；1 有不符；2 文件缺失或格式错误。
"""

import argparse
import collections
import json
import os
import struct
import sys

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": "<",   # 微秒，小端
    b"\xa1\xb2\xc3\xd4": ">",   # 微秒，大端
    b"\x4d\x3c\xb2\xa1": "<",   # 纳秒，小端（DPDK pcap PMD 写出的格式）
    b"\xa1\xb2\x3c\x4d": ">",   # 纳秒，大端
}
VXLAN_PORT = 4789


class PcapError(Exception):
    pass


def read_pcap(path):
    with open(path, "rb") as fp:
        data = fp.read()
    if len(data) < 24:
        raise PcapError("%s: 文件太短（%d 字节），不是 pcap" % (path, len(data)))
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        raise PcapError("%s: 是 pcapng 格式，只支持经典 pcap" % path)
    endian = PCAP_MAGIC.get(data[:4])
    if endian is None:
        raise PcapError("%s: 未知的 pcap magic %s" % (path, data[:4].hex()))
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    if linktype != 1:
        raise PcapError("%s: 链路类型 %d，期望 1（以太网）" % (path, linktype))
    off, pkts = 24, []
    while off < len(data):
        if off + 16 > len(data):
            raise PcapError("%s: 第 %d 个记录头不完整" % (path, len(pkts) + 1))
        _ts, _frac, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        if off + incl > len(data):
            raise PcapError("%s: 第 %d 个报文数据不完整" % (path, len(pkts) + 1))
        pkts.append((incl, orig, data[off:off + incl]))
        off += incl
    return pkts


def rd16(b, o):
    return (b[o] << 8) | b[o + 1]


def parse_layers(b):
    """返回 (tag, 层列表)；tag 取最内层 IP 头，找不到 IP 头时为 None。层列表元素为 (名称, 偏移, 长度)"""
    off, tag, layers = 0, None, []
    for _depth in range(4):
        if off + 14 > len(b):
            break
        layers.append(("Ethernet", off, 14))
        et = rd16(b, off + 12)
        off += 14
        while et in (0x8100, 0x88A8) and off + 4 <= len(b):
            layers.append(("VLAN", off, 4))
            et = rd16(b, off + 2)
            off += 4
        if et == 0x0800 and off + 20 <= len(b):
            ihl = (b[off] & 0x0F) * 4 or 20
            proto, tag = b[off + 9], rd16(b, off + 4)
            layers.append(("IPv4", off, ihl))
            l4 = off + ihl
        elif et == 0x86DD and off + 40 <= len(b):
            proto, tag = b[off + 6], struct.unpack("!I", b[off:off + 4])[0] & 0xFFFFF
            layers.append(("IPv6", off, 40))
            l4 = off + 40
        else:
            break
        if proto == 6:
            layers.append(("TCP", l4, 20))
            break
        if proto == 17:
            layers.append(("UDP", l4, 8))
            if l4 + 16 <= len(b) and rd16(b, l4 + 2) == VXLAN_PORT:
                layers.append(("VXLAN", l4 + 8, 8))
                off = l4 + 16
                continue
        break
    return tag, layers


IPV4_FIELDS = [(0, 1, "版本/头长"), (1, 1, "TOS"), (2, 2, "总长度"), (4, 2, "Identification(tag)"),
               (6, 2, "标志/片偏移"), (8, 1, "TTL"), (9, 1, "协议"), (10, 2, "头校验和"),
               (12, 4, "源地址"), (16, 4, "目的地址")]
ETH_FIELDS = [(0, 6, "目的 MAC"), (6, 6, "源 MAC"), (12, 2, "以太类型")]


def describe_offset(b, pos):
    _tag, layers = parse_layers(b)
    for name, off, ln in reversed(layers):
        if off <= pos < off + ln:
            fields = IPV4_FIELDS if name == "IPv4" else ETH_FIELDS if name == "Ethernet" else []
            for fo, fl, fname in fields:
                if off + fo <= pos < off + fo + fl:
                    return "%s %s" % (name, fname)
            return "%s 头（层内偏移 %d）" % (name, pos - off)
    return "载荷"


def hex_window(b, pos, width=8):
    lo, hi = max(0, pos - width), min(len(b), pos + width)
    return "[%d..%d) %s" % (lo, hi, b[lo:hi].hex(" "))


def explain_mismatch(want, got):
    msgs = []
    if len(want) != len(got):
        msgs.append("长度期望 %d，实际 %d" % (len(want), len(got)))
    if len(want) >= 14 and len(got) >= 14 and want[12:14] != got[12:14]:
        msgs.append("以太类型期望 0x%s，实际 0x%s" % (want[12:14].hex(), got[12:14].hex()))
    n = min(len(want), len(got))
    pos = next((i for i in range(n) if want[i] != got[i]), None)
    if pos is not None:
        msgs.append("第一个不同字节在偏移 %d（%s）：期望 %s，实际 %s"
                    % (pos, describe_offset(want, pos), hex_window(want, pos), hex_window(got, pos)))
    elif len(want) != len(got):
        msgs.append("前 %d 字节相同" % n)
    return "；".join(msgs)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default=".", help="输出 pcap 所在目录（默认当前目录）")
    ap.add_argument("--expected", help="expected.json 路径（默认 DIR/expected.json）")
    ap.add_argument("--rule-stats", metavar="DIR",
                    help="同时核对规则命中计数：DIR/stats-<用户>.json 为 GET /api/v1/users/<用户>/stats?ids=... 的响应")
    ap.add_argument("-v", "--verbose", action="store_true", help="列出每个输出口的全部报文")
    a = ap.parse_args()

    exp_path = a.expected or os.path.join(a.dir, "expected.json")
    try:
        with open(exp_path, encoding="utf-8") as fp:
            exp = json.load(fp)
        actual = {}
        for port, fname in exp["ports"].items():
            path = os.path.join(a.dir, fname)
            if not os.path.exists(path):
                raise PcapError("%s 不存在（输出口 %s 没有生成 pcap）" % (path, port))
            actual[port] = read_pcap(path)
    except (OSError, ValueError, KeyError, PcapError) as e:
        print("check_pcap: 错误：%s" % e)
        return 2

    owner = {}
    for c in exp["cases"]:
        for i in c["inputs"]:
            owner[i["tag"]] = (c["name"], i)

    got = collections.defaultdict(list)        # (port, tag) -> [(序号, 字节)]
    stray = []                                 # 无法归属的报文
    for port, pkts in actual.items():
        for idx, (incl, orig, data) in enumerate(pkts, 1):
            tag, layers = parse_layers(data)
            if incl != orig:
                stray.append("%s 第 %d 个报文只抓到 %d/%d 字节" % (port, idx, incl, orig))
            if tag is None or tag not in owner:
                stray.append("%s 第 %d 个报文无法归属（tag=%s，长度 %d，层 %s）：%s"
                             % (port, idx, tag, len(data), "/".join(x[0] for x in layers),
                                data[:48].hex(" ")))
                continue
            got[(port, tag)].append((idx, data))
            if a.verbose:
                print("  %s #%d tag=%d len=%d %s [%s]" % (port, idx, tag, len(data), owner[tag][0],
                                                       owner[tag][1]["desc"]))

    failed = 0
    for c in exp["cases"]:
        errs = []
        want = collections.defaultdict(list)
        for e in c["expect"]:
            want[(e["port"], e["tag"])].append(e)
        tags = {i["tag"]: i for i in c["inputs"]}
        keys = set(want) | {k for k in got if k[1] in tags}
        n_got = collections.Counter()
        for key in sorted(keys):
            port, tag = key
            W, G = list(want.get(key, [])), list(got.get(key, []))
            n_got[port] += len(G)
            for e in list(W):                    # 先配对内容完全一致的
                h = bytes.fromhex(e["hex"])
                for gi in G:
                    if gi[1] == h:
                        W.remove(e)
                        G.remove(gi)
                        break
            desc = tags[tag]["desc"]
            while W and G:
                e, (idx, data) = W.pop(0), G.pop(0)
                errs.append("内容不符 %s tag=%d（%s，输出第 %d 个）：%s"
                            % (port, tag, desc, idx, explain_mismatch(bytes.fromhex(e["hex"]), data)))
            for e in W:
                errs.append("缺失     %s tag=%d（%s），期望长度 %d、以太类型 %s"
                            % (port, tag, desc, e["len"], e["ethertype"]))
            for idx, data in G:
                errs.append("多余     %s tag=%d（%s，输出第 %d 个，长度 %d）"
                            % (port, tag, desc, idx, len(data)))
        counts = "  ".join("%s %d/%d" % (p, n_got[p], c["counts"][p]) for p in exp["ports"])
        print("[%s] %-18s %s  %s" % ("FAIL" if errs else "PASS", c["name"], counts, c["desc"]))
        for m in errs:
            print("       " + m)
        failed += bool(errs)

    for m in stray:
        print("[FAIL] 无法归属：" + m)

    stat_errs = check_rule_stats(exp, a.rule_stats) if a.rule_stats else []
    for m in stat_errs:
        print("[FAIL] 命中计数：" + m)

    totals = "，".join("%s 实际 %d 个（期望 %d）" % (p, len(actual[p]), exp["totals"][p]) for p in exp["ports"])
    print("汇总：%d 个场景，%d 通过，%d 失败；%s；无法归属 %d 个%s"
          % (len(exp["cases"]), len(exp["cases"]) - failed, failed, totals, len(stray),
             "；命中计数不符 %d 项" % len(stat_errs) if a.rule_stats else ""))
    return 1 if failed or stray or stat_errs else 0


def check_rule_stats(exp, d):
    """核对 REST 返回的命中计数与按期望输出推算的值（pkts、bytes）"""
    errs = []
    for user, want in sorted(exp.get("rule_stats", {}).items()):
        path = os.path.join(d, "stats-%s.json" % user)
        try:
            with open(path, encoding="utf-8") as fp:
                got = {str(s["id"]): s for s in json.load(fp)["stats"]}
        except (OSError, ValueError, KeyError, TypeError) as e:
            errs.append("%s：读不到 %s（%s）" % (user, path, e))
            continue
        for rid, w in sorted(want.items(), key=lambda x: int(x[0])):
            g = got.get(rid)
            if g is None:
                errs.append("%s 规则 %s：响应里没有这条规则" % (user, rid))
            elif g.get("pkts") != w["pkts"] or g.get("bytes") != w["bytes"]:
                errs.append("%s 规则 %s：期望 pkts=%d bytes=%d，实际 pkts=%s bytes=%s"
                            % (user, rid, w["pkts"], w["bytes"], g.get("pkts"), g.get("bytes")))
    return errs


if __name__ == "__main__":
    sys.exit(main())
