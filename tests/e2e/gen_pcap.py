#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
生成端到端测试输入 in.pcap 与期望结果 expected.json，只用 Python 标准库。

报文按字节自己拼（以太网 / VLAN / IPv4 / IPv6 / TCP / UDP / VXLAN / TLS ClientHello），
每个报文在 IP 头里带一个唯一编号（tag）：IPv4 用 Identification，IPv6 用 Flow Label，
VXLAN 报文的外层和内层 IP 使用同一个 tag。check_pcap.py 根据 tag 把输出报文对应回输入报文。

场景与规则（rules_user0.json、rules_user1.json）一一对应，见 build() 里的注释。
expected.json 给出每个场景每个输出口期望的报文：tag、长度、以太类型、完整字节（hex）。

用法：
  gen_pcap.py --out-dir DIR                     生成 DIR/in.pcap、DIR/empty.pcap、DIR/expected.json
  gen_pcap.py --out-dir DIR --ideal-outputs ok  另外按期望写出 out1.pcap/out2.pcap（检查脚本自检用）
  gen_pcap.py --out-dir DIR --ideal-outputs corrupt   写出带错误的输出（自检时检查脚本必须报错）
  gen_pcap.py --seed-dir DIR                    写出模糊测试种子：DIR/fuzz_parse、fuzz_proto、fuzz_json、fuzz_http
"""

import argparse
import ipaddress
import json
import os
import random
import struct
import sys

ETH_IPV4 = 0x0800
ETH_IPV6 = 0x86DD
ETH_VLAN = 0x8100

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10
PA = TCP_PSH | TCP_ACK

MAC_CLI = bytes.fromhex("020000000001")
MAC_SRV = bytes.fromhex("020000000002")
MAC_VTEP1 = bytes.fromhex("0200000000a1")
MAC_VTEP2 = bytes.fromhex("0200000000a2")

VXLAN_PORT = 4789
VXLAN_OUTER_LEN = 14 + 20 + 8 + 8   # 外层以太网 + IPv4 + UDP + VXLAN

PCAP_TS_BASE = 1700000000           # 固定时间戳，保证输出可复现


# ---------------------------------------------------------------- 报文构造

def csum16(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ip_bytes(addr):
    return ipaddress.ip_address(addr).packed


def eth(dst, src, etype):
    return dst + src + struct.pack("!H", etype)


def vlan_tag(vid, etype, pcp=0):
    """VLAN 标签的 TCI 与下一层以太类型；TPID 由上一层的以太类型字段给出"""
    return struct.pack("!HH", (pcp << 13) | (vid & 0x0FFF), etype)


def ipv4(src, dst, proto, payload, ident, ttl=64, flags_frag=0x4000, total_len=None):
    tl = 20 + len(payload) if total_len is None else total_len
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tl, ident & 0xFFFF, flags_frag, ttl, proto, 0,
                    ip_bytes(src), ip_bytes(dst))
    h = h[:10] + struct.pack("!H", csum16(h)) + h[12:]
    return h + payload


def ipv6(src, dst, nh, payload, flow, hop=64):
    h = struct.pack("!IHBB16s16s", (6 << 28) | (flow & 0xFFFFF), len(payload), nh, hop,
                    ip_bytes(src), ip_bytes(dst))
    return h + payload


def pseudo(src, dst, proto, length):
    s, d = ip_bytes(src), ip_bytes(dst)
    if len(s) == 4:
        return s + d + struct.pack("!BBH", 0, proto, length)
    return s + d + struct.pack("!IxxxB", length, proto)


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b"", win=65535):
    h = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags,
                    win, 0, 0)
    c = csum16(pseudo(src, dst, 6, len(h) + len(payload)) + h + payload)
    return h[:16] + struct.pack("!H", c) + h[18:] + payload


def udp(src, dst, sport, dport, payload, checksum=True):
    ln = 8 + len(payload)
    h = struct.pack("!HHHH", sport, dport, ln, 0)
    if checksum:
        c = csum16(pseudo(src, dst, 17, ln) + h + payload) or 0xFFFF
        h = h[:6] + struct.pack("!H", c)
    return h + payload


def is_v6(addr):
    return ipaddress.ip_address(addr).version == 6


def l3(src, dst, proto, l4, tag):
    if is_v6(src):
        return ETH_IPV6, ipv6(src, dst, proto, l4, tag)
    return ETH_IPV4, ipv4(src, dst, proto, l4, tag)


def frame(dmac, smac, etype, l3_bytes, vlans=()):
    """以太网帧；vlans 为从外到内的 VLAN ID 列表"""
    if not vlans:
        return eth(dmac, smac, etype) + l3_bytes
    out = eth(dmac, smac, ETH_VLAN)
    for i, vid in enumerate(vlans):
        nxt = ETH_VLAN if i + 1 < len(vlans) else etype
        out += vlan_tag(vid, nxt)
    return out + l3_bytes


def vxlan_frame(tag, inner, vni, outer_src="192.0.2.1", outer_dst="192.0.2.2"):
    """IPv4/UDP/VXLAN 外层；外层 UDP 校验和置 0（IPv4 允许）"""
    vx = struct.pack("!II", 0x08000000, (vni & 0xFFFFFF) << 8) + inner
    sport = 49152 + (tag % 16384)
    return frame(MAC_VTEP2, MAC_VTEP1, ETH_IPV4,
                 ipv4(outer_src, outer_dst, 17, udp(outer_src, outer_dst, sport, VXLAN_PORT, vx,
                                                    checksum=False), tag))


def tls_client_hello(sni, pad):
    """TLS 1.2 记录里的 ClientHello，带 server_name 和 padding 扩展（模拟后量子密钥交换的大包）"""
    name = sni.encode()
    exts = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)                        # supported_versions
    exts += struct.pack("!HHHBH", 0x0000, len(name) + 5, len(name) + 3, 0, len(name)) + name
    exts += struct.pack("!HH", 0x0015, pad) + b"\0" * pad                  # padding
    body = b"\x03\x03" + bytes(range(32)) + b"\x20" + bytes(range(100, 132))
    body += struct.pack("!H", 4) + b"\x13\x01\x13\x02" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class TcpFlow:
    """一条 TCP 连接：记录两个方向的序号，c2s/s2c 返回 tag -> 帧 的构造函数"""

    def __init__(self, cli, srv, cport, sport, vlans=(), vxlan=None, cseq=1000, sseq=500000):
        self.cli, self.srv, self.cport, self.sport = cli, srv, cport, sport
        self.vlans, self.vxlan = vlans, vxlan
        self.seq = [cseq, sseq]

    def _pkt(self, d, flags, payload):
        src, dst = (self.cli, self.srv) if d == 0 else (self.srv, self.cli)
        sp, dp = (self.cport, self.sport) if d == 0 else (self.sport, self.cport)
        seq, ack = self.seq[d], self.seq[1 - d]
        self.seq[d] += len(payload) + (1 if flags & (TCP_SYN | TCP_FIN) else 0)
        smac, dmac = (MAC_CLI, MAC_SRV) if d == 0 else (MAC_SRV, MAC_CLI)
        vlans, vxlan = self.vlans, self.vxlan

        def build(tag):
            et, l3b = l3(src, dst, 6, tcp(src, dst, sp, dp, seq, ack, flags, payload), tag)
            f = frame(dmac, smac, et, l3b, vlans)
            return vxlan_frame(tag, f, vxlan) if vxlan is not None else f
        return build

    def c2s(self, flags, payload=b""):
        return self._pkt(0, flags, payload)

    def s2c(self, flags, payload=b""):
        return self._pkt(1, flags, payload)


def udp_pkt(cli, srv, cport, sport, payload, d=0, vlans=(), vxlan=None):
    src, dst = (cli, srv) if d == 0 else (srv, cli)
    sp, dp = (cport, sport) if d == 0 else (sport, cport)
    smac, dmac = (MAC_CLI, MAC_SRV) if d == 0 else (MAC_SRV, MAC_CLI)

    def build(tag):
        et, l3b = l3(src, dst, 17, udp(src, dst, sp, dp, payload), tag)
        f = frame(dmac, smac, et, l3b, vlans)
        return vxlan_frame(tag, f, vxlan) if vxlan is not None else f
    return build


# ---------------------------------------------------------------- 输出变换（期望值）

def t_none(f):
    return f


def t_trunc(n):
    return lambda f: f[:n]


def t_trunc_fixlen(n):
    """截断并改写 IPv4 总长度和头校验和（动作 fix_len，报文无 VLAN，IPv4 头在偏移 14）"""
    def fn(f):
        b = bytearray(f[:n])
        struct.pack_into("!H", b, 16, n - 14)
        struct.pack_into("!H", b, 24, 0)
        struct.pack_into("!H", b, 24, csum16(bytes(b[14:34])))
        return bytes(b)
    return fn


def t_strip_vlan(f):
    """剥离单层 VLAN：以太网头保留 MAC，以太类型改成 VLAN 里的下一层类型"""
    return f[:12] + f[16:]


def t_strip_vxlan(f):
    """剥离 VXLAN 外层：输出内层以太网帧"""
    return f[VXLAN_OUTER_LEN:]


# ---------------------------------------------------------------- 场景

class Gen:
    def __init__(self):
        self.inputs = []     # (tag, frame, case_name, desc, embedded)
        self.cases = []
        self.tag = 0

    def case(self, name, desc, rules):
        c = {"name": name, "desc": desc, "rules": rules, "inputs": [], "expect": []}
        self.cases.append(c)
        return c

    def emit(self, case, desc, build, out=(), embedded=True):
        """out：[(端口名, 变换[, 规则])]，规则形如 "user0:101"，省略时用场景唯一的规则；
        embedded=False 表示报文里没有完整 IP 头，无法携带 tag"""
        self.tag += 1
        tag = self.tag
        f = build(tag)
        self.inputs.append((tag, f, case["name"], desc, embedded))
        case["inputs"].append({"tag": tag, "len": len(f), "desc": desc, "embedded": embedded})
        for o in out:
            port, tf = o[0], o[1]
            rule = o[2] if len(o) > 2 else case["rules"][0]
            assert len(o) > 2 or len(case["rules"]) == 1, "多规则场景要写明规则"
            ob = tf(f)
            case["expect"].append({"port": port, "tag": tag, "rule": rule, "in_len": len(f), "len": len(ob),
                                   "ethertype": "0x%04x" % struct.unpack("!H", ob[12:14])[0],
                                   "hex": ob.hex()})
        return tag


def build(g):
    # 1. 精确五元组（单向）：user0 规则 101 -> out1；反向报文不命中
    c = g.case("exact_v4_unidir", "IPv4 精确五元组单向规则：正向命中进 out1，反向不命中", ["user0:101"])
    f = TcpFlow("10.0.1.1", "10.0.1.2", 40001, 80)
    for i in range(3):
        g.emit(c, "C->S 请求 %d" % i, f.c2s(PA, b"exact-v4 request %d\r\n" % i), [("out1", t_none)])
    for i in range(2):
        g.emit(c, "S->C 响应 %d（反向，不命中）" % i, f.s2c(PA, b"exact-v4 response %d\r\n" % i))

    # 2. IPv6 精确五元组（双向）：user0 规则 102 -> out2
    c = g.case("exact_v6_bidir", "IPv6 精确五元组双向规则：两个方向都进 out2", ["user0:102"])
    f = TcpFlow("2001:db8:1::1", "2001:db8:1::2", 40002, 443)
    for i in range(2):
        g.emit(c, "C->S %d" % i, f.c2s(PA, b"v6 up %d" % i), [("out2", t_none)])
        g.emit(c, "S->C %d" % i, f.s2c(PA, b"v6 down %d" % i), [("out2", t_none)])

    # 3. 带掩码五元组：user0 规则 201（sip 10.0.2.0/24、dport 8000-8099、tcp）-> out2
    c = g.case("mask_v4", "带掩码规则：源网段 + 目的端口范围 + 协议；端口越界、协议不符、反向都不命中",
               ["user0:201"])
    f = TcpFlow("10.0.2.5", "10.9.9.9", 5555, 8080)
    for i in range(3):
        g.emit(c, "C->S dport 8080 %d" % i, f.c2s(PA, b"mask hit %d" % i), [("out2", t_none)])
    g.emit(c, "S->C（反向，不命中）", f.s2c(PA, b"mask reverse"))
    f2 = TcpFlow("10.0.2.6", "10.9.9.9", 5556, 9090)
    g.emit(c, "dport 9090（端口越界）", f2.c2s(PA, b"mask miss port 0"))
    g.emit(c, "dport 9090（端口越界）", f2.c2s(PA, b"mask miss port 1"))
    g.emit(c, "UDP dport 8080（协议不符）", udp_pkt("10.0.2.7", "10.9.9.9", 5557, 8080, b"mask miss proto"))

    # 4. 关键字 + 动态规则：user0 规则 301（载荷含 E2E-SECRET-KEY，bind_dynamic）-> out1
    c = g.case("keyword_dynamic",
               "关键字规则命中后绑定动态规则：命中前的报文不输出，命中报文及之后两个方向的报文全部进 out1",
               ["user0:301"])
    f = TcpFlow("10.0.3.1", "10.0.3.2", 41000, 7000)
    g.emit(c, "C->S 不含关键字（命中前）", f.c2s(PA, b"hello"))
    g.emit(c, "C->S 含关键字", f.c2s(PA, b"xx E2E-SECRET-KEY yy"), [("out1", t_none)])
    g.emit(c, "S->C 不含关键字（动态规则）", f.s2c(PA, b"response without key"), [("out1", t_none)])
    g.emit(c, "C->S 不含关键字（动态规则）", f.c2s(PA, b"more data"), [("out1", t_none)])
    g.emit(c, "S->C 纯 ACK（动态规则）", f.s2c(TCP_ACK), [("out1", t_none)])

    # 5. HTTP Host：user1 规则 401（*.e2e-http.example）-> out2
    c = g.case("http_host",
               "HTTP Host 后缀规则：握手报文不输出；请求报文识别出 Host 后本流两个方向都进 out2；"
               "裸域名 e2e-http.example 不命中 *.e2e-http.example",
               ["user1:401"])
    f = TcpFlow("10.0.4.1", "10.0.4.2", 42000, 80)
    g.emit(c, "SYN", f.c2s(TCP_SYN))
    g.emit(c, "SYN-ACK", f.s2c(TCP_SYN | TCP_ACK))
    g.emit(c, "ACK", f.c2s(TCP_ACK))
    req = (b"GET /index.html?q=1 HTTP/1.1\r\nHost: www.E2E-HTTP.example:8080\r\n"
           b"User-Agent: dfwd-e2e\r\nAccept: */*\r\n\r\n")
    g.emit(c, "GET 请求（Host 大写带端口）", f.c2s(PA, req), [("out2", t_none)])
    g.emit(c, "HTTP 响应", f.s2c(PA, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), [("out2", t_none)])
    g.emit(c, "ACK", f.c2s(TCP_ACK), [("out2", t_none)])
    f2 = TcpFlow("10.0.4.3", "10.0.4.2", 42001, 80)
    g.emit(c, "GET 请求（Host: e2e-http.example，不命中）",
           f2.c2s(PA, b"GET / HTTP/1.1\r\nHost: e2e-http.example\r\n\r\n"))
    g.emit(c, "HTTP 响应（不命中）", f2.s2c(PA, b"HTTP/1.1 404 Not Found\r\n\r\n"))

    # 6. TLS SNI，ClientHello 分两段：user1 规则 501（pq.e2e-tls.example）-> out1
    c = g.case("tls_sni_split",
               "TLS SNI：ClientHello 拆成两个 TCP 段，第一段不输出，第二段拼接后识别出 SNI，"
               "第二段及之后的报文进 out1",
               ["user1:501"])
    f = TcpFlow("10.0.5.1", "10.0.5.2", 43000, 443)
    ch = tls_client_hello("PQ.E2E-TLS.example", 1600)
    first = 1000
    g.emit(c, "SYN", f.c2s(TCP_SYN))
    g.emit(c, "SYN-ACK", f.s2c(TCP_SYN | TCP_ACK))
    g.emit(c, "ACK", f.c2s(TCP_ACK))
    g.emit(c, "ClientHello 第 1 段（%d 字节）" % first, f.c2s(TCP_ACK, ch[:first]))
    g.emit(c, "ClientHello 第 2 段（%d 字节）" % (len(ch) - first), f.c2s(PA, ch[first:]),
           [("out1", t_none)])
    g.emit(c, "S->C ServerHello（模拟）", f.s2c(PA, b"\x16\x03\x03\x00\x04\x02\x00\x00\x00"),
           [("out1", t_none)])

    # 7. VXLAN 隧道剥离：user1 规则 601/602（按内层匹配，strip tunnel）-> out2
    c = g.case("vxlan_strip",
               "VXLAN 隧道剥离（全局按内层匹配）：输出内层以太网帧，长度减 50 字节，以太类型为内层类型",
               ["user1:601", "user1:602"])
    f = TcpFlow("10.0.6.1", "10.0.6.2", 44000, 6000, vxlan=42)
    for i in range(3):
        g.emit(c, "VXLAN(VNI 42) 内层 IPv4/TCP %d" % i, f.c2s(PA, b"inner-v4-%d" % i),
               [("out2", t_strip_vxlan, "user1:601")])
    for i in range(2):
        g.emit(c, "VXLAN(VNI 43) 内层 IPv6/UDP %d" % i,
               udp_pkt("2001:db8:6::1", "2001:db8:6::2", 44001, 6001, b"inner-v6-%d" % i, vxlan=43),
               [("out2", t_strip_vxlan, "user1:602")])

    # 8. 截断：user0 规则 701（截断到 96）、702（截断到 128 并改写长度字段）-> out1
    c = g.case("truncate",
               "截断：大包截断到 96 字节；小于截断长度的包原样输出；fix_len 规则截断到 128 并改写 IPv4 总长和校验和",
               ["user0:701", "user0:702"])
    f = TcpFlow("10.0.7.1", "10.0.7.2", 45000, 9000)
    g.emit(c, "600 字节载荷（截断到 96）", f.c2s(PA, bytes(range(256)) * 2 + b"T" * 88),
           [("out1", t_trunc(96), "user0:701")])
    g.emit(c, "26 字节载荷（总长 80，不截断）", f.c2s(PA, b"short-packet-not-truncated"),
           [("out1", t_none, "user0:701")])
    f2 = TcpFlow("10.0.7.129", "10.0.7.130", 45001, 9001)
    g.emit(c, "600 字节载荷（截断到 128，fix_len）", f2.c2s(PA, b"F" * 600),
           [("out1", t_trunc_fixlen(128), "user0:702")])

    # 9. 两个用户同时命中：user0 规则 801 -> out1 原样；user1 规则 801 -> out2 截断到 64
    c = g.case("multi_user_copy",
               "两个用户同时命中同一报文：各自按自己的动作输出一份（user0 原样进 out1，user1 截断 64 进 out2）",
               ["user0:801", "user1:801"])
    for i in range(4):
        g.emit(c, "UDP 280 字节载荷 %d" % i,
               udp_pkt("10.0.8.1", "10.0.8.2", 46000, 5353, (b"copy-%d-" % i) * 40),
               [("out1", t_none, "user0:801"), ("out2", t_trunc(64), "user1:801")])

    # 10. 同一用户多条规则命中：只执行优先级最高（数值最小）的一条
    c = g.case("priority",
               "同一用户内多条规则命中时取优先级最高的一条：精确规则 1002（prio 100，out2）优先于"
               "带掩码规则 1001（prio 500，out1）",
               ["user0:1001", "user0:1002"])
    f = TcpFlow("10.0.10.1", "10.0.10.2", 47000, 80)
    g.emit(c, "同时命中 1001 和 1002", f.c2s(PA, b"prio a"), [("out2", t_none, "user0:1002")])
    g.emit(c, "同时命中 1001 和 1002", f.c2s(PA, b"prio b"), [("out2", t_none, "user0:1002")])
    f2 = TcpFlow("10.0.10.3", "10.0.10.2", 47001, 80)
    g.emit(c, "只命中 1001", f2.c2s(PA, b"prio c"), [("out1", t_none, "user0:1001")])

    # 11. VLAN 条件 + VLAN 剥离：user1 规则 1101（vlan 100，strip vlan）-> out1
    c = g.case("vlan_strip",
               "VLAN 条件与剥离：VLAN 100 的报文去掉标签后进 out1（长度减 4，以太类型 0x0800）；VLAN 200 不命中",
               ["user1:1101"])
    f = TcpFlow("10.0.11.1", "10.0.11.2", 49000, 8443, vlans=(100,))
    g.emit(c, "VLAN 100 %d" % 0, f.c2s(PA, b"vlan-100-a"), [("out1", t_strip_vlan)])
    g.emit(c, "VLAN 100 %d" % 1, f.c2s(PA, b"vlan-100-b"), [("out1", t_strip_vlan)])
    f2 = TcpFlow("10.0.11.3", "10.0.11.2", 49001, 8443, vlans=(200,))
    g.emit(c, "VLAN 200（不命中）", f2.c2s(PA, b"vlan-200"))

    # 12. 未命中任何规则（对照组）
    c = g.case("no_match", "不命中任何规则的报文不出现在任何输出口", [])
    g.emit(c, "UDP 10.0.9.1->10.0.9.2", udp_pkt("10.0.9.1", "10.0.9.2", 48000, 9999, b"nomatch 0"))
    g.emit(c, "UDP 10.0.9.1->10.0.9.2", udp_pkt("10.0.9.1", "10.0.9.2", 48000, 9999, b"nomatch 1"))
    f = TcpFlow("10.0.9.3", "10.0.9.4", 48001, 22)
    g.emit(c, "TCP 10.0.9.3->10.0.9.4", f.c2s(PA, b"SSH-2.0-e2e\r\n"))

    # 13. 畸形报文：不能导致崩溃，也不应输出
    c = g.case("malformed", "畸形报文（IPv4 头截断、总长超出帧长、TCP 头截断）：不崩溃、不输出", [])
    g.emit(c, "IPv4 头只有 10 字节", lambda tag: eth(MAC_SRV, MAC_CLI, ETH_IPV4) + bytes(
        [0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6]), embedded=False)

    def bad_len(tag):
        return eth(MAC_SRV, MAC_CLI, ETH_IPV4) + ipv4("10.0.12.1", "10.0.12.2", 17,
                                                      udp("10.0.12.1", "10.0.12.2", 1, 2, b"x" * 50),
                                                      tag, total_len=1000)
    g.emit(c, "IPv4 总长 1000 > 实际长度", bad_len)

    def short_tcp(tag):
        return eth(MAC_SRV, MAC_CLI, ETH_IPV4) + ipv4("10.0.12.3", "10.0.12.4", 6, b"\x01\x02" * 4, tag)
    g.emit(c, "TCP 头只有 8 字节", short_tcp)


# 命中统计不核对的规则：1001 与优先级更高的 1002 同时命中流 a，流 a 的报文是否计入 1001
# 取决于 stats_all_hits 的统计口径（当前实现只统计头部规则里优先级最高的一条），这里不做约定
RULE_STATS_SKIP = {"user0:1001"}


def rule_stats(cases):
    """按期望输出推算每条规则的命中包数和字节数（字节按输入报文原长）"""
    st = {}
    for c in cases:
        for e in c["expect"]:
            if e["rule"] in RULE_STATS_SKIP:
                continue
            user, rid = e["rule"].split(":")
            r = st.setdefault(user, {}).setdefault(rid, {"pkts": 0, "bytes": 0})
            r["pkts"] += 1
            r["bytes"] += e["in_len"]
    return st


def stats_response(user_stats):
    """按 GET /api/v1/users/{u}/stats?ids=... 的响应格式写出（自检用）"""
    return {"stats": [{"id": int(rid), "type": "?", "pkts": v["pkts"], "bytes": v["bytes"], "last_hit": 0}
                      for rid, v in sorted(user_stats.items(), key=lambda x: int(x[0]))],
            "missing": []}


# ---------------------------------------------------------------- 输出文件

def write_pcap(path, frames, nano=False):
    """经典 pcap 格式（小端），链路类型 1（以太网）。frames：[(ts_index, bytes)]"""
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    with open(path, "wb") as fp:
        fp.write(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, 1))
        for i, f in frames:                           # 每包间隔 1ms
            frac = (i % 1000) * (1000000 if nano else 1000)
            fp.write(struct.pack("<IIII", PCAP_TS_BASE + i // 1000, frac, len(f), len(f)))
            fp.write(f)


def write_ideal_outputs(out_dir, exp, corrupt):
    """按期望写出输出 pcap（顺序打乱，模拟 dfwd 的纳秒精度 pcap）；corrupt 时故意制造三类错误"""
    rnd = random.Random(20240101)
    per_port = {p: [] for p in exp["ports"]}
    for c in exp["cases"]:
        for e in c["expect"]:
            per_port[e["port"]].append(bytes.fromhex(e["hex"]))
    if corrupt:
        per_port["out1"].pop(0)                                   # 少一个包
        b = bytearray(per_port["out2"][0])
        b[-1] ^= 0xFF                                             # 改一个字节
        per_port["out2"][0] = bytes(b)
        nomatch = next(c for c in exp["cases"] if c["name"] == "no_match")
        tag = nomatch["inputs"][0]["tag"]
        per_port["out1"].append(bytes.fromhex(exp["input_hex"][str(tag)]))   # 多一个不该出现的包
    for port, frames in per_port.items():
        rnd.shuffle(frames)
        write_pcap(os.path.join(out_dir, exp["ports"][port]), list(enumerate(frames)), nano=True)
    for user, us in exp["rule_stats"].items():
        resp = stats_response(us)
        if corrupt and user == "user0":
            resp["stats"][0]["pkts"] += 1                          # 命中计数不符
        with open(os.path.join(out_dir, "stats-%s.json" % user), "w", encoding="utf-8") as fp:
            json.dump(resp, fp)


def write_seeds(seed_dir, g):
    here = os.path.dirname(os.path.abspath(__file__))
    for sub in ("fuzz_parse", "fuzz_proto", "fuzz_json", "fuzz_http"):
        os.makedirs(os.path.join(seed_dir, sub), exist_ok=True)

    def put(sub, name, data):
        with open(os.path.join(seed_dir, sub, name), "wb") as fp:
            fp.write(data)

    for tag, f, cname, _desc, _emb in g.inputs:
        put("fuzz_parse", "%03d-%s.bin" % (tag, cname), f)
    # 应用层载荷：HTTP 请求、完整与半截的 ClientHello、几个变体
    ch = tls_client_hello("PQ.E2E-TLS.example", 1600)
    proto_seeds = {
        "http-get": b"GET /index.html?q=1 HTTP/1.1\r\nHost: www.E2E-HTTP.example:8080\r\n\r\n",
        "http-abs": b"POST http://Abs.Example.ORG./p HTTP/1.0\r\nContent-Length: 0\r\n\r\n",
        "http-v6": b"OPTIONS * HTTP/1.1\r\nhost: [2001:db8::1]:8443\r\n\r\n",
        "http-partial": b"PATCH /x HTTP/1.1\r\nUser-Agent: a\r\nHo",
        "tls-full": ch,
        "tls-part": ch[:1000],
        "tls-small": tls_client_hello("a.b", 0),
        "tls-nosni": tls_client_hello("", 16),
    }
    for name, data in proto_seeds.items():
        put("fuzz_proto", name + ".bin", data)
    for name in ("rules_user0.json", "rules_user1.json", "dfwd.e2e.json"):
        p = os.path.join(here, name)
        if os.path.exists(p):
            with open(p, "rb") as fp:
                put("fuzz_json", name, fp.read())
    body = b'{"rules":[{"id":1,"type":"mask","dport":80,"action":{"port":"out1"}}]}'
    put("fuzz_http", "post-rules.txt",
        b"POST /api/v1/users/user0/rules?commit=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        b"Authorization: Bearer t0k3n\r\nContent-Type: application/json\r\n"
        b"Content-Length: %d\r\n\r\n" % len(body) + body)
    put("fuzz_http", "get-status.txt",
        b"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer x\r\n\r\n")
    put("fuzz_http", "expect.txt",
        b"PUT /api/v1/users/0/rules/7/prio HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 10\r\n\r\n"
        b'{"prio":1}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", help="输出目录（in.pcap、empty.pcap、expected.json）")
    ap.add_argument("--ideal-outputs", choices=("ok", "corrupt"),
                    help="同时写出理想的 out1.pcap/out2.pcap（检查脚本自检用）")
    ap.add_argument("--seed-dir", help="写出模糊测试种子")
    a = ap.parse_args()
    if not a.out_dir and not a.seed_dir:
        ap.error("需要 --out-dir 或 --seed-dir")

    g = Gen()
    build(g)

    if a.seed_dir:
        write_seeds(a.seed_dir, g)
        print("gen_pcap: %d seed packets written to %s" % (len(g.inputs), a.seed_dir))
    if not a.out_dir:
        return 0

    os.makedirs(a.out_dir, exist_ok=True)
    write_pcap(os.path.join(a.out_dir, "in.pcap"), [(t, f) for t, f, _c, _d, _e in g.inputs])
    write_pcap(os.path.join(a.out_dir, "empty.pcap"), [])
    exp = {
        "format": 1,
        "generator": "tests/e2e/gen_pcap.py",
        "input": "in.pcap",
        "ports": {"out1": "out1.pcap", "out2": "out2.pcap"},
        "tag_field": "IPv4 Identification / IPv6 Flow Label（VXLAN 内外层相同）",
        "totals": {"in": len(g.inputs)},
        "rule_stats": rule_stats(g.cases),
        "rule_stats_skip": sorted(RULE_STATS_SKIP),
        "cases": [],
        "input_hex": {str(t): f.hex() for t, f, _c, _d, _e in g.inputs},
    }
    for port in exp["ports"]:
        exp["totals"][port] = sum(1 for c in g.cases for e in c["expect"] if e["port"] == port)
    for c in g.cases:
        c = dict(c)
        c["counts"] = {p: sum(1 for e in c["expect"] if e["port"] == p) for p in exp["ports"]}
        exp["cases"].append(c)
    with open(os.path.join(a.out_dir, "expected.json"), "w", encoding="utf-8") as fp:
        json.dump(exp, fp, ensure_ascii=False, indent=1)
        fp.write("\n")
    if a.ideal_outputs:
        write_ideal_outputs(a.out_dir, exp, a.ideal_outputs == "corrupt")
    print("gen_pcap: %d input packets, expected out1=%d out2=%d -> %s"
          % (len(g.inputs), exp["totals"]["out1"], exp["totals"]["out2"], a.out_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
