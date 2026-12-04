#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
probe_huaweishare.py —— 真·华为分享（Huawei Share / 星闪·星河互联）取证工具

用途：当你想判断"iOS 能不能直接跟华为分享互通"时，先用它把对端**实际**暴露了什么
量出来，而不是猜。它只做三件事，全部只读、不发任何破坏性报文：

  1) ARP 表 / 网段扫描：谁是邻居（含华为手机 192.168.43.1 这类热点网关）
  2) mDNS/DNS-SD 查询：一次性问一长串服务类型，把 PTR/SRV/TXT/A 全打出来
  3) 端口探测 + banner：对候选端口做 TCP connect，能连上的抓 HTTP 头

为什么需要它：华为分享在鸿蒙侧是「Wi-Fi Direct(P2P) + 802.11 厂商私有 action frame +
私有载荷」的组合。iOS 侧：
  · 没有任何 Wi-Fi Direct / P2P API
  · 无法发送或接收 802.11 管理帧（无 monitor/injection）
  · 无法得知 P2P GO 的 WPA2 密钥
所以纯 iOS 客户端**不可能**完成华为分享的发现与配对。但「华为分享」在个别版本上
会同时把服务挂到普通局域网（mDNS / 固定端口 / HTTP 收件口），这部分是可达的 ——
本工具就是用来确认"你的那台设备到底有没有开这个口子"。

用法：
    python tools/probe_huaweishare.py                    # 自动取本机网段
    python tools/probe_huaweishare.py --target 192.168.43.1
    python tools/probe_huaweishare.py --target 192.168.43.1 --ports 8000,8080,5000
    python tools/probe_huaweishare.py --json out.json
"""

from __future__ import annotations

import argparse
import json
import random
import socket
import struct
import subprocess
import sys
import time
from typing import Dict, List, Optional, Tuple

# 常见的"华为侧可能会开"的服务类型 —— 逐个问，命中的会原样打出来
SERVICE_TYPES = [
    "_huawei-share._tcp.local",
    "_huaweishare._tcp.local",
    "_hwshare._tcp.local",
    "_huawei._tcp.local",
    "_hisuite._tcp.local",
    "_hicloud._tcp.local",
    "_hap._tcp.local",              # HomeKit，用于确认 mDNS 本身通
    "_http._tcp.local",
    "_smb._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_xhl._tcp.local",              # 本项目
]

# 候选端口：华为/安卓近场传输生态里出现过的常见口 + 本项目
DEFAULT_PORTS = [80, 443, 5000, 7001, 8000, 8080, 8081, 8443, 9000, 10001,
                 12345, 23456, 3724, 4711, 47820, 47821, 5555, 6666, 8888]

MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353


# ---------------------------------------------------------------- mDNS

def build_query(name: str, qtype: int = 12) -> bytes:
    tid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0, 1, 0, 0, 0)
    qname = b""
    for part in name.split("."):
        if not part:
            continue
        qname += bytes([len(part)]) + part.encode("ascii")
    qname += b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def read_name(data: bytes, off: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    end = off
    hops = 0
    while True:
        if off >= len(data) or hops > 32:
            break
        ln = data[off]
        if ln == 0:
            off += 1
            if not jumped:
                end = off
            break
        if ln & 0xC0 == 0xC0:                      # 压缩指针
            if off + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            hops += 1
            continue
        labels.append(data[off + 1: off + 1 + ln].decode("utf-8", "replace"))
        off += 1 + ln
    return ".".join(labels), end


def parse_mdns(data: bytes) -> List[Dict[str, object]]:
    out: List[Dict[str, object]] = []
    if len(data) < 12:
        return out
    _, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    off = 12
    for _ in range(qd):
        _, off = read_name(data, off)
        off += 4
    for _ in range(an + ns + ar):
        if off >= len(data):
            break
        name, off = read_name(data, off)
        if off + 10 > len(data):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off: off + 10])
        off += 10
        rdata = data[off: off + rdlen]
        off += rdlen
        rec: Dict[str, object] = {"name": name, "type": rtype, "ttl": ttl}
        if rtype == 12:                             # PTR
            rec["ptr"], _ = read_name(data, off - rdlen)
            rec["kind"] = "PTR"
        elif rtype == 33 and rdlen >= 6:            # SRV
            _, _, port = struct.unpack("!HHH", rdata[:6])
            target, _ = read_name(data, off - rdlen + 6)
            rec.update({"kind": "SRV", "port": port, "target": target})
        elif rtype == 16:                           # TXT
            txt = rdata[1:] if rdata else b""
            rec.update({"kind": "TXT", "txt": txt.decode("utf-8", "replace")})
        elif rtype == 1 and rdlen == 4:             # A
            rec.update({"kind": "A", "ip": socket.inet_ntoa(rdata)})
        else:
            rec.update({"kind": f"type{rtype}"})
        out.append(rec)
    return out


def mdns_scan(timeout: float = 2.5, verbose: bool = True) -> List[Dict[str, object]]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_REUSEPORT"), 1)
    except (AttributeError, OSError):
        pass
    s.bind(("", 0))
    s.settimeout(0.25)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)

    for st in SERVICE_TYPES:
        try:
            s.sendto(build_query(st), (MDNS_ADDR, MDNS_PORT))
        except OSError:
            pass

    found: Dict[str, Dict[str, object]] = {}
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            data, addr = s.recvfrom(9000)
        except socket.timeout:
            continue
        except OSError:
            continue
        for rec in parse_mdns(data):
            key = f"{rec.get('kind')}|{rec.get('name')}|{rec.get('port','')}|{rec.get('ip','')}"
            if key not in found:
                rec["from"] = addr[0]
                found[key] = rec
                if verbose:
                    desc = f"{rec.get('kind')} {rec.get('name')}"
                    if rec.get("port"):
                        desc += f" :{rec['port']}"
                    if rec.get("ip"):
                        desc += f" -> {rec['ip']}"
                    if rec.get("txt"):
                        desc += f" txt={rec['txt']}"
                    print(f"    {desc}")
    s.close()
    return list(found.values())


# ---------------------------------------------------------------- ARP / 网段

def local_ips() -> List[str]:
    ips: List[str] = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("10.255.255.255", 1))
        ips.append(sock.getsockname()[0])
        sock.close()
    except OSError:
        pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return [i for i in ips if not i.startswith("127.")]


def arp_table() -> List[Tuple[str, str]]:
    """返回 [(ip, mac)]，Windows/Linux/macOS 通用"""
    rows: List[Tuple[str, str]] = []
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=8).stdout
    except Exception:  # noqa: BLE001
        return rows
    for line in out.splitlines():
        parts = line.split()
        for p in parts:
            if p.count(".") == 3 and all(x.isdigit() for x in p.split(".")):
                ip = p
                mac = next((q for q in parts if "-" in q and len(q) >= 11), "")
                rows.append((ip, mac))
                break
    return rows


# ---------------------------------------------------------------- 端口

def probe_port(ip: str, port: int, timeout: float = 0.6) -> Optional[str]:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    banner = ""
    try:
        s.settimeout(0.8)
        if port in (80, 8080, 8000, 8081, 5000, 8888):
            s.sendall(b"GET / HTTP/1.0\r\nHost: probe\r\nUser-Agent: xhl-probe\r\n\r\n")
        data = s.recv(512)
        banner = data.decode("latin-1", "replace").replace("\r", " ").replace("\n", " ")[:160]
    except OSError:
        pass
    finally:
        s.close()
    return banner or "(open, no banner)"


def scan_ports(ip: str, ports: List[int]) -> Dict[int, str]:
    hits: Dict[int, str] = {}
    for p in ports:
        b = probe_port(ip, p)
        if b is not None:
            hits[p] = b
            print(f"    {ip}:{p} 开放  {b[:90]}")
    return hits


# ---------------------------------------------------------------- 主流程

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="", help="对端 IP（可多次传，逗号分隔）")
    ap.add_argument("--ports", default="", help="逗号分隔端口，默认候选表")
    ap.add_argument("--timeout", type=float, default=2.5)
    ap.add_argument("--json", default="", help="把结果写到该 JSON 文件")
    ap.add_argument("--no-arp", action="store_true")
    a = ap.parse_args()

    report: Dict[str, object] = {"time": time.strftime("%Y-%m-%d %H:%M:%S"),
                                 "local_ips": local_ips(),
                                 "mdns": [], "arp": [], "ports": {}}
    print(f"[*] 本机地址: {', '.join(report['local_ips']) or '(无)'}")  # type: ignore[arg-type]

    print("[*] mDNS/DNS-SD 扫描 …")
    mdns = mdns_scan(a.timeout)
    report["mdns"] = mdns
    if not mdns:
        print("    （无应答。若连 _hap._tcp / _http._tcp 都没有，说明组播被网络或防火墙挡了）")

    targets: List[str] = [t.strip() for t in a.target.split(",") if t.strip()]
    if not a.no_arp:
        print("[*] ARP 邻居表 …")
        arp = arp_table()
        report["arp"] = arp
        for ip, mac in arp:
            if not targets and any(ip.rsplit(".", 1)[0] == l.rsplit(".", 1)[0]
                                   for l in report["local_ips"]):  # type: ignore[arg-type]
                targets.append(ip)
        print(f"    邻居 {len(arp)} 条，候选目标 {len(targets)} 个")

    ports = [int(p) for p in a.ports.split(",") if p.strip()] if a.ports else DEFAULT_PORTS
    for ip in targets:
        print(f"[*] 端口探测 {ip} ({len(ports)} 个端口) …")
        hits = scan_ports(ip, ports)
        report["ports"][ip] = hits  # type: ignore[index]

    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        print(f"[*] 结果已写入 {a.json}")

    print("\n结论口径：")
    print("  · 若只看到 _xhl._tcp 与 47821 开放 → 说明本项目的两端在跑，互通可用。")
    print("  · 若能看到 _huawei-share/_hwshare 之类并给出 SRV 端口 → 该机型把华为分享")
    print("    挂到了普通局域网，可作为桥接点继续逆向（见 docs/FEASIBILITY.md）。")
    print("  · 若只有 iOS 侧可连的 HTTP 口 → 只能走浏览器/HTTP 收件箱，不是华为分享协议。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
