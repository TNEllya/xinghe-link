#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XHL/1 客户端（参考实现）—— 等价于 iOS 13 端行为：
  发现(主动 probe) -> 握手(Ed25519 验签 + X25519 双 DH) -> SAS 确认
  -> offer -> 按位图跳过已完成分片 -> PUT 分片 -> finalize 校验

用法：
    python refimpl/client.py --file big.bin                 # 全自动发现
    python refimpl/client.py --file big.bin --host 192.168.43.1
    python refimpl/client.py --file big.bin --stop-after 3  # 模拟中断，再跑一次验证续传
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from typing import Dict, List, Optional, Tuple

import xhl as X


# ---------------------------------------------------------------- 发现
def discover(timeout: float = 2.0, verbose: bool = True) -> List[dict]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", 0))
    s.settimeout(0.2)
    probe = X.canon({"v": X.PROTO, "t": "probe"})
    targets = {X.BROADCAST, "127.0.0.1"}
    for ip in X.local_ipv4s():
        targets.add(ip.rsplit(".", 1)[0] + ".255")
        targets.add(ip)
    for t in targets:
        try:
            s.sendto(probe, (t, X.BEACON_PORT))
        except OSError:
            pass
    found: Dict[str, dict] = {}
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            data, addr = s.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            # Windows: 向无人端口发探测会回 ICMP unreachable，随后 recvfrom 抛
            # ConnectionResetError(10054)。这是正常现象，跳过即可。
            continue
        d = X.parse_beacon(data)
        if d and d.get("t") == "xhl":
            d["ip"] = addr[0]
            found[d.get("id", addr[0])] = d
            if verbose:
                print(f"  · 发现 {d.get('name')} @ {addr[0]}:{d.get('port')} "
                      f"pl={d.get('pl')} fp={d.get('fp')}")
    s.close()
    return list(found.values())


# ---------------------------------------------------------------- 握手
class Peer:
    def __init__(self, sess: X.Session, sas: str, info: dict):
        self.sess = sess
        self.sas = sas
        self.info = info


def handshake(host: str, port: int, ident: X.Identity,
              plat: str = "ios13", auto_confirm: bool = True) -> Peer:
    eph = X.new_identity("eph")
    salt = os.urandom(32)
    hello = {
        "v": X.PROTO, "id": ident.dev_id, "name": ident.name, "pl": plat,
        "spk": X.b64e(ident.x_pub), "epk": X.b64e(eph.x_pub),
        "edpk": X.b64e(ident.e_pub), "salt": X.b64e(salt), "ts": int(time.time()),
    }
    hello["sig"] = X.b64e(X.ed25519_sign(ident.e_priv, X.canon(hello)))
    st, _, body = X.http_request_once(host, port, "POST", "/xhl/v1/handshake",
                                      body=X.canon(hello))
    if st != 200:
        raise RuntimeError(f"handshake {st}: {body[:200]!r}")
    srv = json.loads(body)
    sig = X.b64d(srv.pop("sig"))
    if not X.ed25519_verify(X.b64d(srv["edpk"]), X.canon(srv), sig):
        raise RuntimeError("server signature invalid")
    if srv["salt"] != hello["salt"]:
        raise RuntimeError("salt mismatch")

    kc, ks, sas = X.derive_session_keys(
        is_client=True,
        my_static_priv=ident.x_priv, my_eph_priv=eph.x_priv,
        peer_static_pub=X.b64d(srv["spk"]), peer_eph_pub=X.b64d(srv["epk"]),
        salt=salt, client_id=ident.dev_id, server_id=srv["id"],
    )
    sess = X.Session(srv["sid"], k_send=kc, k_recv=ks)

    # 确认（真机上这里是把 6 位 SAS 显示给人看/扫码核对）
    payload = sess.seal(json.dumps({"sas": sas if auto_confirm else ""}).encode())
    st, _, body = X.http_request_once(host, port, "POST", "/xhl/v1/confirm",
                                      {"X-XHL-Sess": sess.sid, "Content-Type": "application/octet-stream"},
                                      payload)
    if st != 200:
        raise RuntimeError(f"confirm {st}: {body[:200]!r}")
    res = json.loads(sess.open(body))
    if not res.get("ok"):
        raise RuntimeError(f"confirm rejected: {res}")
    return Peer(sess, sas, srv)


# ---------------------------------------------------------------- 传输
def put_chunk(conn: X.Conn, sess: X.Session, tid: str, idx: int, off: int, chunk: bytes) -> dict:
    st, _, body = conn.request(
        "PUT", f"/xhl/v1/blob/{tid}/{idx}?off={off}",
        {"X-XHL-Sess": sess.sid, "Content-Type": "application/octet-stream"}, sess.seal(chunk))
    if st != 200:
        raise RuntimeError(f"put {st}: {body[:200]!r}")
    return json.loads(sess.open(body))


def send_file(host: str, port: int, ident: X.Identity, file_path: str,
              stop_after: Optional[int] = None) -> bool:
    size = os.path.getsize(file_path)
    name = os.path.basename(file_path)
    print(f"[*] 目标 {host}:{port}  文件 {name} {size/1048576:.2f} MiB")
    peer = handshake(host, port, ident)
    print(f"[*] 握手完成 sid={peer.sess.sid} SAS={peer.sas} 对端={peer.info.get('name')}")

    sock = X.Conn(host, port, timeout=30)
    try:
        print("[*] 计算 sha256 ...")
        digest = X.sha256_file(file_path)

        offer = {"from": ident.dev_id, "from_name": ident.name, "items": [{
            "idx": 0, "name": name, "size": size, "sha256": digest, "chunk": X.CHUNK,
        }]}
        st, _, body = sock.request(
            "POST", "/xhl/v1/offer",
            {"X-XHL-Sess": peer.sess.sid, "Content-Type": "application/octet-stream"},
            peer.sess.seal(json.dumps(offer).encode()))
        if st != 200:
            raise RuntimeError(f"offer {st}: {body[:300]!r}")
        res = json.loads(peer.sess.open(body))
        if not res.get("ok"):
            raise RuntimeError(f"offer rejected: {res}")
        tid = res["tid"]
        it = res["need"][0]
        bm = X.b64d(it["bitmap"])
        chunks = (size + X.CHUNK - 1) // X.CHUNK
        todo = [i for i in range(chunks) if i >= len(bm) or not bm[i]]
        print(f"[*] tid={tid} 共 {chunks} 片，服务端已有 {chunks-len(todo)} 片，待传 {len(todo)} 片")

        t0 = time.time()
        sent = 0
        with open(file_path, "rb") as f:
            for n, i in enumerate(todo):
                if stop_after is not None and n >= stop_after:
                    print(f"[!] 模拟中断：已传 {n} 片，退出（重跑可续传）")
                    return False
                f.seek(i * X.CHUNK)
                buf = f.read(X.CHUNK)
                r = put_chunk(sock, peer.sess, tid, 0, i * X.CHUNK, buf)
                sent += len(buf)
                if (n + 1) % 4 == 0 or n + 1 == len(todo):
                    el = max(1e-6, time.time() - t0)
                    pct = 100.0 * r["chunks_done"] / r["chunks"]
                    print(f"\r    上传 {pct:5.1f}%  {sent/1048576:7.2f} MiB  "
                          f"{sent/el/1048576:6.2f} MiB/s", end="", flush=True)
        print()

        st, _, body = sock.request(
            "POST", "/xhl/v1/finalize",
            {"X-XHL-Sess": peer.sess.sid, "Content-Type": "application/octet-stream"},
            peer.sess.seal(json.dumps({"tid": tid}).encode()))
        if st != 200:
            raise RuntimeError(f"finalize {st}: {body[:300]!r}")
        fin = json.loads(peer.sess.open(body))
        ok = fin.get("ok") and fin["items"][0]["ok"]
        print(f"[{'✓' if ok else '✗'}] finalize: {fin['items'][0]}")
        return bool(ok)
    finally:
        sock.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--host", default="")
    ap.add_argument("--port", type=int, default=X.HTTP_PORT)
    ap.add_argument("--name", default="iPhone")
    ap.add_argument("--id-file", default="identity-client.json")
    ap.add_argument("--stop-after", type=int, default=None)
    ap.add_argument("--no-discover", action="store_true")
    a = ap.parse_args()

    ident = X.load_or_create_identity(a.id_file, a.name)
    host, port = a.host, a.port
    if not host:
        print("[*] 广播探测 ...")
        peers = discover()
        if not peers:
            print("[x] 没发现设备。检查：两端是否同一 Wi-Fi/热点、防火墙是否放行 UDP 47820")
            sys.exit(2)
        p = peers[0]
        host, port = p["ip"], int(p.get("port", X.HTTP_PORT))
    ok = send_file(host, port, ident, a.file, a.stop_after)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
