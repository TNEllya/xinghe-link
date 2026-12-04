#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XHL/1 —— 星河互联 Lite 参考实现（共享库）

本文件是协议的可执行规范：iOS(Swift/CryptoKit) 与 HarmonyOS(ArkTS/cryptoFramework)
两端必须与本文件逐字节兼容。所有魔法数字都在这里定义，改协议请先改这里再改两端。

依赖：仅 cryptography（X25519 / Ed25519 / HKDF / AES-GCM）
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import time
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------- 常量
PROTO = 1
BEACON_PORT = 47820
HTTP_PORT = 47821
BROADCAST = "255.255.255.255"
MAGIC = b"XHL1"                      # 加密帧前缀
CHUNK = 1024 * 1024                  # 1 MiB 分片
CAPS = ["file", "clip", "mirror"]
UA = "xhl-refimpl/1"

SERVICE_TYPE = "_xhl._tcp"           # mDNS 服务类型（与 iOS NWBrowser 一致）


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def canon(obj: dict) -> bytes:
    """签名用规范化 JSON：键排序、无空格、UTF-8。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_file(path: str, bufsize: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------- 身份
@dataclass
class Identity:
    dev_id: str            # 16 hex
    name: str              # 人类可读设备名
    x_priv: bytes          # X25519 静态私钥 (raw 32)
    x_pub: bytes
    e_priv: bytes          # Ed25519 私钥 (raw 32)
    e_pub: bytes

    @property
    def fp(self) -> str:
        """设备指纹 = sha256(Ed25519 公钥) 前 8 字节。"""
        return hashlib.sha256(self.e_pub).hexdigest()[:16]

    def to_json(self) -> dict:
        return {
            "dev_id": self.dev_id,
            "name": self.name,
            "x_priv": b64e(self.x_priv),
            "x_pub": b64e(self.x_pub),
            "e_priv": b64e(self.e_priv),
            "e_pub": b64e(self.e_pub),
        }

    @staticmethod
    def from_json(d: dict) -> "Identity":
        return Identity(
            d["dev_id"], d["name"],
            b64d(d["x_priv"]), b64d(d["x_pub"]),
            b64d(d["e_priv"]), b64d(d["e_pub"]),
        )


def new_identity(name: str = "refimpl") -> Identity:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as ser

    xs = X25519PrivateKey.generate()
    es = Ed25519PrivateKey.generate()
    raw = lambda k: k.private_bytes(  # noqa: E731
        ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    pub = lambda k: k.public_key().public_bytes(  # noqa: E731
        ser.Encoding.Raw, ser.PublicFormat.Raw)
    return Identity(
        dev_id=os.urandom(8).hex(),
        name=name,
        x_priv=raw(xs), x_pub=pub(xs),
        e_priv=raw(es), e_pub=pub(es),
    )


def load_or_create_identity(path: str, name: str = "refimpl") -> Identity:
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return Identity.from_json(json.load(f))
    ident = new_identity(name)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(ident.to_json(), f, indent=2)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return ident


# ---------------------------------------------------------------- 密码学
def x25519(priv_raw: bytes, peer_pub_raw: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey,
    )
    from cryptography.hazmat.primitives import serialization as ser
    priv = X25519PrivateKey.from_private_bytes(priv_raw)
    peer = X25519PublicKey.from_public_bytes(peer_pub_raw)
    return priv.exchange(peer)


def ed25519_sign(priv_raw: bytes, msg: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as ser
    k = Ed25519PrivateKey.from_private_bytes(priv_raw)
    raw = lambda x: x.private_bytes(  # noqa: E731
        ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    return k.sign(msg)


def ed25519_verify(pub_raw: bytes, msg: bytes, sig: bytes) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def hkdf(ikm: bytes, salt: bytes, info: bytes, n: int = 64) -> bytes:
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)


def fp_of(pub_raw: bytes) -> str:
    return hashlib.sha256(pub_raw).hexdigest()[:16]


# ---------------------------------------------------------------- 会话密钥
def derive_session_keys(
    *,
    is_client: bool,
    my_static_priv: bytes, my_eph_priv: bytes,
    peer_static_pub: bytes, peer_eph_pub: bytes,
    salt: bytes, client_id: str, server_id: str,
) -> Tuple[bytes, bytes, str]:
    """返回 (k_c2s, k_s2c, sas)，永远按「客户端->服务端 / 服务端->客户端」命名。

    ikm 的拼接顺序是协议的一部分，两端必须一致：
        ikm = DH(static_c, eph_s) || DH(eph_c, static_s)
    """
    if is_client:
        s1 = x25519(my_static_priv, peer_eph_pub)    # DH(static_c, eph_s)
        s2 = x25519(my_eph_priv, peer_static_pub)    # DH(eph_c,  static_s)
    else:
        s1 = x25519(my_eph_priv, peer_static_pub)    # DH(eph_s, static_c) == 上式 s1
        s2 = x25519(my_static_priv, peer_eph_pub)    # DH(static_s, eph_c) == 上式 s2
    ikm = s1 + s2
    info = b"XHL/1|" + client_id.encode() + b"|" + server_id.encode()
    okm = hkdf(ikm, salt, info, 64)
    sas = "%06d" % (int.from_bytes(hkdf(okm, salt, b"XHL/1 sas", 4), "big") % 1_000_000)
    # 角色只影响 ikm 的拼接顺序；哪一半是 c2s / s2c 与角色无关。
    return okm[:32], okm[32:], sas


class Session:
    """一端（客户端或服务端）的收发封包器。多连接并发安全：nonce 随机。"""

    def __init__(self, sid: str, k_send: bytes, k_recv: bytes):
        self.sid = sid
        self.k_send = k_send
        self.k_recv = k_recv
        self.aad = b"XHL/1|" + sid.encode()
        self.sent = 0
        self.recvd = 0

    def seal(self, plain: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = os.urandom(12)
        ct = AESGCM(self.k_send).encrypt(nonce, plain, self.aad)
        self.sent += 1
        return MAGIC + nonce + ct

    def open(self, frame: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if not frame.startswith(MAGIC):
            raise ValueError("bad magic")
        frame = frame[len(MAGIC):]
        if len(frame) < 12 + 16:
            raise ValueError("short frame")
        nonce, ct = frame[:12], frame[12:]
        self.recvd += 1
        return AESGCM(self.k_recv).decrypt(nonce, ct, self.aad)


# ---------------------------------------------------------------- 发现信标
def beacon_record(ident: Identity, port: int, plat: str = "refimpl") -> bytes:
    return canon({
        "v": PROTO, "t": "xhl", "id": ident.dev_id, "name": ident.name,
        "pl": plat, "caps": CAPS, "port": port, "fp": ident.fp,
        "ts": int(time.time()),
    })


def parse_beacon(data: bytes) -> Optional[dict]:
    try:
        d = json.loads(data.decode("utf-8"))
    except Exception:
        return None
    if d.get("v") != PROTO or d.get("t") not in ("xhl", "probe"):
        return None
    return d


def open_beacon_sock(port: int = BEACON_PORT, bind: str = "0.0.0.0") -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind((bind, port))
    s.settimeout(0.3)
    return s


def local_ipv4s() -> List[str]:
    """枚举本机 IPv4（不依赖外部网络，仅用 UDP connect 取默认出口地址 + 主机名解析）。"""
    out = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))   # 不发包，仅选路
        out.append(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if ip not in out:
                out.append(ip)
    except OSError:
        pass
    return [ip for ip in out if not ip.startswith("127.")] or ["127.0.0.1"]


# ---------------------------------------------------------------- HTTP 小工具
#
# 注意：HTTP/1.1 是长连接，一个 Conn 只允许一个 makefile("rb")。
# 每次新建 makefile 会各自缓冲，导致下一响应的字节被上一个缓冲吞掉 —— 这是
# 移植到 Swift/ArkTS 时最容易踩的同一个坑（保持一个读缓冲）。
class Conn:
    def __init__(self, host: str, port: int, timeout: float = 15.0):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.rf = self.s.makefile("rb")

    def request(self, method: str, path: str,
                headers: Optional[Dict[str, str]] = None,
                body: bytes = b"") -> Tuple[int, Dict[str, str], bytes]:
        h = {"Host": "xhl", "Connection": "keep-alive", "User-Agent": UA,
             "Content-Length": str(len(body))}
        if body:
            h["Content-Type"] = "application/octet-stream"
        if headers:
            h.update(headers)
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        self.s.sendall(head.encode("latin-1") + body)
        return read_http_response(self.rf)

    def close(self) -> None:
        try:
            self.rf.close()
        finally:
            self.s.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def read_http_response(fp, want_body: bool = True) -> Tuple[int, Dict[str, str], bytes]:
    """极简 HTTP/1.1 响应读取（Content-Length 或 chunked）。"""
    line = fp.readline()
    if not line:
        raise ConnectionError("eof")
    parts = line.decode("latin-1").strip().split(" ", 2)
    status = int(parts[1])
    headers: Dict[str, str] = {}
    while True:
        h = fp.readline()
        if h in (b"\r\n", b"\n", b""):
            break
        k, _, v = h.decode("latin-1").partition(":")
        headers[k.strip().lower()] = v.strip()
    body = b""
    if want_body and status not in (204, 304):
        if headers.get("transfer-encoding", "").lower() == "chunked":
            while True:
                size_line = fp.readline().strip()
                size = int(size_line.split(b";")[0], 16)
                if size == 0:
                    fp.readline()
                    break
                body += fp.read(size)
                fp.read(2)
        else:
            n = int(headers.get("content-length", "0"))
            body = fp.read(n) if n else b""
    return status, headers, body


def http_request_once(
    host: str, port: int, method: str, path: str,
    headers: Optional[Dict[str, str]] = None, body: bytes = b"",
    timeout: float = 15.0,
) -> Tuple[int, Dict[str, str], bytes]:
    with Conn(host, port, timeout) as c:
        return c.request(method, path, headers, body)


def http_serve_forever(port: int, handler_cls, bind: str = "0.0.0.0"):
    from http.server import ThreadingHTTPServer
    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((bind, port), handler_cls)
    srv.daemon_threads = True
    return srv
