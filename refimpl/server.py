#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XHL/1 服务端（参考实现 / 协议一致性测试基准）

对应产品里的两端：
  * HarmonyOS 侧  -> harmony/entry/src/main/ets/xhl/XhlServer.ets
  * iOS 侧        -> ios/StarLink/Core/HTTPServer.swift  (接收端时)

运行：
    python refimpl/server.py --name "HarmonyPad" --recv ./recv
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler
from typing import Dict, Optional

import xhl as X


def _unique(name: str, d: str) -> str:
    """同名文件不覆盖，追加 (1)(2)…"""
    base, ext = os.path.splitext(name)
    cand, i = name, 1
    while os.path.exists(os.path.join(d, cand)):
        cand = f"{base} ({i}){ext}"
        i += 1
    return cand


class Store:
    """接收侧状态：一个 sid 一个目录，分片文件 + 位图，断电可续。"""

    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, exist_ok=True)
        self.lock = threading.Lock()

    def dir(self, sid: str) -> str:
        d = os.path.join(self.root, sid)
        os.makedirs(d, exist_ok=True)
        return d

    def meta_path(self, sid: str) -> str:
        return os.path.join(self.dir(sid), "meta.json")

    def load_meta(self, sid: str) -> Optional[dict]:
        p = self.meta_path(sid)
        if not os.path.exists(p):
            return None
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)

    def save_meta(self, sid: str, meta: dict) -> None:
        p = self.meta_path(sid)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=1)
        os.replace(tmp, p)

    def bitmap(self, sid: str, idx: int, chunks: int) -> bytearray:
        p = os.path.join(self.dir(sid), f"{idx}.bitmap")
        if os.path.exists(p):
            b = bytearray(open(p, "rb").read())
            if len(b) >= chunks:
                return bytearray(b[:chunks])
        return bytearray(chunks)

    def save_bitmap(self, sid: str, idx: int, bm: bytearray) -> None:
        p = os.path.join(self.dir(sid), f"{idx}.bitmap")
        tmp = p + ".tmp"
        with open(tmp, "wb") as f:
            f.write(bytes(bm))
        os.replace(tmp, p)

    def part_path(self, sid: str, idx: int) -> str:
        return os.path.join(self.dir(sid), f"{idx}.part")


class State:
    def __init__(self, ident: X.Identity, store: Store, port: int,
                 require_sas: bool = False, plat: str = "refimpl"):
        self.ident = ident
        self.store = store
        self.port = port
        self.require_sas = require_sas
        self.plat = plat
        self.sessions: Dict[str, X.Session] = {}
        self.pending: Dict[str, dict] = {}     # sid -> 握手中间态
        self.sas: Dict[str, str] = {}
        self.lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "XHL/1"
    state: State = None  # type: ignore  # 由 http_serve_forever 注入

    # ------------------------------------------------------------ 输出
    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, code: int, obj: dict) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def _err(self, code: int, msg: str) -> None:
        self._json(code, {"ok": False, "err": msg})

    def log_message(self, fmt, *args):  # 静音，改成可选
        if os.environ.get("XHL_VERBOSE"):
            super().log_message(fmt, *args)

    # ------------------------------------------------------------ 加解密
    def _read_body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _sess(self) -> Optional[X.Session]:
        sid = self.headers.get("X-XHL-Sess", "")
        with self.state.lock:
            return self.state.sessions.get(sid)

    def _open(self, sess: X.Session) -> dict:
        raw = self._read_body()
        return json.loads(sess.open(raw).decode("utf-8"))

    def _sealed(self, sess: X.Session, obj: dict, code: int = 200) -> None:
        self._send(code, sess.seal(json.dumps(obj, ensure_ascii=False).encode("utf-8")))

    # ------------------------------------------------------------ GET
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/xhl/v1/info":
            return self._json(200, {
                "v": X.PROTO, "id": self.state.ident.dev_id, "name": self.state.ident.name,
                "pl": self.state.plat, "caps": X.CAPS, "fp": self.state.ident.fp,
                "port": self.state.port,
            })
        sess = self._sess()
        if not sess:
            return self._err(401, "no session")
        if path == "/xhl/v1/state":
            return self._sealed(sess, {"ok": True, **self._all_state()})
        if path.startswith("/xhl/v1/blob/"):
            parts = path.split("/")            # ['', 'xhl', 'v1', 'blob', sid, idx]
            return self._blob_status(sess, parts[4], int(parts[5]))
        return self._err(404, "not found")

    def _all_state(self) -> dict:
        out = []
        for tid in os.listdir(self.state.store.root):
            meta = self.state.store.load_meta(tid)
            if not meta:
                continue
            items = []
            for it in meta["items"]:
                bm = self.state.store.bitmap(tid, it["idx"], it["chunks"])
                items.append({"idx": it["idx"], "name": it["name"], "from": meta.get("from_name", ""),
                              "done": sum(bm), "chunks": it["chunks"]})
            out.append({"tid": tid, "items": items})
        return {"transfers": out}

    def _blob_status(self, sess: X.Session, tid: str, idx: int):
        meta = self.state.store.load_meta(tid)
        if not meta:
            return self._err(404, "no such transfer")
        it = next((i for i in meta["items"] if i["idx"] == idx), None)
        if not it:
            return self._err(404, "no such idx")
        bm = self.state.store.bitmap(tid, idx, it["chunks"])
        return self._sealed(sess, {"ok": True, "tid": tid, "idx": idx, "chunks": it["chunks"],
                                   "chunk": it["chunk"], "size": it["size"],
                                   "bitmap": X.b64e(bytes(bm))})

    # ------------------------------------------------------------ POST / PUT
    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/xhl/v1/handshake":
            return self._handshake()
        sess = self._sess()
        if not sess:
            return self._err(401, "no session")
        try:
            body = self._open(sess)
        except Exception as e:  # noqa: BLE001
            return self._err(400, f"bad frame: {e}")
        if path == "/xhl/v1/confirm":
            return self._confirm(sess, body)
        if path == "/xhl/v1/offer":
            return self._offer(sess, body)
        if path == "/xhl/v1/finalize":
            return self._finalize(sess, body)
        return self._err(404, "not found")

    def do_PUT(self):
        path, _, query = self.path.partition("?")
        if not path.startswith("/xhl/v1/blob/"):
            return self._err(404, "not found")
        parts = path.split("/")
        sid, idx_s = parts[4], parts[5]
        sess = self._sess()
        if not sess:
            return self._err(401, "no session")
        off = int(dict(p.split("=", 1) for p in query.split("&") if "=" in p).get("off", "0"))
        frame = self._read_body()
        try:
            raw = sess.open(frame)
        except Exception as e:  # noqa: BLE001
            return self._err(400, f"bad frame: {e}")
        return self._put_chunk(sess, sid, int(idx_s), off, raw)

    # ------------------------------------------------------------ 业务
    def _handshake(self):
        try:
            hello = json.loads(self._read_body().decode("utf-8"))
        except Exception as e:  # noqa: BLE001
            return self._err(400, f"bad json: {e}")
        need = {"v", "id", "name", "spk", "epk", "salt", "ts", "sig"}
        if not need.issubset(hello) or hello["v"] != X.PROTO:
            return self._err(400, "bad hello")
        if abs(time.time() - int(hello["ts"])) > 120:
            return self._err(400, "clock skew")

        # 验签：客户端对自身记录（除 sig）签名
        sig = X.b64d(hello["sig"])
        unsigned = {k: v for k, v in hello.items() if k != "sig"}
        ed_pub = X.b64d(hello.get("edpk", "")) if hello.get("edpk") else None
        if not ed_pub or not X.ed25519_verify(ed_pub, X.canon(unsigned), sig):
            return self._err(401, "bad signature")

        ident = self.state.ident
        sid = os.urandom(8).hex()
        salt = X.b64d(hello["salt"])
        eph = X.new_identity("eph")
        mine = {
            "v": X.PROTO, "id": ident.dev_id, "name": ident.name, "pl": self.state.plat,
            "spk": X.b64e(ident.x_pub), "epk": X.b64e(eph.x_pub),
            "edpk": X.b64e(ident.e_pub), "salt": hello["salt"], "ts": int(time.time()),
            "sid": sid,
        }
        # 签名覆盖除 sig 以外的完整响应体（含 sid），客户端按同样口径验签
        mine["sig"] = X.b64e(X.ed25519_sign(ident.e_priv, X.canon(mine)))

        kc, ks, sas = X.derive_session_keys(
            is_client=False,
            my_static_priv=ident.x_priv, my_eph_priv=eph.x_priv,
            peer_static_pub=X.b64d(hello["spk"]), peer_eph_pub=X.b64d(hello["epk"]),
            salt=salt, client_id=hello["id"], server_id=ident.dev_id,
        )
        sess = X.Session(sid, k_send=ks, k_recv=kc)
        with self.state.lock:
            self.state.sessions[sid] = sess
            self.state.sas[sid] = sas
            self.state.pending[sid] = {"peer": hello["id"], "peer_name": hello["name"],
                                       "peer_fp": X.fp_of(ed_pub)}
        if os.environ.get("XHL_VERBOSE"):
            print(f"[handshake] peer={hello['name']}({hello['id']}) fp={X.fp_of(ed_pub)} sas={sas}")
        self._json(200, {**mine, "sid": sid})
        return None

    def _confirm(self, sess: X.Session, body: dict):
        got = str(body.get("sas", ""))
        want = self.state.sas.get(sess.sid, "")
        if got and got != want:
            return self._sealed(sess, {"ok": False, "err": "sas mismatch"}, 403)
        with self.state.lock:
            info = self.state.pending.get(sess.sid, {})
        return self._sealed(sess, {"ok": True, "sid": sess.sid,
                                   "peer": info.get("peer_name", "?"),
                                   "peer_fp": info.get("peer_fp", "")})

    def _offer(self, sess: X.Session, body: dict):
        items = body.get("items") or []
        if not items:
            return self._sealed(sess, {"ok": False, "err": "empty offer"})

        # 传输 ID 由「发起方设备 id + 文件清单」派生 —— 关键设计：
        # 重连会换 session（新 sid），但 tid 不变，因此位图天然可续传。
        key = json.dumps({"f": body.get("from", ""), "i": items},
                         sort_keys=True, separators=(",", ":"))
        tid = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

        meta = {"from": body.get("from", ""), "from_name": body.get("from_name", ""),
                "ts": int(time.time()), "items": []}
        for it in items:
            size = int(it["size"])
            chunk = int(it.get("chunk", X.CHUNK))
            chunks = max(1, (size + chunk - 1) // chunk)
            meta["items"].append({
                "idx": int(it["idx"]), "name": str(it["name"]), "size": size,
                "chunk": chunk, "chunks": chunks, "sha256": it.get("sha256", ""),
            })
            p = self.state.store.part_path(tid, int(it["idx"]))
            if not os.path.exists(p) or os.path.getsize(p) != size:
                with open(p, "wb") as f:
                    f.truncate(size)
        self.state.store.save_meta(tid, meta)
        need = []
        for it in meta["items"]:
            bm = self.state.store.bitmap(tid, it["idx"], it["chunks"])
            need.append({"idx": it["idx"], "bitmap": X.b64e(bytes(bm))})
        return self._sealed(sess, {"ok": True, "sid": sess.sid, "tid": tid,
                                   "accept": [i["idx"] for i in meta["items"]],
                                   "need": need})

    def _put_chunk(self, sess: X.Session, tid: str, idx: int, off: int, data: bytes):
        meta = self.state.store.load_meta(tid)
        if not meta:
            return self._sealed(sess, {"ok": False, "err": "no meta"}, 404)
        it = next((i for i in meta["items"] if i["idx"] == idx), None)
        if not it:
            return self._sealed(sess, {"ok": False, "err": "no idx"}, 404)
        chunk = it["chunk"]
        if off % chunk != 0:
            return self._sealed(sess, {"ok": False, "err": "unaligned offset"}, 400)
        if len(data) > chunk:
            return self._sealed(sess, {"ok": False, "err": "chunk too large"}, 400)
        if off + len(data) > it["size"]:
            return self._sealed(sess, {"ok": False, "err": "past eof"}, 400)

        with self.state.store.lock:
            p = self.state.store.part_path(tid, idx)
            with open(p, "r+b") as f:
                f.seek(off)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            n = off // chunk
            bm = self.state.store.bitmap(tid, idx, it["chunks"])
            bm[n] = 1
            self.state.store.save_bitmap(tid, idx, bm)
            done = sum(bm)
        return self._sealed(sess, {"ok": True, "tid": tid, "idx": idx, "got": off + len(data),
                                   "chunks_done": done, "chunks": it["chunks"]})

    def _finalize(self, sess: X.Session, body: dict):
        tid = str(body.get("tid", "")) or sess.sid
        meta = self.state.store.load_meta(tid)
        if not meta:
            return self._sealed(sess, {"ok": False, "err": "no meta"}, 404)
        results = []
        for it in meta["items"]:
            bm = self.state.store.bitmap(tid, it["idx"], it["chunks"])
            if sum(bm) != it["chunks"]:
                results.append({"idx": it["idx"], "ok": False, "err": "incomplete",
                                "missing": [i for i, v in enumerate(bm) if not v][:16]})
                continue
            p = self.state.store.part_path(tid, it["idx"])
            got = X.sha256_file(p)
            ok = (not it["sha256"]) or got == it["sha256"]
            final = os.path.join(self.state.store.dir(tid), _unique(it["name"], self.state.store.dir(tid)))
            if ok:
                os.replace(p, final)
                try:
                    os.remove(os.path.join(self.state.store.dir(tid), f"{it['idx']}.bitmap"))
                except OSError:
                    pass
            results.append({"idx": it["idx"], "ok": ok, "sha256": got,
                            "path": final if ok else "", "err": "" if ok else "hash mismatch"})
        return self._sealed(sess, {"ok": all(r["ok"] for r in results), "tid": tid, "items": results})


def serve(ident: X.Identity, recv: str, port: int = X.HTTP_PORT,
          bind: str = "0.0.0.0", require_sas: bool = False, beacon: bool = True):
    store = Store(recv)
    state = State(ident, store, port, require_sas)
    Handler.state = state
    srv = X.http_serve_forever(port, Handler, bind)

    stop = threading.Event()
    if beacon:
        def beacon_loop():
            s = X.open_beacon_sock(X.BEACON_PORT, bind)
            rec = X.beacon_record(ident, port)
            last = 0.0
            while not stop.is_set():
                try:
                    now = time.time()
                    if now - last > 1.0:
                        try:
                            s.sendto(rec, (X.BROADCAST, X.BEACON_PORT))
                            for ip in X.local_ipv4s():
                                try:
                                    s.sendto(rec, (ip.rsplit(".", 1)[0] + ".255", X.BEACON_PORT))
                                except OSError:
                                    pass
                        except OSError:
                            pass
                        last = now
                    data, addr = s.recvfrom(2048)
                    d = X.parse_beacon(data)
                    if d and d.get("t") == "probe":
                        s.sendto(rec, addr)
                except OSError:
                    continue
        threading.Thread(target=beacon_loop, daemon=True).start()

    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, stop


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="HarmonyPad")
    ap.add_argument("--recv", default="./recv")
    ap.add_argument("--port", type=int, default=X.HTTP_PORT)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--id-file", default="identity-server.json")
    ap.add_argument("--require-sas", action="store_true")
    a = ap.parse_args()

    ident = X.load_or_create_identity(a.id_file, a.name)
    srv, stop = serve(ident, a.recv, a.port, a.bind, a.require_sas)
    print(f"[xhl] {a.name} id={ident.dev_id} fp={ident.fp} http=:{a.port} beacon=:{X.BEACON_PORT}")
    print(f"[xhl] 接收目录 {os.path.abspath(a.recv)}  (Ctrl-C 停止)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop.set()
        srv.shutdown()


if __name__ == "__main__":
    main()
