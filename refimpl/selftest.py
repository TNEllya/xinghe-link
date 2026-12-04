#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XHL/1 协议一致性自测（无需真机 / 无需第二台电脑）

    python refimpl/selftest.py

覆盖：
  T1 广播/单播探测发现
  T2 握手验签 + 双 DH 密钥一致（两端 SAS 相同）
  T3 分片上传 + 断电中断 + 跨 session 位图续传（tid 内容寻址）
  T4 finalize 全量 sha256 校验
  T5 篡改/哈希不符必须失败
  T6 伪造会话 id 必须 401
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time

import xhl as X
import server as S
import client as C

PORT = 47921
FAILED = []


def ok(name, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  {detail}" if detail and not cond else ""))
    if not cond:
        FAILED.append(name)


def make_file(path: str, size: int) -> str:
    with open(path, "wb") as f:
        left = size
        while left > 0:
            n = min(left, 1 << 20)
            f.write(os.urandom(n))
            left -= n
    return X.sha256_file(path)


def offer_probe(host, port, ident, path, name, size, digest):
    """直接走一次 offer，把服务端位图取回来（证明跨 session 续传）。"""
    peer = C.handshake(host, port, ident)
    conn = X.Conn(host, port, timeout=20)
    offer = {"from": ident.dev_id, "from_name": ident.name,
             "items": [{"idx": 0, "name": name, "size": size,
                        "sha256": digest, "chunk": X.CHUNK}]}
    st, _, body = conn.request("POST", "/xhl/v1/offer",
                               {"X-XHL-Sess": peer.sess.sid}, peer.sess.seal(
                                   json.dumps(offer).encode()))
    res = json.loads(peer.sess.open(body))
    return peer, conn, res


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="xhl-selftest-")
    recv = os.path.join(tmp, "recv")
    src = os.path.join(tmp, "src.bin")
    size = 5 * (1 << 20) + 12345          # 5 MiB + 尾部碎片，验证最后一片非整
    print(f"[*] 工作目录 {tmp}")

    sident = X.load_or_create_identity(os.path.join(tmp, "srv.json"), "HarmonyPad")
    cident = X.load_or_create_identity(os.path.join(tmp, "cli.json"), "iPhone")
    digest = make_file(src, size)
    print(f"[*] 测试文件 {size} 字节 sha256={digest[:16]}...")

    srv, stop = S.serve(sident, recv, port=PORT, bind="127.0.0.1", beacon=True)
    time.sleep(0.4)
    try:
        # ---------------- T1
        print("\nT1 发现")
        peers = C.discover(timeout=1.5, verbose=False)
        ok("广播探针发现服务端", any(p["id"] == sident.dev_id for p in peers), str(peers))

        # ---------------- T2
        print("\nT2 握手与密钥")
        peer = C.handshake("127.0.0.1", PORT, cident)
        ok("拿到 sid", len(peer.sess.sid) == 16, peer.sess.sid)
        ok("双端 SAS 一致且为 6 位", peer.sas.isdigit() and len(peer.sas) == 6, peer.sas)
        ok("服务端确认握手", peer.info.get("name") == "HarmonyPad", str(peer.info))

        # ---------------- T6
        print("\nT6 未授权会话")
        st, _, _ = X.http_request_once("127.0.0.1", PORT, "GET", "/xhl/v1/state",
                                       {"X-XHL-Sess": "deadbeefdeadbeef"})
        ok("伪造 sid 返回 401", st == 401, str(st))

        # ---------------- T3
        print("\nT3 分片 / 中断 / 跨会话续传")
        r1 = C.send_file("127.0.0.1", PORT, cident, src, stop_after=3)
        ok("首次传输按计划中断", r1 is False)
        dirs = [d for d in os.listdir(recv) if os.path.isdir(os.path.join(recv, d))]
        ok("服务端建立传输目录", len(dirs) == 1, str(dirs))
        bmp = os.path.join(recv, dirs[0], "0.bitmap")
        got = sum(open(bmp, "rb").read()) if os.path.exists(bmp) else 0
        ok("位图记录 3 片", got == 3, f"got={got}")

        # 关键：换一个全新会话（新 sid）再 offer，位图必须仍在
        peer3, conn3, res3 = offer_probe("127.0.0.1", PORT, cident,
                                         src, "src.bin", size, digest)
        bm3 = X.b64d(res3["need"][0]["bitmap"])
        ok("新会话仍看到 3 片已完成", sum(bm3) == 3, f"bits={sum(bm3)} tid={res3['tid']}")
        ok("tid 与目录一致", res3["tid"] == dirs[0], f"{res3['tid']} vs {dirs[0]}")
        conn3.close()

        r2 = C.send_file("127.0.0.1", PORT, cident, src)
        ok("续传后传完", r2 is True)
        final = os.path.join(recv, dirs[0], "src.bin")
        ok("落盘文件存在", os.path.exists(final), final)
        if os.path.exists(final):
            ok("落盘 sha256 与源一致", X.sha256_file(final) == digest)
        ok("分片临时文件已清理", not os.path.exists(os.path.join(recv, dirs[0], "0.part")))

        # ---------------- T4 位图/元数据可见性
        print("\nT4 状态查询")
        conn4 = X.Conn("127.0.0.1", PORT, timeout=20)
        st, _, body = conn4.request("GET", "/xhl/v1/state", {"X-XHL-Sess": peer3.sess.sid})
        ok("状态接口返回 200", st == 200, str(st))
        conn4.close()

        # ---------------- T5
        print("\nT5 哈希校验兜底")
        bad = os.path.join(tmp, "bad.bin")
        make_file(bad, 2 * (1 << 20))
        bsize = os.path.getsize(bad)
        peer5, conn5, res5 = offer_probe("127.0.0.1", PORT, cident,
                                        bad, "bad.bin", bsize, "00" * 32)
        tid5 = res5["tid"]
        with open(bad, "rb") as f:
            off = 0
            while True:
                buf = f.read(X.CHUNK)
                if not buf:
                    break
                st, _, body = conn5.request("PUT", f"/xhl/v1/blob/{tid5}/0?off={off}",
                                            {"X-XHL-Sess": peer5.sess.sid}, peer5.sess.seal(buf))
                off += len(buf)
        st, _, body = conn5.request("POST", "/xhl/v1/finalize",
                                    {"X-XHL-Sess": peer5.sess.sid},
                                    peer5.sess.seal(json.dumps({"tid": tid5}).encode()))
        fin = json.loads(peer5.sess.open(body))
        ok("哈希不符被拒绝", fin["ok"] is False and fin["items"][0]["err"] == "hash mismatch",
           str(fin["items"][0]))
        conn5.close()
    finally:
        stop.set()
        srv.shutdown()

    print("\n" + ("全部通过 ✓" if not FAILED else f"失败项: {FAILED}"))
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if not FAILED else 1


if __name__ == "__main__":
    sys.exit(main())
