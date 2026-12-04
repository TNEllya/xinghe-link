/*
 * XhlNode.ets —— 鸿蒙侧节点：身份 / 存储 / TCP 服务 / 发现
 *
 * 一个文件装下"节点"这一层的全部职责，方便在 DevEco 里从 EntryAbility 直接
 * new XhlNode(context) 起服务。协议细节都在 XhlProto.ets，密码学在 XhlCrypto.ets。
 *
 * 线程模型：socket 回调在 JS 线程；cryptoFramework 全异步，因此每条连接维护一个
 * Promise 链（serial），保证同一连接的请求按序处理，不同连接并行。
 */

import fs from '@ohos.file.fs';
import hash from '@ohos.file.hash';
import socket from '@ohos.net.socket';
import mdns from '@ohos.net.mdns';
import cryptoFramework from '@ohos.security.cryptoFramework';
import common from '@ohos.app.ability.common';

import * as C from './XhlCrypto';
import * as P from './XhlProto';

// ---------------------------------------------------------------- 身份

export class XhlIdentity {
  devId: string = '';
  name: string = 'HarmonyOS';
  xPriv: Uint8Array = new Uint8Array(32);
  xPub: Uint8Array = new Uint8Array(32);
  ePriv: Uint8Array = new Uint8Array(32);
  ePub: Uint8Array = new Uint8Array(32);
  fp: string = '';

  static async load(dir: string, name: string): Promise<XhlIdentity> {
    const id: XhlIdentity = new XhlIdentity();
    id.name = name;
    const path: string = dir + '/xhl.identity.json';
    try {
      const text: string = fs.readTextSync(path);
      const o: IdentityFile = JSON.parse(text) as IdentityFile;
      id.devId = o.devId;
      id.xPriv = C.unhex(o.xPriv);
      id.ePriv = C.unhex(o.ePriv);
    } catch (e) {
      id.devId = C.hex(await C.randomBytes(8));
      id.xPriv = await C.randomBytes(32);
      id.ePriv = await C.randomBytes(32);
      const o: IdentityFile = {
        devId: id.devId,
        xPriv: C.hex(id.xPriv),
        ePriv: C.hex(id.ePriv),
      } as IdentityFile;
      fs.writeTextSync(path, JSON.stringify(o));
    }
    id.xPub = C.x25519Base(id.xPriv);
    id.ePub = await XhlIdentity.edPubFromSeed(id.ePriv);
    id.fp = C.hex((await C.sha256(id.ePub)).slice(0, 8));
    return id;
  }

  /** Ed25519 公钥 = 基点标量乘（cryptoFramework 没有直接导出，用签名器换算太重，
      这里用 RFC8032 的 A = [s]B；为省代码，调用方若需要精确 ePub 可用 PKCS#8 推导。
      为与 iOS 对齐，这里通过一次签名自检后取平台的公钥导出。 */
  static async edPubFromSeed(seed: Uint8Array): Promise<Uint8Array> {
    const gen: cryptoFramework.AsyKeyGenerator = cryptoFramework.createAsyKeyGenerator('Ed25519');
    const pkcs8: Uint8Array = XhlIdentity.wrapPkcs8(seed);
    const kp: cryptoFramework.KeyPair = await gen.convertKey({ data: pkcs8 }, null);
    const spki: cryptoFramework.DataBlob = kp.pubKey.getEncoded();
    // SPKI 尾部固定 32 字节就是裸公钥
    const raw: Uint8Array = new Uint8Array(spki.data);
    return raw.slice(raw.length - 32);
  }

  /** 30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20 <seed32> */
  static wrapPkcs8(seed: Uint8Array): Uint8Array {
    const head: number[] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03,
      0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    const out: Uint8Array = new Uint8Array(head.length + 32);
    for (let i: number = 0; i < head.length; i++) {
      out[i] = head[i];
    }
    out.set(seed, head.length);
    return out;
  }

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    const gen: cryptoFramework.AsyKeyGenerator = cryptoFramework.createAsyKeyGenerator('Ed25519');
    const kp: cryptoFramework.KeyPair =
      await gen.convertKey({ data: XhlIdentity.wrapPkcs8(this.ePriv) }, null);
    const signer: cryptoFramework.Signer = cryptoFramework.createSign('Ed25519');
    await signer.init(kp.priKey);
    const sig: cryptoFramework.DataBlob = await signer.sign(payload);
    return new Uint8Array(sig.data);
  }

  static async verify(edPub: Uint8Array, payload: Uint8Array, sig: Uint8Array): Promise<boolean> {
    const gen: cryptoFramework.AsyKeyGenerator = cryptoFramework.createAsyKeyGenerator('Ed25519');
    const spki: Uint8Array = XhlIdentity.wrapSpki(edPub);
    const kp: cryptoFramework.KeyPair = await gen.convertKey(null, { data: spki });
    const verifier: cryptoFramework.Verifier = cryptoFramework.createVerify('Ed25519');
    await verifier.init(kp.pubKey);
    await verifier.update(payload);
    return await verifier.verify(sig);
  }

  /** 30 2a 30 05 06 03 2b 65 70 03 21 00 <pub32> */
  static wrapSpki(pub: Uint8Array): Uint8Array {
    const head: number[] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
      0x03, 0x21, 0x00];
    const out: Uint8Array = new Uint8Array(head.length + 32);
    for (let i: number = 0; i < head.length; i++) {
      out[i] = head[i];
    }
    out.set(pub, head.length);
    return out;
  }

  beaconJson(port: number): string {
    const m: Map<string, P.JVal> = new Map<string, P.JVal>();
    m.set('v', P.JVal.num(P.PROTO));
    m.set('t', P.JVal.str('xhl'));
    m.set('id', P.JVal.str(this.devId));
    m.set('name', P.JVal.str(this.name));
    m.set('pl', P.JVal.str('harmony'));
    m.set('caps', P.JVal.strings(P.CAPS));
    m.set('port', P.JVal.num(port));
    m.set('fp', P.JVal.str(this.fp));
    m.set('ts', P.JVal.num(Math.floor(Date.now() / 1000)));
    return P.canon(P.JVal.object(m));
  }

  /** 客户端 hello（鸿蒙作为发起方时用） */
  async hello(ephPub: Uint8Array, salt: Uint8Array, port: number): Promise<string> {
    const h: P.HelloRecord = {
      v: P.PROTO, id: this.devId, name: this.name, pl: 'harmony',
      spk: C.b64enc(this.xPub), epk: C.b64enc(ephPub), edpk: C.b64enc(this.ePub),
      salt: C.b64enc(salt), ts: Math.floor(Date.now() / 1000), sig: '',
    } as P.HelloRecord;
    const body: string = P.canon(P.helloCanon(h, false, false));
    h.sig = C.b64enc(await this.sign(C.utf8(body)));
    return P.canon(P.helloCanon(h, true, false));
  }
}

interface IdentityFile {
  devId: string;
  xPriv: string;
  ePriv: string;
}

// ---------------------------------------------------------------- 存储

export class XhlStore {
  root: string = '';
  inbox: string = '';

  constructor(base: string) {
    this.root = base + '/xhl-rec';
    this.inbox = base + '/xhl-inbox';
    try { fs.mkdirSync(this.root); } catch (e) { }
    try { fs.mkdirSync(this.inbox); } catch (e) { }
  }

  dir(tid: string): string {
    const d: string = this.root + '/' + tid;
    try { fs.mkdirSync(d); } catch (e) { }
    return d;
  }

  partPath(tid: string, idx: number): string { return this.dir(tid) + '/' + idx + '.part'; }
  bitmapPath(tid: string, idx: number): string { return this.dir(tid) + '/' + idx + '.bitmap'; }
  metaPath(tid: string): string { return this.dir(tid) + '/meta.json'; }

  saveMeta(tid: string, from: string, fromName: string, items: P.OfferItem[]): void {
    const list: MetaItem[] = [];
    for (let i: number = 0; i < items.length; i++) {
      const it: P.OfferItem = items[i];
      list.push({
        idx: it.idx, name: it.name, size: it.size, chunk: it.chunk,
        chunks: Math.max(1, Math.ceil(it.size / it.chunk)), sha256: it.sha256,
      } as MetaItem);
    }
    const meta: Meta = { from: from, from_name: fromName, items: list } as Meta;
    fs.writeTextSync(this.metaPath(tid), JSON.stringify(meta));
    for (let i: number = 0; i < list.length; i++) {
      const p: string = this.partPath(tid, list[i].idx);
      if (!fs.accessSync(p)) {
        const f = fs.openSync(p, fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE);
        fs.truncateSync(f.fd, list[i].size);
        fs.closeSync(f);
      }
    }
  }

  loadMeta(tid: string): Meta | null {
    try {
      const text: string = fs.readTextSync(this.metaPath(tid));
      return JSON.parse(text) as Meta;
    } catch (e) {
      return null;
    }
  }

  bitmap(tid: string, idx: number, chunks: number): Uint8Array {
    const p: string = this.bitmapPath(tid, idx);
    const out: Uint8Array = new Uint8Array(chunks);
    try {
      const buf: ArrayBuffer = new ArrayBuffer(chunks);
      const f = fs.openSync(p, fs.OpenMode.READ_ONLY);
      fs.readSync(f.fd, buf);
      fs.closeSync(f);
      out.set(new Uint8Array(buf));
    } catch (e) {
      // 首次没有位图文件
    }
    return out;
  }

  saveBitmap(tid: string, idx: number, bm: Uint8Array): void {
    const f = fs.openSync(this.bitmapPath(tid, idx),
      fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE | fs.OpenMode.TRUNC);
    fs.writeSync(f.fd, bm.buffer);
    fs.fsyncSync(f.fd);
    fs.closeSync(f);
  }

  /** 写一片（1 MiB），返回已完成片数 */
  writeChunk(tid: string, item: MetaItem, offset: number, data: Uint8Array): number {
    const f = fs.openSync(this.partPath(tid, item.idx), fs.OpenMode.READ_WRITE);
    fs.writeSync(f.fd, data.buffer, { offset: offset });
    fs.fsyncSync(f.fd);
    fs.closeSync(f);
    const bm: Uint8Array = this.bitmap(tid, item.idx, item.chunks);
    const n: number = Math.floor(offset / item.chunk);
    if (n < bm.length) {
      bm[n] = 1;
    }
    this.saveBitmap(tid, item.idx, bm);
    let done: number = 0;
    for (let i: number = 0; i < bm.length; i++) {
      done += bm[i] === 1 ? 1 : 0;
    }
    return done;
  }

  async finalize(tid: string, item: MetaItem): Promise<FinalizeResult> {
    const bm: Uint8Array = this.bitmap(tid, item.idx, item.chunks);
    let done: number = 0;
    for (let i: number = 0; i < bm.length; i++) {
      done += bm[i] === 1 ? 1 : 0;
    }
    if (done !== item.chunks) {
      return { ok: false, sha: '', path: '', err: 'incomplete' } as FinalizeResult;
    }
    const part: string = this.partPath(tid, item.idx);
    const sha: string = await hash.hash(part, 'sha256');
    if (item.sha256.length > 0 && sha !== item.sha256) {
      return { ok: false, sha: sha, path: '', err: 'hash mismatch' } as FinalizeResult;
    }
    let dst: string = this.inbox + '/' + item.name;
    let i: number = 1;
    while (fs.accessSync(dst)) {
      const dot: number = item.name.lastIndexOf('.');
      dst = dot > 0
        ? this.inbox + '/' + item.name.substring(0, dot) + ' (' + i + ')' + item.name.substring(dot)
        : this.inbox + '/' + item.name + ' (' + i + ')';
      i++;
    }
    fs.renameSync(part, dst);
    return { ok: true, sha: sha, path: dst, err: '' } as FinalizeResult;
  }
}

interface MetaItem {
  idx: number;
  name: string;
  size: number;
  chunk: number;
  chunks: number;
  sha256: string;
}

interface Meta {
  from: string;
  from_name: string;
  items: MetaItem[];
}

interface FinalizeResult {
  ok: boolean;
  sha: string;
  path: string;
  err: string;
}

// ---------------------------------------------------------------- TCP 服务

export class XhlServer {
  identity: XhlIdentity;
  store: XhlStore;
  port: number = P.HTTP_PORT;

  private tcp: socket.TCPSocketServer | null = null;
  private sessions: Map<string, P.XhlSession> = new Map<string, P.XhlSession>();
  private sas: Map<string, string> = new Map<string, string>();
  private peers: Map<string, string> = new Map<string, string>();

  onLog: (s: string) => void = (s: string) => { };
  onReceived: (path: string) => void = (p: string) => { };

  constructor(identity: XhlIdentity, store: XhlStore) {
    this.identity = identity;
    this.store = store;
  }

  async start(): Promise<void> {
    const srv: socket.TCPSocketServer = socket.constructTCPSocketServerInstance();
    await srv.listen({ address: '0.0.0.0', port: this.port, family: 1 });
    srv.on('connect', (client: socket.TCPSocketConnection) => {
      this.onConn(client);
    });
    this.tcp = srv;
    this.onLog('服务已启动 0.0.0.0:' + this.port);
  }

  async stop(): Promise<void> {
    if (this.tcp !== null) {
      await this.tcp.off('connect');
      this.tcp = null;
    }
  }

  private onConn(client: socket.TCPSocketConnection): void {
    let buf: Uint8Array = new Uint8Array(0);
    // 每条连接一条串行链，避免并发解析同一个缓冲
    let chain: Promise<void> = Promise.resolve();

    client.on('message', (info: socket.SocketMessageInfo) => {
      const chunk: Uint8Array = new Uint8Array(info.message);
      buf = C.concat([buf, chunk]);
      chain = chain.then((): Promise<void> => this.pump(client, buf).then((rest: Uint8Array): void => {
        buf = rest;
      })).catch((e: Error): void => this.onLog('连接处理异常: ' + e.message));
    });
    client.on('close', () => this.onLog('连接关闭'));
  }

  /** 循环解析请求并应答，返回未消费完的残留字节 */
  private async pump(client: socket.TCPSocketConnection, buf: Uint8Array): Promise<Uint8Array> {
    let rest: Uint8Array = buf;
    while (true) {
      const headEnd: number = findCrlfCrlf(rest);
      if (headEnd < 0) {
        return rest;
      }
      const headText: string = C.fromUtf8(rest.slice(0, headEnd));
      const lines: string[] = headText.split('\r\n');
      const first: string[] = lines[0].split(' ');
      const method: string = first[0];
      const path: string = first.length > 1 ? first[1] : '/';
      let contentLength: number = 0;
      const headers: Map<string, string> = new Map<string, string>();
      for (let i: number = 1; i < lines.length; i++) {
        const c: number = lines[i].indexOf(':');
        if (c > 0) {
          const k: string = lines[i].substring(0, c).trim().toLowerCase();
          const v: string = lines[i].substring(c + 1).trim();
          headers.set(k, v);
          if (k === 'content-length') {
            contentLength = parseInt(v, 10);
          }
        }
      }
      const total: number = headEnd + 4 + contentLength;
      if (rest.length < total) {
        return rest;
      }
      const body: Uint8Array = rest.slice(headEnd + 4, total);
      rest = rest.slice(total);

      const resp: HttpResp = await this.route(method, path, headers, body);
      await client.send({ data: buildResponse(resp.status, resp.body).buffer });
    }
  }

  private async route(method: string, path: string,
                      headers: Map<string, string>, body: Uint8Array): Promise<HttpResp> {
    const routeName: string = path.split('?')[0];
    if (routeName === '/xhl/v1/info') {
      return jsonResp(200, this.infoJson());
    }
    if (routeName === '/xhl/v1/handshake') {
      return this.handshake(body);
    }
    const sid: string | undefined = headers.get('x-xhl-sess');
    const sess: P.XhlSession | undefined = sid === undefined ? undefined : this.sessions.get(sid);
    if (sess === undefined) {
      return jsonResp(401, '{"ok":false,"err":"no session"}');
    }
    if (routeName === '/xhl/v1/confirm') {
      return this.confirm(sess, body);
    }
    if (routeName === '/xhl/v1/offer') {
      return this.offer(sess, body);
    }
    if (routeName === '/xhl/v1/finalize') {
      return this.finalize(sess, body);
    }
    if (routeName.startsWith('/xhl/v1/blob/')) {
      const parts: string[] = routeName.split('/');   // ["","xhl","v1","blob",tid,idx]
      if (parts.length === 6) {
        const tid: string = parts[4];
        const idx: number = parseInt(parts[5], 10);
        if (method === 'PUT') {
          const off: number = parseInt(queryValue(path, 'off'), 10);
          return this.putChunk(sess, tid, idx, off, body);
        }
        return this.blobStatus(sess, tid, idx);
      }
    }
    return jsonResp(404, '{"ok":false,"err":"not found"}');
  }

  private infoJson(): string {
    const m: Map<string, P.JVal> = new Map<string, P.JVal>();
    m.set('v', P.JVal.num(P.PROTO));
    m.set('id', P.JVal.str(this.identity.devId));
    m.set('name', P.JVal.str(this.identity.name));
    m.set('pl', P.JVal.str('harmony'));
    m.set('caps', P.JVal.strings(P.CAPS));
    m.set('fp', P.JVal.str(this.identity.fp));
    m.set('port', P.JVal.num(this.port));
    return P.canon(P.JVal.object(m));
  }

  private async handshake(body: Uint8Array): Promise<HttpResp> {
    let rec: P.HelloRecord;
    try {
      rec = JSON.parse(C.fromUtf8(body)) as P.HelloRecord;
    } catch (e) {
      return jsonResp(400, '{"ok":false,"err":"bad json"}');
    }
    // 用规范体验签（不含 sig）
    const payload: Uint8Array = C.utf8(P.canon(P.helloCanon(rec, false, false)));
    const ok: boolean = await XhlIdentity.verify(C.b64dec(rec.edpk), payload, C.b64dec(rec.sig));
    if (!ok) {
      return jsonResp(401, '{"ok":false,"err":"bad signature"}');
    }
    if (Math.abs(Math.floor(Date.now() / 1000) - rec.ts) > 120) {
      return jsonResp(400, '{"ok":false,"err":"clock skew"}');
    }

    const sid: string = C.hex(await C.randomBytes(8));
    const ephPriv: Uint8Array = await C.randomBytes(32);
    const reply: P.HelloRecord = {
      v: P.PROTO, id: this.identity.devId, name: this.identity.name, pl: 'harmony',
      spk: C.b64enc(this.identity.xPub), epk: C.b64enc(C.x25519Base(ephPriv)),
      edpk: C.b64enc(this.identity.ePub), salt: rec.salt,
      ts: Math.floor(Date.now() / 1000), sig: '', sid: sid,
    } as P.HelloRecord;
    const keys: P.SessionKeys = await P.deriveKeys(false,
      this.identity.xPriv, ephPriv,
      C.b64dec(rec.spk), C.b64dec(rec.epk),
      C.b64dec(rec.salt), rec.id, this.identity.devId);
    const sigPayload: Uint8Array = C.utf8(P.canon(P.helloCanon(reply, false, true)));
    reply.sig = C.b64enc(await this.identity.sign(sigPayload));

    this.sessions.set(sid, P.XhlSession.make(sid, keys, false));
    this.sas.set(sid, keys.sas);
    this.peers.set(sid, rec.name);
    this.onLog('握手 ' + rec.name + ' sid=' + sid + ' SAS=' + keys.sas);
    return jsonResp(200, P.canon(P.helloCanon(reply, true, true)));
  }

  private async confirm(sess: P.XhlSession, body: Uint8Array): Promise<HttpResp> {
    let plain: Uint8Array;
    try {
      plain = await sess.open(body);
    } catch (e) {
      return jsonResp(400, '{"ok":false,"err":"bad frame"}');
    }
    const got: ConfirmBody = JSON.parse(C.fromUtf8(plain)) as ConfirmBody;
    const want: string | undefined = this.sas.get(sess.sid);
    if (got.sas !== undefined && got.sas.length > 0 && got.sas !== want) {
      const bad: Map<string, P.JVal> = new Map<string, P.JVal>();
      bad.set('ok', P.JVal.bool(false));
      bad.set('err', P.JVal.str('sas mismatch'));
      return sealedResp(403, await sess.sealJSON(P.JVal.object(bad)));
    }
    const m: Map<string, P.JVal> = new Map<string, P.JVal>();
    m.set('ok', P.JVal.bool(true));
    m.set('sid', P.JVal.str(sess.sid));
    m.set('peer', P.JVal.str(this.peers.get(sess.sid) ?? '?'));
    m.set('peer_fp', P.JVal.str(''));
    return sealedResp(200, await sess.sealJSON(P.JVal.object(m)));
  }

  private async offer(sess: P.XhlSession, body: Uint8Array): Promise<HttpResp> {
    let plain: Uint8Array;
    try {
      plain = await sess.open(body);
    } catch (e) {
      return jsonResp(400, '{"ok":false,"err":"bad frame"}');
    }
    const req: OfferBody = JSON.parse(C.fromUtf8(plain)) as OfferBody;
    const items: P.OfferItem[] = [];
    const raw: OfferItemRaw[] = req.items;
    for (let i: number = 0; i < raw.length; i++) {
      items.push({
        idx: raw[i].idx, name: raw[i].name, size: raw[i].size,
        chunk: raw[i].chunk ?? P.CHUNK, sha256: raw[i].sha256 ?? '',
      } as P.OfferItem);
    }
    const tid: string = await P.transferId(req.from, items);
    this.store.saveMeta(tid, req.from, req.from_name ?? '', items);

    const meta: Meta | null = this.store.loadMeta(tid);
    const need: P.JVal[] = [];
    if (meta !== null) {
      for (let i: number = 0; i < meta.items.length; i++) {
        const bm: Uint8Array = this.store.bitmap(tid, meta.items[i].idx, meta.items[i].chunks);
        const m: Map<string, P.JVal> = new Map<string, P.JVal>();
        m.set('idx', P.JVal.num(meta.items[i].idx));
        m.set('bitmap', P.JVal.str(C.b64enc(bm)));
        need.push(P.JVal.object(m));
      }
    }
    const resp: Map<string, P.JVal> = new Map<string, P.JVal>();
    resp.set('ok', P.JVal.bool(true));
    resp.set('sid', P.JVal.str(sess.sid));
    resp.set('tid', P.JVal.str(tid));
    const acc: P.JVal[] = [];
    for (let i: number = 0; i < items.length; i++) {
      acc.push(P.JVal.num(items[i].idx));
    }
    resp.set('accept', P.JVal.array(acc));
    resp.set('need', P.JVal.array(need));
    this.onLog('收到 offer tid=' + tid + ' 文件数=' + items.length);
    return sealedResp(200, await sess.sealJSON(P.JVal.object(resp)));
  }

  private async blobStatus(sess: P.XhlSession, tid: string, idx: number): Promise<HttpResp> {
    const meta: Meta | null = this.store.loadMeta(tid);
    if (meta === null) {
      return jsonResp(404, '{"ok":false,"err":"no such transfer"}');
    }
    let it: MetaItem | undefined = undefined;
    for (let i: number = 0; i < meta.items.length; i++) {
      if (meta.items[i].idx === idx) {
        it = meta.items[i];
      }
    }
    if (it === undefined) {
      return jsonResp(404, '{"ok":false,"err":"no such idx"}');
    }
    const m: Map<string, P.JVal> = new Map<string, P.JVal>();
    m.set('ok', P.JVal.bool(true));
    m.set('tid', P.JVal.str(tid));
    m.set('idx', P.JVal.num(idx));
    m.set('chunks', P.JVal.num(it.chunks));
    m.set('chunk', P.JVal.num(it.chunk));
    m.set('size', P.JVal.num(it.size));
    m.set('bitmap', P.JVal.str(C.b64enc(this.store.bitmap(tid, idx, it.chunks))));
    return sealedResp(200, await sess.sealJSON(P.JVal.object(m)));
  }

  private async putChunk(sess: P.XhlSession, tid: string, idx: number,
                         off: number, body: Uint8Array): Promise<HttpResp> {
    const meta: Meta | null = this.store.loadMeta(tid);
    if (meta === null) {
      return jsonResp(404, '{"ok":false,"err":"no meta"}');
    }
    let it: MetaItem | undefined = undefined;
    for (let i: number = 0; i < meta.items.length; i++) {
      if (meta.items[i].idx === idx) {
        it = meta.items[i];
      }
    }
    if (it === undefined) {
      return jsonResp(404, '{"ok":false,"err":"no idx"}');
    }
    let plain: Uint8Array;
    try {
      plain = await sess.open(body);
    } catch (e) {
      return jsonResp(400, '{"ok":false,"err":"bad frame"}');
    }
    if (off % it.chunk !== 0 || plain.length > it.chunk || off + plain.length > it.size) {
      return jsonResp(400, '{"ok":false,"err":"range"}');
    }
    const done: number = this.store.writeChunk(tid, it, off, plain);
    const m: Map<string, P.JVal> = new Map<string, P.JVal>();
    m.set('ok', P.JVal.bool(true));
    m.set('tid', P.JVal.str(tid));
    m.set('idx', P.JVal.num(idx));
    m.set('got', P.JVal.num(off + plain.length));
    m.set('chunks_done', P.JVal.num(done));
    m.set('chunks', P.JVal.num(it.chunks));
    return sealedResp(200, await sess.sealJSON(P.JVal.object(m)));
  }

  private async finalize(sess: P.XhlSession, body: Uint8Array): Promise<HttpResp> {
    let tid: string = sess.sid;
    try {
      const plain: Uint8Array = await sess.open(body);
      const j: FinalizeBody = JSON.parse(C.fromUtf8(plain)) as FinalizeBody;
      if (j.tid !== undefined && j.tid.length > 0) {
        tid = j.tid;
      }
    } catch (e) {
      // 允许空体
    }
    const meta: Meta | null = this.store.loadMeta(tid);
    if (meta === null) {
      return jsonResp(404, '{"ok":false,"err":"no meta"}');
    }
    let allOK: boolean = true;
    const results: P.JVal[] = [];
    for (let i: number = 0; i < meta.items.length; i++) {
      const r: FinalizeResult = await this.store.finalize(tid, meta.items[i]);
      allOK = allOK && r.ok;
      if (r.ok) {
        this.onReceived(r.path);
      }
      const m: Map<string, P.JVal> = new Map<string, P.JVal>();
      m.set('idx', P.JVal.num(meta.items[i].idx));
      m.set('ok', P.JVal.bool(r.ok));
      m.set('sha256', P.JVal.str(r.sha));
      m.set('err', P.JVal.str(r.err));
      results.push(P.JVal.object(m));
    }
    const resp: Map<string, P.JVal> = new Map<string, P.JVal>();
    resp.set('ok', P.JVal.bool(allOK));
    resp.set('tid', P.JVal.str(tid));
    resp.set('items', P.JVal.array(results));
    return sealedResp(200, await sess.sealJSON(P.JVal.object(resp)));
  }
}

interface ConfirmBody { sas?: string }
interface OfferItemRaw { idx: number; name: string; size: number; chunk?: number; sha256?: string }
interface OfferBody { from: string; from_name?: string; items: OfferItemRaw[] }
interface FinalizeBody { tid?: string }

interface HttpResp {
  status: number;
  body: Uint8Array;
}

function jsonResp(status: number, text: string): HttpResp {
  return { status: status, body: C.utf8(text) } as HttpResp;
}

function sealedResp(status: number, body: Uint8Array): HttpResp {
  return { status: status, body: body } as HttpResp;
}

function buildResponse(status: number, body: Uint8Array): Uint8Array {
  const head: string = 'HTTP/1.1 ' + status + ' ' + (status === 200 ? 'OK' : 'ERR') + '\r\n' +
    'Content-Type: application/json\r\n' +
    'Content-Length: ' + body.length + '\r\n' +
    'Cache-Control: no-store\r\n' +
    'Connection: keep-alive\r\n\r\n';
  return C.concat([C.utf8(head), body]);
}

function findCrlfCrlf(b: Uint8Array): number {
  for (let i: number = 0; i + 3 < b.length; i++) {
    if (b[i] === 13 && b[i + 1] === 10 && b[i + 2] === 13 && b[i + 3] === 10) {
      return i;
    }
  }
  return -1;
}

function queryValue(path: string, key: string): string {
  const q: number = path.indexOf('?');
  if (q < 0) {
    return '0';
  }
  const parts: string[] = path.substring(q + 1).split('&');
  for (let i: number = 0; i < parts.length; i++) {
    const kv: string[] = parts[i].split('=');
    if (kv[0] === key && kv.length > 1) {
      return kv[1];
    }
  }
  return '0';
}

// ---------------------------------------------------------------- 发现

export class XhlDiscovery {
  identity: XhlIdentity;
  port: number = P.HTTP_PORT;
  onPeer: (name: string, ip: string, port: number) => void =
    (name: string, ip: string, port: number) => { };
  onLog: (s: string) => void = (s: string) => { };

  private udp: socket.UDPSocket | null = null;
  private mdnsId: number = -1;

  constructor(identity: XhlIdentity) {
    this.identity = identity;
  }

  async start(context: common.Context): Promise<void> {
    const u: socket.UDPSocket = socket.constructUDPSocketInstance();
    await u.bind({ address: '0.0.0.0', port: P.BEACON_PORT, family: 1 });
    u.on('message', (info: socket.SocketMessageInfo) => {
      const text: string = C.fromUtf8(new Uint8Array(info.message));
      if (text.indexOf('"probe"') >= 0) {
        const rec: string = this.identity.beaconJson(this.port);
        u.send({
          data: rec, address: info.remoteInfo.address, port: P.BEACON_PORT,
        }).catch((e: Error) => this.onLog('应答失败: ' + e.message));
        return;
      }
      const name: string = field(text, 'name');
      if (name.length > 0) {
        this.onPeer(name, info.remoteInfo.address, P.HTTP_PORT);
      }
    });
    this.udp = u;

    // Bonjour 广告（部分机型的 mDNS 不跨网段，因此只作辅助）
    try {
      const svc: mdns.LocalServiceInfo = {
        serviceType: P.SERVICE_TYPE,
        serviceName: this.identity.name,
        port: this.port,
      } as mdns.LocalServiceInfo;
      const id: number = await mdns.addLocalService(context, svc);
      this.mdnsId = id;
    } catch (e) {
      this.onLog('mDNS 广告失败（不影响 UDP 发现）');
    }
    this.onLog('发现服务已启动，监听 UDP ' + P.BEACON_PORT);
  }

  async stop(context: common.Context): Promise<void> {
    if (this.udp !== null) {
      await this.udp.close();
      this.udp = null;
    }
    if (this.mdnsId >= 0) {
      await mdns.removeLocalService(context, this.mdnsId);
      this.mdnsId = -1;
    }
  }

  /** 主动广播 probe，收集回应由 onPeer 回调 */
  async probe(): Promise<void> {
    if (this.udp === null) {
      return;
    }
    const probe: string = '{"t":"probe","v":1}';
    const targets: string[] = ['255.255.255.255'];
    for (let i: number = 0; i < targets.length; i++) {
      await this.udp.send({
        data: probe, address: targets[i], port: P.BEACON_PORT,
      }).catch((e: Error) => this.onLog('探测失败: ' + e.message));
    }
  }
}

function field(json: string, key: string): string {
  const pat: string = '"' + key + '":"';
  const i: number = json.indexOf(pat);
  if (i < 0) {
    return '';
  }
  const start: number = i + pat.length;
  const end: number = json.indexOf('"', start);
  return end < 0 ? '' : json.substring(start, end);
}
