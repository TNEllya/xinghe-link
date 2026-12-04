/*
 * XhlProto.ets —— XHL/1 协议层（常量 / 规范 JSON / 会话 / 握手）
 *
 * 关键约束：规范 JSON（canon）必须与 refimpl/xhl.py 的 canon() 逐字节一致，
 * 否则 Ed25519 验签会失败。因此这里不用系统的 JSON.stringify（键序不可控），
 * 而是自己按码位排序输出。
 */

import * as C from './XhlCrypto';

export const PROTO: number = 1;
export const BEACON_PORT: number = 47820;
export const HTTP_PORT: number = 47821;
export const MAGIC: string = 'XHL1';
export const CHUNK: number = 1048576;
export const CAPS: string[] = ['file', 'clip', 'mirror'];
export const SERVICE_TYPE: string = '_xhl._tcp';

// ---------------------------------------------------------------- 规范 JSON

export class JVal {
  kind: string = 'str';           // str | num | bool | arr | obj
  s: string = '';
  n: number = 0;
  b: boolean = false;
  arr: JVal[] = [];
  obj: Map<string, JVal> = new Map<string, JVal>();

  static str(v: string): JVal {
    const j: JVal = new JVal();
    j.kind = 'str';
    j.s = v;
    return j;
  }

  static num(v: number): JVal {
    const j: JVal = new JVal();
    j.kind = 'num';
    j.n = Math.trunc(v);
    return j;
  }

  static bool(v: boolean): JVal {
    const j: JVal = new JVal();
    j.kind = 'bool';
    j.b = v;
    return j;
  }

  static array(v: JVal[]): JVal {
    const j: JVal = new JVal();
    j.kind = 'arr';
    j.arr = v;
    return j;
  }

  static object(map: Map<string, JVal>): JVal {
    const j: JVal = new JVal();
    j.kind = 'obj';
    j.obj = map;
    return j;
  }

  /** 便利构造：字符串数组 */
  static strings(v: string[]): JVal {
    const list: JVal[] = [];
    for (let i: number = 0; i < v.length; i++) {
      list.push(JVal.str(v[i]));
    }
    return JVal.array(list);
  }
}

function esc(s: string): string {
  let out: string = '"';
  for (let i: number = 0; i < s.length; i++) {
    const ch: string = s.charAt(i);
    const code: number = s.charCodeAt(i);
    if (ch === '"') {
      out += '\\"';
    } else if (ch === '\\') {
      out += '\\\\';
    } else if (ch === '\n') {
      out += '\\n';
    } else if (ch === '\r') {
      out += '\\r';
    } else if (ch === '\t') {
      out += '\\t';
    } else if (code < 0x20) {
      out += '\\u' + ('0000' + code.toString(16)).slice(-4);
    } else {
      out += ch;
    }
  }
  return out + '"';
}

export function canon(v: JVal): string {
  if (v.kind === 'str') {
    return esc(v.s);
  }
  if (v.kind === 'num') {
    return v.n.toString();
  }
  if (v.kind === 'bool') {
    return v.b ? 'true' : 'false';
  }
  if (v.kind === 'arr') {
    const parts: string[] = [];
    for (let i: number = 0; i < v.arr.length; i++) {
      parts.push(canon(v.arr[i]));
    }
    return '[' + parts.join(',') + ']';
  }
  const keys: string[] = Array.from(v.obj.keys()).sort();
  const parts: string[] = [];
  for (let i: number = 0; i < keys.length; i++) {
    const child: JVal | undefined = v.obj.get(keys[i]);
    if (child !== undefined) {
      parts.push(esc(keys[i]) + ':' + canon(child));
    }
  }
  return '{' + parts.join(',') + '}';
}

// ---------------------------------------------------------------- 握手记录

export interface HelloRecord {
  v: number;
  id: string;
  name: string;
  pl: string;
  spk: string;
  epk: string;
  edpk: string;
  salt: string;
  ts: number;
  sig: string;
  sid?: string;
}

/** 把记录转成规范 JSON（不含 sig 时用于待签名体） */
export function helloCanon(h: HelloRecord, withSig: boolean, withSid: boolean): JVal {
  const m: Map<string, JVal> = new Map<string, JVal>();
  m.set('v', JVal.num(h.v));
  m.set('id', JVal.str(h.id));
  m.set('name', JVal.str(h.name));
  m.set('pl', JVal.str(h.pl));
  m.set('spk', JVal.str(h.spk));
  m.set('epk', JVal.str(h.epk));
  m.set('edpk', JVal.str(h.edpk));
  m.set('salt', JVal.str(h.salt));
  m.set('ts', JVal.num(h.ts));
  if (withSid && h.sid !== undefined) {
    m.set('sid', JVal.str(h.sid));
  }
  if (withSig) {
    m.set('sig', JVal.str(h.sig));
  }
  return JVal.object(m);
}

// ---------------------------------------------------------------- 会话

export interface SessionKeys {
  kC2S: Uint8Array;
  kS2C: Uint8Array;
  sas: string;
}

/** ikm 顺序：DH(static_c,eph_s) || DH(eph_c,static_s)；与角色无关，只有拼接顺序随角色变化 */
export async function deriveKeys(isClient: boolean,
                                 myStaticPriv: Uint8Array, myEphPriv: Uint8Array,
                                 peerStaticPub: Uint8Array, peerEphPub: Uint8Array,
                                 salt: Uint8Array,
                                 clientId: string, serverId: string): Promise<SessionKeys> {
  const s1: Uint8Array = isClient
    ? C.x25519(myStaticPriv, peerEphPub)
    : C.x25519(myEphPriv, peerStaticPub);
  const s2: Uint8Array = isClient
    ? C.x25519(myEphPriv, peerStaticPub)
    : C.x25519(myStaticPriv, peerEphPub);
  const ikm: Uint8Array = C.concat([s1, s2]);
  const info: Uint8Array = C.utf8('XHL/1|' + clientId + '|' + serverId);
  const okm: Uint8Array = await C.hkdf(ikm, salt, info, 64);
  const sasRaw: Uint8Array = await C.hkdf(okm, salt, C.utf8('XHL/1 sas'), 4);
  let n: number = 0;
  for (let i: number = 0; i < 4; i++) {
    n = (n * 256 + sasRaw[i]) % 1000000;
  }
  let sas: string = n.toString();
  while (sas.length < 6) {
    sas = '0' + sas;
  }
  return {
    kC2S: okm.slice(0, 32),
    kS2C: okm.slice(32, 64),
    sas: sas,
  } as SessionKeys;
}

export class XhlSession {
  sid: string = '';
  private kSend: Uint8Array = new Uint8Array(32);
  private kRecv: Uint8Array = new Uint8Array(32);
  private aad: Uint8Array = new Uint8Array(0);

  static make(sid: string, keys: SessionKeys, isClient: boolean): XhlSession {
    const s: XhlSession = new XhlSession();
    s.sid = sid;
    s.kSend = isClient ? keys.kC2S : keys.kS2C;
    s.kRecv = isClient ? keys.kS2C : keys.kC2S;
    s.aad = C.utf8('XHL/1|' + sid);
    return s;
  }

  async seal(plain: Uint8Array): Promise<Uint8Array> {
    const nonce: Uint8Array = await C.randomBytes(12);
    const body: Uint8Array = await C.aesGcmEncrypt(this.kSend, nonce, this.aad, plain);
    return C.concat([C.utf8(MAGIC), nonce, body]);
  }

  async open(frame: Uint8Array): Promise<Uint8Array> {
    if (frame.length < 4 + 12 + 16) {
      throw new Error('short frame');
    }
    const magic: string = C.fromUtf8(frame.slice(0, 4));
    if (magic !== MAGIC) {
      throw new Error('bad magic');
    }
    const nonce: Uint8Array = frame.slice(4, 16);
    const body: Uint8Array = frame.slice(16);
    return await C.aesGcmDecrypt(this.kRecv, nonce, this.aad, body);
  }

  async sealJSON(j: JVal): Promise<Uint8Array> {
    return await this.seal(C.utf8(canon(j)));
  }
}

// ---------------------------------------------------------------- tid

export interface OfferItem {
  idx: number;
  name: string;
  size: number;
  chunk: number;
  sha256: string;
}

/**
 * tid = sha256(canon({"f":from,"i":items}))[:16]
 * 与 iOS(Swift JSONValue) / Python(json.dumps) 完全同构：
 * 键排序后为 f, i；item 内键排序后为 chunk, idx, name, sha256, size。
 */
export async function transferId(from: string, items: OfferItem[]): Promise<string> {
  const arr: JVal[] = [];
  for (let i: number = 0; i < items.length; i++) {
    const m: Map<string, JVal> = new Map<string, JVal>();
    m.set('idx', JVal.num(items[i].idx));
    m.set('name', JVal.str(items[i].name));
    m.set('size', JVal.num(items[i].size));
    m.set('sha256', JVal.str(items[i].sha256));
    m.set('chunk', JVal.num(items[i].chunk));
    arr.push(JVal.object(m));
  }
  const root: Map<string, JVal> = new Map<string, JVal>();
  root.set('f', JVal.str(from));
  root.set('i', JVal.array(arr));
  const digest: Uint8Array = await C.sha256(C.utf8(canon(JVal.object(root))));
  return C.hex(digest).substring(0, 16);
}
