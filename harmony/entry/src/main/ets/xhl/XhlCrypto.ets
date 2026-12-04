/*
 * XhlCrypto.ets —— XHL/1 密码学（HarmonyOS 侧）
 *
 * 与 refimpl/xhl.py 逐字节对齐。分三层：
 *   1) X25519  —— 纯 ArkTS 大数实现（RFC 7748），避免不同机型 cryptoFramework
 *                 对 'X25519_256' 支持不一致；纯函数，无 IO，便于在 DevEco 里单测。
 *   2) SHA-256 / HKDF / AES-GCM —— 用 @ohos.security.cryptoFramework（系统实现，有硬件加速）。
 *   3) Ed25519 签名 —— cryptoFramework createSign('Ed25519')；若设备不支持，
 *      调用方降级到 salg='hmac'（HMAC-SHA256(key=sha256(x_priv||"sig"), canon)）。
 *
 * 注意：cryptoFramework 全部是异步 API，调用方必须 await。
 */

import cryptoFramework from '@ohos.security.cryptoFramework';
import util from '@ohos.util';

const P: bigint = (1n << 255n) - 19n;
const A24: bigint = 121665n;

function mod(a: bigint, m: bigint): bigint {
  const r: bigint = a % m;
  return r >= 0n ? r : r + m;
}

function powMod(b: bigint, e: bigint, m: bigint): bigint {
  let r: bigint = 1n;
  let x: bigint = mod(b, m);
  let n: bigint = e;
  while (n > 0n) {
    if ((n & 1n) === 1n) {
      r = mod(r * x, m);
    }
    x = mod(x * x, m);
    n >>= 1n;
  }
  return r;
}

function leToBig(b: Uint8Array): bigint {
  let n: bigint = 0n;
  for (let i: number = b.length - 1; i >= 0; i--) {
    n = (n << 8n) | BigInt(b[i] & 0xff);
  }
  return n;
}

function bigToLe(n: bigint, len: number): Uint8Array {
  const out: Uint8Array = new Uint8Array(len);
  let v: bigint = n;
  for (let i: number = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** RFC 7748 X25519：scalar 32B 私钥 / u 32B 公钥 -> 32B 共享密钥 */
export function x25519(scalarIn: Uint8Array, uIn: Uint8Array): Uint8Array {
  const k: Uint8Array = new Uint8Array(scalarIn);
  k[0] = k[0] & 248;
  k[31] = k[31] & 127;
  k[31] = k[31] | 64;
  const kBig: bigint = leToBig(k);
  let u: bigint = leToBig(uIn) & ((1n << 255n) - 1n);

  let x1: bigint = u;
  let x2: bigint = 1n;
  let z2: bigint = 0n;
  let x3: bigint = u;
  let z3: bigint = 1n;
  let swap: bigint = 0n;

  for (let t: number = 254; t >= 0; t--) {
    const kt: bigint = (kBig >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap === 1n) {
      const tx: bigint = x2; x2 = x3; x3 = tx;
      const tz: bigint = z2; z2 = z3; z3 = tz;
    }
    swap = kt;

    const A: bigint = mod(x2 + z2, P);
    const AA: bigint = mod(A * A, P);
    const B: bigint = mod(x2 - z2, P);
    const BB: bigint = mod(B * B, P);
    const E: bigint = mod(AA - BB, P);
    const C: bigint = mod(x3 + z3, P);
    const D: bigint = mod(x3 - z3, P);
    const DA: bigint = mod(D * A, P);
    const CB: bigint = mod(C * B, P);

    x3 = mod((DA + CB) * (DA + CB), P);
    z3 = mod(x1 * (DA - CB) * (DA - CB), P);
    x2 = mod(AA * BB, P);
    z2 = mod(E * (AA + A24 * E), P);
  }
  if (swap === 1n) {
    const tx: bigint = x2; x2 = x3; x3 = tx;
    const tz: bigint = z2; z2 = z3; z3 = tz;
  }
  const res: bigint = mod(x2 * powMod(z2, P - 2n, P), P);
  return bigToLe(res, 32);
}

/** 由 32B 私钥推导公钥（基点 u=9） */
export function x25519Base(priv: Uint8Array): Uint8Array {
  const nine: Uint8Array = new Uint8Array(32);
  nine[0] = 9;
  return x25519(priv, nine);
}

/** 随机 32B（cryptoFramework 的随机数生成器） */
export async function randomBytes(n: number): Promise<Uint8Array> {
  const rng: cryptoFramework.Random = cryptoFramework.createRandom();
  const blob: cryptoFramework.DataBlob = await rng.generateRandom({ data: new Uint8Array(n) });
  return new Uint8Array(blob.data);
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const md: cryptoFramework.Md = cryptoFramework.createMd('SHA256');
  await md.update({ data: data });
  const out: cryptoFramework.DataBlob = await md.digest();
  return new Uint8Array(out.data);
}

export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const mac: cryptoFramework.Mac = cryptoFramework.createMac('SHA256');
  const symKey: cryptoFramework.SymKey =
    await cryptoFramework.createSymKeyGenerator('HMAC').convertKey({ data: key });
  await mac.init(symKey);
  const out: cryptoFramework.DataBlob = await mac.doFinal({ data: data });
  return new Uint8Array(out.data);
}

/** HKDF-SHA256：与 Python cryptography 的 HKDF(length, salt, info) 等价 */
export async function hkdf(ikm: Uint8Array, salt: Uint8Array,
                           info: Uint8Array, n: number): Promise<Uint8Array> {
  const kdf: cryptoFramework.Kdf = cryptoFramework.createKdf('HKDF|SHA256|EXTRACT_AND_EXPAND');
  const spec: cryptoFramework.HKDFSpec = {
    algName: 'HKDF',
    key: { data: ikm },
    salt: { data: salt },
    info: { data: info },
    outputKeyLen: n,
  };
  const out: cryptoFramework.DataBlob = await kdf.generateSecret(spec);
  return new Uint8Array(out.data);
}

/** AES-256-GCM：返回 ct||tag（与 Swift 的 ciphertext+tag 拼接一致） */
export async function aesGcmEncrypt(key: Uint8Array, nonce: Uint8Array,
                                    aad: Uint8Array, plain: Uint8Array): Promise<Uint8Array> {
  const cipher: cryptoFramework.Cipher = cryptoFramework.createCipher('AES256|GCM|NoPadding');
  const symKey: cryptoFramework.SymKey =
    await cryptoFramework.createSymKeyGenerator('AES256').convertKey({ data: key });
  const params: cryptoFramework.GcmParamsSpec = {
    algName: 'GcmParamsSpec',
    iv: { data: nonce },
    aad: { data: aad },
    authTag: { data: new Uint8Array(16) },
  };
  await cipher.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, symKey, params);
  const out: cryptoFramework.DataBlob = await cipher.doFinal({ data: plain });
  return new Uint8Array(out.data);   // cryptoFramework 的 GCM 输出已含 tag
}

export async function aesGcmDecrypt(key: Uint8Array, nonce: Uint8Array,
                                    aad: Uint8Array, ctAndTag: Uint8Array): Promise<Uint8Array> {
  const cipher: cryptoFramework.Cipher = cryptoFramework.createCipher('AES256|GCM|NoPadding');
  const symKey: cryptoFramework.SymKey =
    await cryptoFramework.createSymKeyGenerator('AES256').convertKey({ data: key });
  const tagLen: number = 16;
  const ct: Uint8Array = ctAndTag.subarray(0, ctAndTag.length - tagLen);
  const tag: Uint8Array = ctAndTag.subarray(ctAndTag.length - tagLen);
  const params: cryptoFramework.GcmParamsSpec = {
    algName: 'GcmParamsSpec',
    iv: { data: nonce },
    aad: { data: aad },
    authTag: { data: tag },
  };
  await cipher.init(cryptoFramework.CryptoMode.DECRYPT_MODE, symKey, params);
  const out: cryptoFramework.DataBlob = await cipher.doFinal({ data: ct });
  return new Uint8Array(out.data);
}

// ---------------------------------------------------------------- 编码工具

const b64: util.Base64Helper = new util.Base64Helper();

export function b64enc(b: Uint8Array): string {
  return b64.encodeToStringSync(b);
}

export function b64dec(s: string): Uint8Array {
  return b64.decodeSync(s);
}

export function hex(b: Uint8Array): string {
  let s: string = '';
  for (let i: number = 0; i < b.length; i++) {
    s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
  }
  return s;
}

export function unhex(s: string): Uint8Array {
  const out: Uint8Array = new Uint8Array(s.length / 2);
  for (let i: number = 0; i < out.length; i++) {
    out[i] = parseInt(s.substr(i * 2, 2), 16);
  }
  return out;
}

export function utf8(s: string): Uint8Array {
  return new util.TextEncoder().encodeInto(s);
}

export function fromUtf8(b: Uint8Array): string {
  return util.TextDecoder.create('utf-8').decodeToString(b);
}

export function concat(parts: Uint8Array[]): Uint8Array {
  let n: number = 0;
  for (let i: number = 0; i < parts.length; i++) {
    n += parts[i].length;
  }
  const out: Uint8Array = new Uint8Array(n);
  let off: number = 0;
  for (let i: number = 0; i < parts.length; i++) {
    out.set(parts[i], off);
    off += parts[i].length;
  }
  return out;
}
