//
//  XHLCrypto.swift
//  StarLink —— XHL/1 身份与密码学
//
//  为什么 iOS 13 是这个项目的下限：CryptoKit 自 iOS 13.0 起提供
//  Curve25519(ECDH/EdDSA) / HKDF / AES-GCM，正好是 XHL/1 需要的原语，
//  不需要 OpenSSL、不需要第三方库、不需要越狱。
//
//  与 refimpl/xhl.py 的对应关系：
//      identity          <-> Identity
//      derive_session_keys <-> XHLSessionKeys.derive
//      Session.seal/open <-> XHLSession
//

import CryptoKit
import Foundation
import Security

// MARK: - 设备身份

public struct XHLIdentity {
    public let devID: String          // 16 hex
    public let name: String
    public let xPriv: Curve25519.KeyAgreement.PrivateKey
    public let ePriv: Curve25519.Signing.PrivateKey

    public var xPub: Data { xPriv.publicKey.rawRepresentation }
    public var ePub: Data { ePriv.publicKey.rawRepresentation }

    /// 指纹 = sha256(Ed25519 pub) 前 8 字节
    public var fingerprint: String { XHLIdentity.fp(ePub) }

    public static func fp(_ edPub: Data) -> String {
        Data(SHA256.hash(data: edPub).prefix(8)).hex
    }

    public init(devID: String, name: String,
                xPriv: Curve25519.KeyAgreement.PrivateKey,
                ePriv: Curve25519.Signing.PrivateKey) {
        self.devID = devID
        self.name = name
        self.xPriv = xPriv
        self.ePriv = ePriv
    }

    /// 从 Keychain 读，没有就生成（首次启动一次）
    public static func loadOrCreate(name: String) -> XHLIdentity {
        if let d = Keychain.get("xhl.xpriv"), let e = Keychain.get("xhl.epriv"),
           let dev = Keychain.getString("xhl.devid"),
           let xk = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: d),
           let ek = try? Curve25519.Signing.PrivateKey(rawRepresentation: e) {
            return XHLIdentity(devID: dev, name: name, xPriv: xk, ePriv: ek)
        }
        let xk = Curve25519.KeyAgreement.PrivateKey()
        let ek = Curve25519.Signing.PrivateKey()
        let dev = Data((0..<8).map { _ in UInt8.random(in: 0...255) }).hex
        Keychain.set(xk.rawRepresentation, "xhl.xpriv")
        Keychain.set(ek.rawRepresentation, "xhl.epriv")
        Keychain.setString(dev, "xhl.devid")
        return XHLIdentity(devID: dev, name: name, xPriv: xk, ePriv: ek)
    }

    // MARK: 握手记录
    /// 客户端 hello：字段与 refimpl/client.py 完全一致（含 edpk），签名覆盖除 sig 外全部字段
    public func clientHello(eph: Curve25519.KeyAgreement.PrivateKey,
                            salt: Data, plat: String = "ios13") -> JSONValue {
        var o: [String: JSONValue] = [
            "v": .i(1), "id": .s(devID), "name": .s(name), "pl": .s(plat),
            "spk": .s(xPub.b64), "epk": .s(eph.publicKey.rawRepresentation.b64),
            "edpk": .s(ePub.b64), "salt": .s(salt.b64),
            "ts": .i(Int(Date().timeIntervalSince1970)),
        ]
        let sig = try! ePriv.signature(for: JSONValue.o(o).canonical)
        o["sig"] = .s(sig.b64)
        return .o(o)
    }

    /// 校验对端记录（对端把 sid 也算进签名，因此 sid 必须在内）
    public static func verify(record: [String: JSONValue]) -> Bool {
        guard let edpk = record["edpk"]?.stringValue, let sig = record["sig"]?.stringValue,
              let pub = Data(b64: edpk), let s = Data(b64: sig),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pub) else { return false }
        var unsigned = record
        unsigned.removeValue(forKey: "sig")
        return key.isValidSignature(s, for: JSONValue.o(unsigned).canonical)
    }
}

// MARK: - 会话密钥

// MARK: - HKDF-SHA256（CryptoKit 的 HKDF 类型是 iOS 14+，这里按 RFC 5869 手写，iOS 13 可用）

enum HKDFSha256 {
    static func hmac(_ key: Data, _ data: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    /// extract-then-expand，语义与 `cryptography.hazmat HKDF(SHA256, length, salt, info)` 一致
    static func derive(ikm: Data, salt: Data, info: Data, count: Int) -> Data {
        let prk = hmac(salt.isEmpty ? Data(repeating: 0, count: 32) : salt, ikm)
        var okm = Data()
        var t = Data()
        var i: UInt8 = 1
        while okm.count < count {
            t = hmac(prk, t + info + Data([i]))
            okm.append(t)
            i &+= 1
        }
        return okm.prefix(count)
    }
}

public struct XHLSessionKeys {
    public let kC2S: SymmetricKey
    public let kS2C: SymmetricKey
    public let sas: String

    /// - Parameters:
    ///   - isClient 决定 ikm 拼接顺序，两端口径必须一致
    public static func derive(isClient: Bool,
                              myStatic: Curve25519.KeyAgreement.PrivateKey,
                              myEph: Curve25519.KeyAgreement.PrivateKey,
                              peerStaticPub: Data,
                              peerEphPub: Data,
                              salt: Data,
                              clientID: String,
                              serverID: String) throws -> XHLSessionKeys {
        let ps = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerStaticPub)
        let pe = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerEphPub)
        func dh(_ k: Curve25519.KeyAgreement.PrivateKey, _ p: Curve25519.KeyAgreement.PublicKey) throws -> Data {
            let ss = try k.sharedSecretFromKeyAgreement(with: p)
            return ss.withUnsafeBytes { Data($0) }
        }
        let s1 = isClient ? try dh(myStatic, pe) : try dh(myEph, ps)   // DH(static_c, eph_s)
        let s2 = isClient ? try dh(myEph, ps)   : try dh(myStatic, pe) // DH(eph_c, static_s)
        let ikm = s1 + s2
        let info = Data("XHL/1|\(clientID)|\(serverID)".utf8)

        let okmData = HKDFSha256.derive(ikm: ikm, salt: salt, info: info, count: 64)
        let sasData = HKDFSha256.derive(ikm: okmData, salt: salt,
                                        info: Data("XHL/1 sas".utf8), count: 4)
        var acc: UInt64 = 0
        for b in sasData { acc = (acc << 8) | UInt64(b) }
        let n = acc % 1_000_000
        return XHLSessionKeys(kC2S: SymmetricKey(data: okmData.prefix(32)),
                              kS2C: SymmetricKey(data: okmData.suffix(32)),
                              sas: String(format: "%06u", UInt32(n)))
    }
}

// MARK: - 封包器

public final class XHLSession {
    public static let magic = Data("XHL1".utf8)
    public let sid: String
    private let kSend: SymmetricKey
    private let kRecv: SymmetricKey
    private let aad: Data

    public init(sid: String, kSend: SymmetricKey, kRecv: SymmetricKey) {
        self.sid = sid
        self.kSend = kSend
        self.kRecv = kRecv
        self.aad = Data("XHL/1|\(sid)".utf8)
    }

    public convenience init(sid: String, keys: XHLSessionKeys, isClient: Bool) {
        self.init(sid: sid,
                  kSend: isClient ? keys.kC2S : keys.kS2C,
                  kRecv: isClient ? keys.kS2C : keys.kC2S)
    }

    public func seal(_ plain: Data) throws -> Data {
        var nonceBytes = Data(count: 12)
        _ = nonceBytes.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, 12, $0.baseAddress!)
        }
        let nonce = try AES.GCM.Nonce(data: nonceBytes)
        let box = try AES.GCM.seal(plain, using: kSend, nonce: nonce, authenticating: aad)
        var out = XHLSession.magic
        out.append(nonceBytes)
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    public func open(_ frame: Data) throws -> Data {
        guard frame.count >= 4 + 12 + 16, frame.prefix(4) == XHLSession.magic else {
            throw XHLError.badFrame("magic/length")
        }
        let body = frame.dropFirst(4)
        let nonce = try AES.GCM.Nonce(data: body.prefix(12))
        let rest = body.dropFirst(12)
        let ct = rest.prefix(rest.count - 16)
        let tag = rest.suffix(16)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
        return try AES.GCM.open(box, using: kRecv, authenticating: aad)
    }

    public func sealJSON(_ v: JSONValue) throws -> Data { try seal(v.canonical) }
    public func openJSON(_ d: Data) throws -> JSONValue {
        guard let j = JSONValue.parse(try open(d)) else { throw XHLError.badFrame("json") }
        return j
    }
}

public enum XHLError: Error, CustomStringConvertible {
    case badFrame(String)
    case protocolError(String)
    case io(String)
    public var description: String {
        switch self {
        case .badFrame(let s): return "badFrame: \(s)"
        case .protocolError(let s): return "protocol: \(s)"
        case .io(let s): return "io: \(s)"
        }
    }
}

// MARK: - 工具

extension Data {
    public var b64: String { base64EncodedString() }
    public var hex: String { map { String(format: "%02x", $0) }.joined() }
    public init?(b64: String) { self.init(base64Encoded: b64) }

    public var sha256Hex: String { Data(SHA256.hash(data: self)).hex }

    /// 流式算文件 sha256（大文件不整读进内存）
    public static func sha256(ofFile path: URL) throws -> String {
        let h = try FileHandle(forReadingFrom: path)
        defer { try? h.close() }
        var hasher = SHA256()
        while true {
            let d = h.readData(ofLength: 1 << 20)
            if d.isEmpty { break }
            hasher.update(data: d)
        }
        return Data(hasher.finalize()).hex
    }
}

enum Keychain {
    private static let service = "com.starlink.xhl"

    static func set(_ data: Data, _ key: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: key]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    static func get(_ key: String) -> Data? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: key,
                                kSecReturnData as String: true,
                                kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }

    static func setString(_ s: String, _ key: String) { set(Data(s.utf8), key) }
    static func getString(_ key: String) -> String? { get(key).flatMap { String(data: $0, encoding: .utf8) } }
}
