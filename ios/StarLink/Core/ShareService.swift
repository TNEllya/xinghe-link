//
//  ShareService.swift
//  StarLink —— 门面：发现 / 发送 / 接收，UI 只跟它打交道
//
//  一次发送的时序（与 refimpl/client.py 完全一致）：
//      probe(47820) -> handshake(POST) -> confirm -> offer -> PUT x N -> finalize
//

import Combine
import CryptoKit
import Foundation
import Network
import Security
import UIKit

public final class XHLShareService: ObservableObject {
    /// 全局单例：SceneDelegate 与后台任务共用同一份状态
    public static let shared = XHLShareService()

    @Published public var peers: [XHLPeerRecord] = []
    @Published public var status: String = "未启动"
    @Published public var progress: Double = 0
    @Published public var logs: [String] = []
    @Published public var received: [URL] = []

    public let identity: XHLIdentity
    public let store: XHLTransferStore
    public let server: XHLServer

    // 两个独立的 socket 实例：一个常驻应答 probe，一个用完即停地去探测别人。
    // 共用一个实例会导致 probe 结束时把应答 socket 一起关掉。
    private let beaconServer = XHLBeacon()
    private let beaconProbe = XHLBeacon()

    private var browse: NWBrowser?
    private var timer: Timer?
    private var isRunning = false

    public init(name: String = UIDevice.current.name) {
        let id = XHLIdentity.loadOrCreate(name: name)
        self.identity = id
        self.store = XHLTransferStore()
        self.server = XHLServer(identity: id, store: store)
    }

    // MARK: 启动
    public func start() {
        guard !isRunning else { return }
        isRunning = true

        server.onLog = { [weak self] s in self?.log(s) }
        server.onReceived = { [weak self] url in
            guard let self = self else { return }
            self.received.append(url)
            self.log("收到文件：\(url.lastPathComponent)")
        }
        do {
            try server.start()
        } catch {
            log("服务启动失败：\(error)")
        }

        // 被动应答：别人 probe 我们时回自己的记录
        beaconServer.serve(record: { [weak self] in
            guard let self = self else { return Data() }
            return XHLPeerRecord(devID: self.identity.devID, name: self.identity.name,
                                 plat: "ios13", port: 47821, fp: self.identity.fingerprint,
                                 ip: "", caps: ["file", "clip", "mirror"]).json.canonical
        }, onPeer: { [weak self] rec, _ in self?.merge(rec) })

        publishBrowse()
        rescan()
        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            self?.rescan()
        }
        status = "已就绪 · 等待对端"
    }

    public func stop() {
        isRunning = false
        timer?.invalidate(); timer = nil
        browse?.cancel(); browse = nil
        beaconServer.stop()
        beaconProbe.stop()
        server.stop()
        status = "已停止"
    }

    // MARK: 发现
    /// mDNS 只用来"知道有人"，IP 由广播应答补齐（鸿蒙侧 mDNS 广播在部分路由器上不可靠）
    private func publishBrowse() {
        let p = NWParameters.tcp
        p.includePeerToPeer = false
        let b = NWBrowser(for: .bonjour(type: "_xhl._tcp", domain: nil), using: p)
        b.browseResultsChangedHandler = { [weak self] _, _ in self?.rescan() }
        b.start(queue: .global(qos: .utility))
        browse = b
    }

    public func rescan() {
        beaconProbe.probe(timeout: 1.2) { [weak self] list in
            guard let self = self else { return }
            for r in list { self.merge(r) }
        }
    }

    private func merge(_ rec: XHLPeerRecord) {
        guard rec.devID != identity.devID else { return }
        DispatchQueue.main.async {
            if let i = self.peers.firstIndex(where: { $0.devID == rec.devID }) {
                self.peers[i] = rec
            } else {
                self.peers.append(rec)
                self.log("发现 \(rec.name) @ \(rec.ip):\(rec.port)")
            }
        }
    }

    // MARK: 发送
    public func send(_ urls: [URL], to peer: XHLPeerRecord) {
        guard let first = urls.first else { return }
        DispatchQueue.main.async { self.progress = 0 }
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let sha = try Data.sha256(ofFile: first)
                let size = (try FileManager.default.attributesOfItem(atPath: first.path)[.size]
                            as? NSNumber)?.intValue ?? 0
                let s = XHLSender(identity: self.identity, peer: peer,
                                  file: first, size: size, sha: sha,
                                  name: first.lastPathComponent,
                                  onLog: { [weak self] m in self?.log(m) },
                                  onProgress: { [weak self] p in
                                      DispatchQueue.main.async { self?.progress = p }
                                  })
                try s.run { [weak self] result in
                    switch result {
                    case .success(let msg): self?.log("完成：\(msg)")
                    case .failure(let e): self?.log("失败：\(e)")
                    }
                }
            } catch {
                self.log("准备失败：\(error)")
            }
        }
    }

    private func log(_ s: String) {
        DispatchQueue.main.async {
            self.logs.insert("\(Self.clock()) \(s)", at: 0)
            if self.logs.count > 200 { self.logs.removeLast() }
        }
    }

    static func clock() -> String {
        let f = DateFormatter(); f.dateFormat = "HH:mm:ss"; return f.string(from: Date())
    }
}

// MARK: - 发送状态机（串行回调链，不用 async/await 以兼容 iOS 13 部署目标）

final class XHLSender {
    private let identity: XHLIdentity
    private let peer: XHLPeerRecord
    private let file: URL
    private let size: Int
    private let sha: String
    private let name: String
    private let onLog: (String) -> Void
    private let onProgress: (Double) -> Void

    private var conn: XHLHTTPConn!
    private var sess: XHLSession!
    private var tid = ""
    private var chunks = 0
    private var todo: [Int] = []
    private var handle: FileHandle!
    private let chunk = 1 << 20

    init(identity: XHLIdentity, peer: XHLPeerRecord, file: URL, size: Int,
         sha: String, name: String,
         onLog: @escaping (String) -> Void, onProgress: @escaping (Double) -> Void) {
        self.identity = identity; self.peer = peer; self.file = file
        self.size = size; self.sha = sha; self.name = name
        self.onLog = onLog; self.onProgress = onProgress
    }

    func run(completion: @escaping (Result<String, Error>) -> Void) throws {
        handle = try FileHandle(forReadingFrom: file)
        chunks = max(1, (size + chunk - 1) / chunk)
        conn = XHLHTTPConn(host: peer.ip, port: peer.port)
        handshake(completion: completion)
    }

    // 1) 握手
    private func handshake(completion: @escaping (Result<String, Error>) -> Void) {
        let eph = Curve25519.KeyAgreement.PrivateKey()
        var saltBytes = Data(count: 32)
        _ = saltBytes.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!)
        }
        let hello = identity.clientHello(eph: eph, salt: saltBytes)

        conn.send("POST", "/xhl/v1/handshake", body: hello.canonical) { [weak self] res in
            guard let self = self else { return }
            switch res {
            case .failure(let e):
                completion(.failure(e))
            case .success(let r):
                guard r.status == 200, let j = JSONValue.parse(r.body),
                      let rec = j.dictValue, XHLIdentity.verify(record: rec),
                      let sid = rec["sid"]?.stringValue,
                      let spkB = rec["spk"]?.stringValue.flatMap { Data(b64: $0) },
                      let epkB = rec["epk"]?.stringValue.flatMap { Data(b64: $0) },
                      let srvID = rec["id"]?.stringValue else {
                    completion(.failure(XHLError.protocolError("handshake 响应非法")))
                    return
                }
                do {
                    let keys = try XHLSessionKeys.derive(isClient: true,
                                                        myStatic: self.identity.xPriv,
                                                        myEph: eph,
                                                        peerStaticPub: spkB,
                                                        peerEphPub: epkB,
                                                        salt: saltBytes,
                                                        clientID: self.identity.devID,
                                                        serverID: srvID)
                    self.sess = XHLSession(sid: sid, keys: keys, isClient: true)
                    self.onLog("握手成功 SAS=\(keys.sas)")
                    self.confirm(sas: keys.sas, completion: completion)
                } catch {
                    completion(.failure(error))
                }
            }
        }
    }

    // 2) 确认 + offer
    private func confirm(sas: String, completion: @escaping (Result<String, Error>) -> Void) {
        let body = (try? sess.sealJSON(.o(["sas": .s(sas)]))) ?? Data()
        conn.send("POST", "/xhl/v1/confirm",
                  headers: ["X-XHL-Sess": sess.sid], body: body) { [weak self] res in
            guard let self = self else { return }
            guard case .success(let r) = res, r.status == 200,
                  let j = try? self.sess.openJSON(r.body), j["ok"]?.boolValue == true else {
                completion(.failure(XHLError.protocolError("confirm 被拒")))
                return
            }
            self.offer(completion: completion)
        }
    }

    private func offer(completion: @escaping (Result<String, Error>) -> Void) {
        let item = JSONValue.o(["idx": .i(0), "name": .s(name), "size": .i(size),
                                "sha256": .s(sha), "chunk": .i(chunk)])
        let body = (try? sess.sealJSON(.o(["from": .s(identity.devID),
                                           "from_name": .s(identity.name),
                                           "items": .a([item])]))) ?? Data()
        conn.send("POST", "/xhl/v1/offer",
                  headers: ["X-XHL-Sess": sess.sid], body: body) { [weak self] res in
            guard let self = self else { return }
            guard case .success(let r) = res, r.status == 200,
                  let j = try? self.sess.openJSON(r.body), j["ok"]?.boolValue == true,
                  let t = j["tid"]?.stringValue else {
                completion(.failure(XHLError.protocolError("offer 被拒")))
                return
            }
            self.tid = t
            // 服务端位图 -> 待传分片
            let bmpB64 = j["need"]?.arrayValue?.first?["bitmap"]?.stringValue ?? ""
            let bm = Data(b64: bmpB64) ?? Data()
            self.todo = (0..<self.chunks).filter { i in
                i >= bm.count || bm[bm.startIndex + i] == 0
            }
            self.onLog("tid=\(t) 共 \(self.chunks) 片，对端已有 \(self.chunks - self.todo.count) 片")
            self.nextChunk(completion: completion)
        }
    }

    // 3) 逐片 PUT
    private func nextChunk(completion: @escaping (Result<String, Error>) -> Void) {
        guard let idx = todo.first else {
            finalize(completion: completion)
            return
        }
        todo.removeFirst()
        let off = idx * chunk
        handle.seek(toFileOffset: UInt64(off))
        let data = handle.readData(ofLength: chunk)
        guard let sealed = try? sess.seal(data) else {
            completion(.failure(XHLError.protocolError("seal 失败")))
            return
        }
        conn.send("PUT", "/xhl/v1/blob/\(tid)/0?off=\(off)",
                  headers: ["X-XHL-Sess": sess.sid], body: sealed) { [weak self] res in
            guard let self = self else { return }
            guard case .success(let r) = res, r.status == 200 else {
                completion(.failure(XHLError.io("PUT 失败")))
                return
            }
            self.onProgress(Double(self.chunks - self.todo.count) / Double(self.chunks))
            self.nextChunk(completion: completion)
        }
    }

    // 4) 完稿
    private func finalize(completion: @escaping (Result<String, Error>) -> Void) {
        let body = (try? sess.sealJSON(.o(["tid": .s(tid)]))) ?? Data()
        conn.send("POST", "/xhl/v1/finalize",
                  headers: ["X-XHL-Sess": sess.sid], body: body) { [weak self] res in
            guard let self = self else { return }
            defer { self.conn.cancel(); try? self.handle.close() }
            guard case .success(let r) = res, r.status == 200,
                  let j = try? self.sess.openJSON(r.body) else {
                completion(.failure(XHLError.io("finalize 失败")))
                return
            }
            if j["ok"]?.boolValue == true {
                completion(.success("\(self.name) 已在 \(self.peer.name) 校验通过"))
            } else {
                completion(.failure(XHLError.protocolError("对端校验失败")))
            }
        }
    }
}
