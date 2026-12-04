//
//  XHLServer.swift
//  StarLink —— iOS 侧接收端 + mDNS 发布
//
//  为什么 iOS 也能当服务端：华为分享在鸿蒙侧是"谁发起谁连"，而热点是华为手机开的，
//  iOS 加入热点后拿到 192.168.43.x 地址，可以直接监听 47821 让鸿蒙侧反向推文件。
//  （iOS 13 无本地网络弹窗，监听/被连都不弹权限。）
//
//  与 refimpl/server.py 一一对应。
//

import CryptoKit
import Foundation
import Network

public final class XHLServerState {
    public let identity: XHLIdentity
    public let store: XHLTransferStore
    public let port: UInt16

    var sessions: [String: XHLSession] = [:]
    var sas: [String: String] = [:]
    var peer: [String: (id: String, name: String, fp: String)] = [:]
    let lock = NSLock()

    init(identity: XHLIdentity, store: XHLTransferStore, port: UInt16) {
        self.identity = identity
        self.store = store
        self.port = port
    }

    func session(_ sid: String?) -> XHLSession? {
        guard let sid = sid else { return nil }
        lock.lock(); defer { lock.unlock() }
        return sessions[sid]
    }
}

public final class XHLServer {
    public let state: XHLServerState
    public var onReceived: ((URL) -> Void)?
    public var onLog: ((String) -> Void)?

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "xhl.server", attributes: .concurrent)
    private var conns: [ObjectIdentifier: ServerConn] = [:]
    private let connLock = NSLock()

    public init(identity: XHLIdentity, store: XHLTransferStore, port: UInt16 = 47821) {
        self.state = XHLServerState(identity: identity, store: store, port: port)
    }

    // MARK: 生命周期
    public func start() throws {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcp)
        params.allowLocalEndpointReuse = true
        params.requiredInterfaceType = .wifi

        let l = try NWListener(using: params, on: NWEndpoint.Port(rawValue: state.port)!)
        // Bonjour 发布：NSBonjourServices 里必须登记 _xhl._tcp
        l.service = NWListener.Service(name: state.identity.name, type: "_xhl._tcp")
        l.newConnectionHandler = { [weak self] conn in self?.accept(conn) }
        l.stateUpdateHandler = { [weak self] st in
            if case .failed(let e) = st { self?.onLog?("listener failed: \(e)") }
        }
        l.start(queue: queue)
        listener = l
        onLog?("服务已启动 0.0.0.0:\(state.port)  mDNS=_xhl._tcp")
    }

    public func stop() {
        listener?.cancel(); listener = nil
        connLock.lock()
        let all = conns.values; conns.removeAll(); connLock.unlock()
        all.forEach { $0.close() }
    }

    private func accept(_ conn: NWConnection) {
        let c = ServerConn(conn: conn, queue: queue) { [weak self] req in
            self?.route(req) ?? (500, Data("{\"ok\":false}".utf8))
        }
        connLock.lock(); conns[ObjectIdentifier(c)] = c; connLock.unlock()
        c.onClose = { [weak self, weak c] in
            guard let self = self, let c = c else { return }
            self.connLock.lock(); self.conns.removeValue(forKey: ObjectIdentifier(c)); self.connLock.unlock()
        }
        c.start()
    }

    // MARK: 路由
    private func route(_ req: HTTPRequestMessage) -> (Int, Data) {
        switch req.route {
        case "/xhl/v1/info":
            return (200, infoJSON())
        case "/xhl/v1/handshake":
            return handshake(req.body)
        default:
            break
        }
        guard let sess = state.session(req.headers["x-xhl-sess"]) else {
            return (401, Data("{\"ok\":false,\"err\":\"no session\"}".utf8))
        }
        switch req.route {
        case "/xhl/v1/confirm":  return confirm(sess, req.body)
        case "/xhl/v1/offer":    return offer(sess, req.body)
        case "/xhl/v1/finalize": return finalize(sess, req.body)
        case "/xhl/v1/state":    return (200, (try? sess.sealJSON(stateJSON())) ?? Data())
        default:
            if req.route.hasPrefix("/xhl/v1/blob/") {
                let p = req.route.split(separator: "/")   // ["", "xhl","v1","blob", tid, idx]
                guard p.count == 6, let idx = Int(p[5]) else {
                    return (404, Data("{\"ok\":false}".utf8))
                }
                if req.method == "PUT" {
                    return putChunk(sess, tid: String(p[4]), idx: idx, req: req)
                }
                return blobStatus(sess, tid: String(p[4]), idx: idx)
            }
            return (404, Data("{\"ok\":false,\"err\":\"not found\"}".utf8))
        }
    }

    private func infoJSON() -> Data {
        JSONValue.o([
            "v": .i(1), "id": .s(state.identity.devID), "name": .s(state.identity.name),
            "pl": .s("ios13"), "caps": .a([.s("file"), .s("clip"), .s("mirror")]),
            "fp": .s(state.identity.fingerprint), "port": .i(Int(state.port)),
        ]).canonical
    }

    // MARK: 握手
    private func handshake(_ body: Data) -> (Int, Data) {
        guard let j = JSONValue.parse(body), let rec = j.dictValue else {
            return (400, Data("{\"ok\":false,\"err\":\"bad json\"}".utf8))
        }
        guard XHLIdentity.verify(record: rec) else {
            return (401, Data("{\"ok\":false,\"err\":\"bad signature\"}".utf8))
        }
        let ts = rec["ts"]?.intValue ?? 0
        guard abs(Date().timeIntervalSince1970 - Double(ts)) < 120 else {
            return (400, Data("{\"ok\":false,\"err\":\"clock skew\"}".utf8))
        }
        guard let saltB64 = rec["salt"]?.stringValue, let salt = Data(b64: saltB64),
              let spk = rec["spk"]?.stringValue.flatMap(Data.init(b64:)),
              let epk = rec["epk"]?.stringValue.flatMap(Data.init(b64:)),
              let cid = rec["id"]?.stringValue, let edpk = rec["edpk"]?.stringValue,
              let ed = Data(b64: edpk) else {
            return (400, Data("{\"ok\":false,\"err\":\"missing fields\"}".utf8))
        }

        let sid = Data((0..<8).map { _ in UInt8.random(in: 0...255) }).hex
        let eph = Curve25519.KeyAgreement.PrivateKey()
        var out: [String: JSONValue] = [
            "v": .i(1), "id": .s(state.identity.devID), "name": .s(state.identity.name),
            "pl": .s("ios13"), "spk": .s(state.identity.xPub.b64),
            "epk": .s(eph.publicKey.rawRepresentation.b64),
            "edpk": .s(state.identity.ePub.b64), "salt": .s(saltB64),
            "ts": .i(Int(Date().timeIntervalSince1970)), "sid": .s(sid),
        ]
        let sig = try? state.identity.ePriv.signature(for: JSONValue.o(out).canonical)
        out["sig"] = .s(sig?.b64 ?? "")

        do {
            let keys = try XHLSessionKeys.derive(isClient: false,
                                                myStatic: state.identity.xPriv, myEph: eph,
                                                peerStaticPub: spk, peerEphPub: epk,
                                                salt: salt,
                                                clientID: cid, serverID: state.identity.devID)
            let sess = XHLSession(sid: sid, keys: keys, isClient: false)
            state.lock.lock()
            state.sessions[sid] = sess
            state.sas[sid] = keys.sas
            state.peer[sid] = (cid, rec["name"]?.stringValue ?? "?", XHLIdentity.fp(ed))
            state.lock.unlock()
            onLog?("握手 sid=\(sid) 对端=\(rec["name"]?.stringValue ?? "?") SAS=\(keys.sas)")
            return (200, JSONValue.o(out).canonical)
        } catch {
            return (400, Data("{\"ok\":false,\"err\":\"dh: \(error)\"}".utf8))
        }
    }

    private func confirm(_ sess: XHLSession, _ body: Data) -> (Int, Data) {
        guard let j = (try? sess.openJSON(body)), let got = j["sas"]?.stringValue else {
            return (400, Data("{\"ok\":false,\"err\":\"bad frame\"}".utf8))
        }
        state.lock.lock(); let want = state.sas[sess.sid] ?? ""; state.lock.unlock()
        if !got.isEmpty && got != want {
            return (403, (try? sess.sealJSON(.o(["ok": .b(false), "err": .s("sas mismatch")]))) ?? Data())
        }
        let peer = state.peer[sess.sid]
        return (200, (try? sess.sealJSON(.o([
            "ok": .b(true), "sid": .s(sess.sid),
            "peer": .s(peer?.name ?? "?"), "peer_fp": .s(peer?.fp ?? ""),
        ]))) ?? Data())
    }

    // MARK: offer / 分片 / 完稿
    private func offer(_ sess: XHLSession, _ body: Data) -> (Int, Data) {
        guard let j = try? sess.openJSON(body), let rawItems = j["items"]?.arrayValue else {
            return (400, Data("{\"ok\":false,\"err\":\"bad frame\"}".utf8))
        }
        guard !rawItems.isEmpty else {
            return (400, (try? sess.sealJSON(.o(["ok": .b(false), "err": .s("empty offer")]))) ?? Data())
        }
        // tid = sha256(json({"f":from,"i":items}))[:16]  —— 与 Python 逐字节一致
        let from = j["from"]?.stringValue ?? ""
        let key = JSONValue.o(["f": .s(from), "i": .a(rawItems)]).canonical
        let tid = String(Data(SHA256.hash(data: key)).hex.prefix(16))

        var items: [XHLItem] = []
        for (i, e) in rawItems.enumerated() {
            let size = e["size"]?.intValue ?? 0
            let chunk = e["chunk"]?.intValue ?? (1 << 20)
            let chunks = max(1, (size + chunk - 1) / chunk)
            let item = XHLItem(idx: e["idx"]?.intValue ?? i,
                               name: e["name"]?.stringValue ?? "file",
                               size: size, chunk: chunk, chunks: chunks,
                               sha256: e["sha256"]?.stringValue ?? "")
            items.append(item)
            let part = state.store.partURL(tid, item.idx)
            if !FileManager.default.fileExists(atPath: part.path) {
                FileManager.default.createFile(atPath: part.path, contents: nil)
                if let h = try? FileHandle(forWritingTo: part) {
                    try? h.truncate(atOffset: UInt64(size)); try? h.close()
                }
            }
        }
        state.store.saveMeta(tid, from: from,
                             fromName: j["from_name"]?.stringValue ?? "",
                             items: items)
        let need: [JSONValue] = items.map { it in
            let bm = state.store.bitmap(tid, it.idx, chunks: it.chunks)
            return .o(["idx": .i(it.idx), "bitmap": .s(Data(bm).b64)])
        }
        onLog?("收到 offer tid=\(tid) 文件数=\(items.count)")
        let resp = JSONValue.o(["ok": .b(true), "sid": .s(sess.sid), "tid": .s(tid),
                                "accept": .a(items.map { .i($0.idx) }), "need": .a(need)])
        return (200, (try? sess.sealJSON(resp)) ?? Data())
    }

    private func blobStatus(_ sess: XHLSession, tid: String, idx: Int) -> (Int, Data) {
        guard let meta = state.store.loadMeta(tid),
              let it = meta.items.first(where: { $0.idx == idx }) else {
            return (404, Data("{\"ok\":false,\"err\":\"no such blob\"}".utf8))
        }
        let bm = state.store.bitmap(tid, idx, chunks: it.chunks)
        let resp = JSONValue.o(["ok": .b(true), "tid": .s(tid), "idx": .i(idx),
                                "chunks": .i(it.chunks), "chunk": .i(it.chunk),
                                "size": .i(it.size), "bitmap": .s(Data(bm).b64)])
        return (200, (try? sess.sealJSON(resp)) ?? Data())
    }

    private func putChunk(_ sess: XHLSession, tid: String, idx: Int, req: HTTPRequestMessage) -> (Int, Data) {
        guard let meta = state.store.loadMeta(tid),
              let it = meta.items.first(where: { $0.idx == idx }) else {
            return (404, Data("{\"ok\":false,\"err\":\"no meta\"}".utf8))
        }
        let off = Int(req.query["off"] ?? "0") ?? 0
        guard let plain = try? sess.open(req.body) else {
            return (400, Data("{\"ok\":false,\"err\":\"bad frame\"}".utf8))
        }
        guard off % it.chunk == 0, plain.count <= it.chunk, off + plain.count <= it.size else {
            return (400, (try? sess.sealJSON(.o(["ok": .b(false), "err": .s("range")]))) ?? Data())
        }
        do {
            let done = try state.store.write(chunk: plain, tid: tid, item: it, offset: off)
            let resp = JSONValue.o(["ok": .b(true), "tid": .s(tid), "idx": .i(idx),
                                    "got": .i(off + plain.count),
                                    "chunks_done": .i(done), "chunks": .i(it.chunks)])
            return (200, (try? sess.sealJSON(resp)) ?? Data())
        } catch {
            return (500, (try? sess.sealJSON(.o(["ok": .b(false), "err": .s("\(error)")]))) ?? Data())
        }
    }

    private func finalize(_ sess: XHLSession, _ body: Data) -> (Int, Data) {
        let j = (try? sess.openJSON(body)) ?? .o([:])
        let tid = j["tid"]?.stringValue ?? sess.sid
        guard let meta = state.store.loadMeta(tid) else {
            return (404, Data("{\"ok\":false,\"err\":\"no meta\"}".utf8))
        }
        var results: [JSONValue] = []
        var allOK = true
        for it in meta.items {
            let r = state.store.finalize(tid: tid, item: it)
            allOK = allOK && r.ok
            if r.ok, let url = r.path {
                onLog?("已接收 \(url.lastPathComponent)")
                DispatchQueue.main.async { self.onReceived?(url) }
            }
            results.append(.o(["idx": .i(it.idx), "ok": .b(r.ok), "sha256": .s(r.sha),
                               "err": .s(r.err)]))
        }
        let resp = JSONValue.o(["ok": .b(allOK), "tid": .s(tid), "items": .a(results)])
        return (200, (try? sess.sealJSON(resp)) ?? Data())
    }

    private func stateJSON() -> JSONValue {
        let tids = state.store.progress()
        var list: [JSONValue] = []
        for tid in tids {
            guard let meta = state.store.loadMeta(tid) else { continue }
            let items: [JSONValue] = meta.items.map { it in
                let bm = state.store.bitmap(tid, it.idx, chunks: it.chunks)
                return .o(["idx": .i(it.idx), "name": .s(it.name),
                           "done": .i(bm.reduce(0) { $0 + Int($1) }), "chunks": .i(it.chunks)])
            }
            list.append(.o(["tid": .s(tid), "from": .s(meta.fromName), "items": .a(items)]))
        }
        return .o(["ok": .b(true), "transfers": .a(list)])
    }
}

// MARK: - 单连接读循环

final class ServerConn {
    private let conn: NWConnection
    private let queue: DispatchQueue
    private var buf = Data()
    private var closed = false
    private let handle: (HTTPRequestMessage) -> (Int, Data)
    var onClose: (() -> Void)?

    init(conn: NWConnection, queue: DispatchQueue,
         handle: @escaping (HTTPRequestMessage) -> (Int, Data)) {
        self.conn = conn
        self.queue = queue
        self.handle = handle
    }

    func start() {
        conn.stateUpdateHandler = { [weak self] st in
            if case .failed = st { self?.close() }
        }
        conn.start(queue: queue)
        read()
    }

    func close() {
        guard !closed else { return }
        closed = true
        conn.cancel()
        onClose?()
    }

    private func read() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 1 << 17) { [weak self] data, _, done, err in
            guard let self = self, !self.closed else { return }
            if let d = data, !d.isEmpty {
                self.buf.append(d)
                self.drain()
            }
            if done || err != nil { self.close(); return }
            self.read()
        }
    }

    private func drain() {
        while let req = HTTPCodec.parseRequest(&buf) {
            let (status, body) = handle(req)
            let out = HTTPCodec.buildResponse(status, body: body)
            conn.send(content: out, completion: .contentProcessed { _ in })
        }
    }
}
