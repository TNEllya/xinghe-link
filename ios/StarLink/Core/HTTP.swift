//
//  HTTP.swift
//  StarLink —— 极简 HTTP/1.1（长连接、Content-Length）
//
//  为什么不用 URLSession：URLSession 会走 ATS（明文 HTTP 需要 NSAllowsArbitraryLoads）、
//  会尝试解析代理/蜂窝/网络切换，而且无法把本地 1 MiB 分片上传做到零拷贝节奏控制。
//  这里直接用 Network.framework 的 TCP，既避开 ATS，又能绑定 Wi-Fi 接口。
//
//  与 refimpl 的对应：xhl.py 的 Conn / read_http_response
//

import Foundation
import Network

public struct HTTPResponse {
    public let status: Int
    public let headers: [String: String]
    public let body: Data
}

public struct HTTPRequestMessage {
    public let method: String
    public let path: String          // 含 query
    public let headers: [String: String]
    public let body: Data

    public var query: [String: String] {
        guard let q = path.split(separator: "?").dropFirst().first else { return [:] }
        var out: [String: String] = [:]
        for kv in q.split(separator: "&") {
            let p = kv.split(separator: "=", maxSplits: 1)
            if p.count == 2 { out[String(p[0])] = String(p[1]) }
        }
        return out
    }

    public var route: String { String(path.split(separator: "?").first ?? "") }
}

public enum HTTPCodec {
    static let crlfcrlf = Data([13, 10, 13, 10])

    public static func headEnd(in data: Data) -> Int? {
        guard let r = data.range(of: crlfcrlf) else { return nil }
        return r.lowerBound
    }

    /// 拆头：第一行 + 字段（小写键）
    static func splitHead(_ head: Data) -> (first: [Substring], fields: [String: String]) {
        let text = String(decoding: head, as: UTF8.self)
        let lines = text.components(separatedBy: "\r\n")
        let first = (lines.first ?? "").split(separator: " ")
        var f: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let c = line.firstIndex(of: ":") else { continue }
            f[line[..<c].lowercased()] = line[line.index(after: c)...]
                .trimmingCharacters(in: .whitespaces)
        }
        return (first, f)
    }

    public static func parseResponse(_ data: inout Data) -> HTTPResponse? {
        guard let end = headEnd(in: data) else { return nil }
        let head = splitHead(data.prefix(end))
        guard head.first.count >= 2, let status = Int(head.first[1]) else { return nil }
        let need = Int(head.fields["content-length"] ?? "0") ?? 0
        let total = end + 4 + need
        guard data.count >= total else { return nil }
        let body = Data(data[(end + 4)..<total])
        data.removeFirst(total)
        return HTTPResponse(status: status, headers: head.fields, body: body)
    }

    public static func parseRequest(_ data: inout Data) -> HTTPRequestMessage? {
        guard let end = headEnd(in: data) else { return nil }
        let head = splitHead(data.prefix(end))
        guard head.first.count >= 2 else { return nil }
        let need = Int(head.fields["content-length"] ?? "0") ?? 0
        let total = end + 4 + need
        guard data.count >= total else { return nil }
        let body = Data(data[(end + 4)..<total])
        let path = String(head.first[1])
        data.removeFirst(total)
        return HTTPRequestMessage(method: String(head.first[0]), path: path,
                                  headers: head.fields, body: body)
    }

    public static func buildRequest(_ method: String, _ path: String,
                                    headers: [String: String], body: Data) -> Data {
        var h = ["Host": "xhl", "Connection": "keep-alive",
                 "User-Agent": "starlink-ios13/1", "Content-Length": "\(body.count)"]
        if !body.isEmpty { h["Content-Type"] = "application/octet-stream" }
        for (k, v) in headers { h[k] = v }
        var s = "\(method) \(path) HTTP/1.1\r\n"
        for k in h.keys.sorted() { s += "\(k): \(h[k]!)\r\n" }
        s += "\r\n"
        var d = Data(s.utf8)
        d.append(body)
        return d
    }

    public static func buildResponse(_ status: Int, body: Data,
                                     contentType: String = "application/json") -> Data {
        var s = "HTTP/1.1 \(status) \(status == 200 ? "OK" : "ERR")\r\n"
        s += "Content-Type: \(contentType)\r\n"
        s += "Content-Length: \(body.count)\r\n"
        s += "Cache-Control: no-store\r\n"
        s += "Connection: keep-alive\r\n\r\n"
        var d = Data(s.utf8)
        d.append(body)
        return d
    }
}

// MARK: - 客户端长连接

public final class XHLHTTPConn {
    private let conn: NWConnection
    private let queue: DispatchQueue
    private var buf = Data()
    private var pending: [(Result<HTTPResponse, Error>) -> Void] = []
    private var failed: Error?

    public var onClosed: ((Error?) -> Void)?

    public init(host: String, port: UInt16,
                queue: DispatchQueue = DispatchQueue(label: "xhl.http.client")) {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = 8
        let params = NWParameters(tls: nil, tcp: tcp)
        params.requiredInterfaceType = .wifi     // 只走 Wi-Fi：华为热点/局域网，绝不走蜂窝计费
        params.allowLocalEndpointReuse = true
        self.queue = queue
        self.conn = NWConnection(host: NWEndpoint.Host(host),
                                 port: NWEndpoint.Port(rawValue: port)!,
                                 using: params)
        conn.stateUpdateHandler = { [weak self] st in
            guard let self = self else { return }
            switch st {
            case .ready: self.receiveLoop()
            case .failed(let e), .waiting(let e):
                self.fail(e)
            default: break
            }
        }
        conn.start(queue: queue)
    }

    deinit { conn.cancel() }

    public func send(_ method: String, _ path: String,
                     headers: [String: String] = [:], body: Data = Data(),
                     completion: @escaping (Result<HTTPResponse, Error>) -> Void) {
        queue.async { [weak self] in
            guard let self = self else { return }
            if let e = self.failed {
                completion(.failure(e)); return
            }
            self.pending.append(completion)
            let data = HTTPCodec.buildRequest(method, path, headers: headers, body: body)
            self.conn.send(content: data, completion: .contentProcessed { err in
                if let err = err { self.fail(err) }
            })
        }
    }

    public func cancel() { conn.cancel() }

    private func receiveLoop() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 1 << 17) { [weak self] data, _, isDone, err in
            guard let self = self else { return }
            if let err = err { self.fail(err); return }
            if let d = data, !d.isEmpty {
                self.buf.append(d)
                while let resp = HTTPCodec.parseResponse(&self.buf) {
                    guard !self.pending.isEmpty else { continue }
                    let cb = self.pending.removeFirst()
                    cb(.success(resp))
                }
            }
            if isDone {
                self.fail(XHLError.io("peer closed"))
                return
            }
            self.receiveLoop()
        }
    }

    private func fail(_ e: Error) {
        queue.async { [weak self] in
            guard let self = self, self.failed == nil else { return }
            self.failed = e
            let p = self.pending; self.pending = []
            for cb in p { cb(.failure(e)) }
            self.onClosed?(e)
        }
    }
}
