//
//  Beacon.swift
//  StarLink —— UDP 广播发现（47820）
//
//  这是 iOS 端唯一"零权限"的发现通道，也是整个方案的关键取舍：
//    · mDNS(Bonjour) 只能发现同样发布 `_xhl._tcp` 的对端；鸿蒙侧 mDNS 在部分机型/
//      路由器上不广播到局域网，所以必须有第二通道。
//    · iOS 13 **没有**"本地网络"隐私弹窗（iOS 14 才有），因此广播/单播扫描不会被
//      系统拦截，也不需要 com.apple.developer.networking.multicast 这个需要向 Apple
//      申请的 entitlement —— 因为我们只"发广播 + 收单播"，不收组播。
//
//  Python 对应：refimpl/xhl.py 的 beacon_record / open_beacon_sock / discover
//

import Foundation

public struct XHLPeerRecord: Identifiable {
    public var id: String { devID }
    public let devID: String
    public let name: String
    public let plat: String
    public let port: UInt16
    public let fp: String
    public let ip: String
    public let caps: [String]

    public var json: JSONValue {
        .o(["v": .i(1), "t": .s("xhl"), "id": .s(devID), "name": .s(name),
            "pl": .s(plat), "caps": .a(caps.map { .s($0) }), "port": .i(Int(port)),
            "fp": .s(fp), "ts": .i(Int(Date().timeIntervalSince1970))])
    }

    static func parse(_ data: Data, ip: String) -> XHLPeerRecord? {
        guard let j = JSONValue.parse(data), j["t"]?.stringValue == "xhl",
              let id = j["id"]?.stringValue else { return nil }
        return XHLPeerRecord(
            devID: id,
            name: j["name"]?.stringValue ?? "?",
            plat: j["pl"]?.stringValue ?? "?",
            port: UInt16(j["port"]?.intValue ?? 47821),
            fp: j["fp"]?.stringValue ?? "",
            ip: ip,
            caps: j["caps"]?.arrayValue?.compactMap { $0.stringValue } ?? [])
    }
}

public final class XHLBeacon {
    public static let port: UInt16 = 47820

    private let queue = DispatchQueue(label: "xhl.beacon")
    private var fd: Int32 = -1
    private var src: DispatchSourceRead?
    private var recordProvider: (() -> Data)?
    private var onPeer: ((XHLPeerRecord, String) -> Void)?

    public init() {}

    deinit { stop() }

    // MARK: 被动应答（服务端）
    /// 绑定 47820，收到 probe 就单播回自己的记录，同时也接收别人的广播
    public func serve(record: @escaping () -> Data,
                      onPeer: @escaping (XHLPeerRecord, String) -> Void) {
        self.recordProvider = record
        self.onPeer = onPeer
        startSocket(bindPort: XHLBeacon.port) { [weak self] data, ip in
            guard let self = self, let j = JSONValue.parse(data) else { return }
            if j["t"]?.stringValue == "probe", let rec = self.recordProvider {
                self.sendReply(rec(), to: ip)
            } else if let r = XHLPeerRecord.parse(data, ip: ip) {
                self.onPeer?(r, ip)
            }
        }
    }

    // MARK: 主动探测（客户端）
    public func probe(timeout: TimeInterval = 1.5,
                      completion: @escaping ([XHLPeerRecord]) -> Void) {
        var found: [String: XHLPeerRecord] = [:]
        let lock = NSLock()
        let probe = JSONValue.o(["v": .i(1), "t": .s("probe")]).canonical

        startSocket(bindPort: 0) { data, ip in
            guard let r = XHLPeerRecord.parse(data, ip: ip) else { return }
            lock.lock(); found[r.devID] = r; lock.unlock()
        }
        // 广播到全 1 地址 + 每个网段的定向广播 + 本机（方便单机联调）
        var targets = ["255.255.255.255", "127.0.0.1"]
        targets.append(contentsOf: XHLBeacon.subnetBroadcasts())
        for t in Set(targets) { sendto(probe, host: t, port: XHLBeacon.port) }

        queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
            self?.stop()
            lock.lock(); let list = Array(found.values); lock.unlock()
            completion(list)
        }
    }

    public func stop() {
        src?.cancel(); src = nil
        if fd >= 0 { close(fd); fd = -1 }
    }

    // MARK: 底层
    private func startSocket(bindPort: UInt16, onData: @escaping (Data, String) -> Void) {
        stop()
        let s = socket(AF_INET, SOCK_DGRAM, 0)
        guard s >= 0 else { return }
        var one: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(s, SOL_SOCKET, SO_BROADCAST, &one, socklen_t(MemoryLayout<Int32>.size))
        #if os(iOS)
        setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, socklen_t(MemoryLayout<Int32>.size))
        #endif
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = bindPort.bigEndian
        addr.sin_addr.s_addr = INADDR_ANY
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard ok == 0 else { close(s); return }
        fd = s

        let source = DispatchSource.makeReadSource(fileDescriptor: s, queue: queue)
        source.setEventHandler { [weak self] in
            guard let self = self, self.fd >= 0 else { return }
            var buf = [UInt8](repeating: 0, count: 2048)
            var from = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(s, &buf, buf.count, 0, $0, &len)
                }
            }
            guard n > 0 else { return }
            onData(Data(buf.prefix(n)), XHLBeacon.ipString(from))
        }
        source.resume()
        src = source
    }

    private func sendto(_ payload: Data, host: String, port: UInt16) {
        guard fd >= 0 else { return }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        inet_pton(AF_INET, host, &addr.sin_addr)
        _ = payload.withUnsafeBytes { raw in
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.sendto(fd, raw.baseAddress, payload.count, 0, $0,
                           socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    private func sendReply(_ payload: Data, to ip: String) {
        sendto(payload, host: ip, port: XHLBeacon.port)
    }

    // MARK: 网段广播地址
    public static func subnetBroadcasts() -> [String] {
        var out: [String] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return out }
        defer { freeifaddrs(ifaddr) }
        var p = first
        while true {
            let ifa = p.pointee
            if let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                let flags = Int32(ifa.ifa_flags)
                if (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 {
                    var ip = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    var mask = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                        var a = sin.pointee.sin_addr
                        inet_ntop(AF_INET, &a, &ip, socklen_t(INET_ADDRSTRLEN))
                    }
                    if let m = ifa.ifa_netmask {
                        m.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                            var a = sin.pointee.sin_addr
                            inet_ntop(AF_INET, &a, &mask, socklen_t(INET_ADDRSTRLEN))
                        }
                    }
                    let ipS = String(cString: ip), maskS = String(cString: mask)
                    if let b = broadcastAddress(ip: ipS, mask: maskS) { out.append(b) }
                }
            }
            guard let next = ifa.ifa_next else { break }
            p = next
        }
        return out
    }

    static func ipString(_ sin: sockaddr_in) -> String {
        var a = sin.sin_addr
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &a, &buf, socklen_t(INET_ADDRSTRLEN))
        return String(cString: buf)
    }

    static func broadcastAddress(ip: String, mask: String) -> String? {
        func parts(_ s: String) -> [UInt32]? {
            let p = s.split(separator: ".").compactMap { UInt32($0) }
            return p.count == 4 ? p : nil
        }
        guard let a = parts(ip), let m = parts(mask) else { return nil }
        let b = zip(a, m).map { ($0 & $1) | (~$1 & 0xFF) }
        return b.map(String.init).joined(separator: ".")
    }
}
