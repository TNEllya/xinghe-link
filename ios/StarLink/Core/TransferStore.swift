//
//  TransferStore.swift
//  StarLink —— 接收侧落盘（位图 + 预分配 + 原子改名）
//
//  设计要点：
//   1) 传输目录用 **tid** 而不是 session id。tid = sha256(发起方设备 id + 文件清单)[:16]，
//      所以断网重连（新 session）后位图仍在，天然续传。这是与 refimpl 对齐的关键点。
//   2) part 文件按 size 预分配 + 按 1 MiB 对齐 pwrite，iOS 上是稀疏文件，不占额外空间。
//   3) 位图一个字节一片，落盘原子替换（tmp + rename），强杀也不会写坏。
//

import Foundation

public struct XHLItem: Equatable {
    public let idx: Int
    public let name: String
    public let size: Int
    public let chunk: Int
    public let chunks: Int
    public let sha256: String
}

public final class XHLTransferStore {
    public let root: URL
    public let inbox: URL
    private let lock = NSLock()

    public init() {
        let fm = FileManager.default
        let base = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("XHL", isDirectory: true)
        root = base.appendingPathComponent("recv", isDirectory: true)
        inbox = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Received", isDirectory: true)
        try? fm.createDirectory(at: root, withIntermediateDirectories: true)
        try? fm.createDirectory(at: inbox, withIntermediateDirectories: true)
        // 文件共享：让"文件"App 能看到 Received
        try? fm.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                              ofItemAtPath: root.path)
    }

    // MARK: 目录
    func dir(_ tid: String) -> URL {
        let d = root.appendingPathComponent(tid, isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    func partURL(_ tid: String, _ idx: Int) -> URL { dir(tid).appendingPathComponent("\(idx).part") }
    func bitmapURL(_ tid: String, _ idx: Int) -> URL { dir(tid).appendingPathComponent("\(idx).bitmap") }
    func metaURL(_ tid: String) -> URL { dir(tid).appendingPathComponent("meta.json") }

    // MARK: 元数据
    public func loadMeta(_ tid: String) -> (from: String, fromName: String, items: [XHLItem])? {
        lock.lock(); defer { lock.unlock() }
        guard let d = try? Data(contentsOf: metaURL(tid)), let j = JSONValue.parse(d) else { return nil }
        let items = (j["items"]?.arrayValue ?? []).compactMap { e -> XHLItem? in
            guard let idx = e["idx"]?.intValue, let n = e["name"]?.stringValue,
                  let sz = e["size"]?.intValue, let ch = e["chunk"]?.intValue else { return nil }
            return XHLItem(idx: idx, name: n, size: sz, chunk: ch,
                           chunks: e["chunks"]?.intValue ?? 1,
                           sha256: e["sha256"]?.stringValue ?? "")
        }
        return (j["from"]?.stringValue ?? "", j["from_name"]?.stringValue ?? "", items)
    }

    public func saveMeta(_ tid: String, from: String, fromName: String, items: [XHLItem]) {
        lock.lock(); defer { lock.unlock() }
        let j = JSONValue.o([
            "from": .s(from), "from_name": .s(fromName),
            "ts": .i(Int(Date().timeIntervalSince1970)),
            "items": .a(items.map { it in
                .o(["idx": .i(it.idx), "name": .s(it.name), "size": .i(it.size),
                    "chunk": .i(it.chunk), "chunks": .i(it.chunks), "sha256": .s(it.sha256)])
            }),
        ])
        try? j.canonical.write(to: metaURL(tid), options: .atomic)
    }

    // MARK: 位图
    public func bitmap(_ tid: String, _ idx: Int, chunks: Int) -> [UInt8] {
        lock.lock(); defer { lock.unlock() }
        if let d = try? Data(contentsOf: bitmapURL(tid, idx)), d.count >= chunks {
            return Array(d.prefix(chunks))
        }
        return [UInt8](repeating: 0, count: chunks)
    }

    func saveBitmap(_ tid: String, _ idx: Int, _ bm: [UInt8]) {
        let tmp = bitmapURL(tid, idx).appendingPathExtension("tmp")
        try? Data(bm).write(to: tmp, options: .atomic)
        try? FileManager.default.removeItem(at: bitmapURL(tid, idx))
        try? FileManager.default.moveItem(at: tmp, to: bitmapURL(tid, idx))
    }

    // MARK: 分片写盘
    /// 返回 (已完成片数, 总片数)
    @discardableResult
    public func write(chunk data: Data, tid: String, item: XHLItem, offset: Int) throws -> Int {
        precondition(offset % item.chunk == 0, "chunk 必须 1 MiB 对齐")
        lock.lock(); defer { lock.unlock() }

        let part = partURL(tid, item.idx)
        if !FileManager.default.fileExists(atPath: part.path) {
            FileManager.default.createFile(atPath: part.path, contents: nil)
            let h = try FileHandle(forWritingTo: part)
            try h.truncate(atOffset: UInt64(item.size))
            try h.close()
        }
        let h = try FileHandle(forWritingTo: part)
        try h.seek(toOffset: UInt64(offset))
        h.write(data)
        try h.synchronize()
        try h.close()

        var bm = bitmap(tid, item.idx, chunks: item.chunks)
        let n = offset / item.chunk
        if n < bm.count { bm[n] = 1 }
        saveBitmap(tid, item.idx, bm)
        return bm.reduce(0) { $0 + Int($1) }
    }

    /// 校验并搬到 inbox；同名自动加 (1)(2)
    public func finalize(tid: String, item: XHLItem) -> (ok: Bool, path: URL?, sha: String, err: String) {
        let bm = bitmap(tid, item.idx, chunks: item.chunks)
        guard bm.reduce(0, { $0 + Int($1) }) == item.chunks else {
            return (false, nil, "", "incomplete")
        }
        let part = partURL(tid, item.idx)
        let sha = (try? Data.sha256(ofFile: part)) ?? ""
        guard item.sha256.isEmpty || sha == item.sha256 else {
            return (false, nil, sha, "hash mismatch")
        }
        let dst = uniqueURL(in: inbox, name: item.name)
        do {
            try FileManager.default.moveItem(at: part, to: dst)
            try? FileManager.default.removeItem(at: bitmapURL(tid, item.idx))
            return (true, dst, sha, "")
        } catch {
            return (false, nil, sha, "move: \(error.localizedDescription)")
        }
    }

    private func uniqueURL(in dir: URL, name: String) -> URL {
        let base = (name as NSString).deletingPathExtension
        let ext = (name as NSString).pathExtension
        var cand = dir.appendingPathComponent(name)
        var i = 1
        while FileManager.default.fileExists(atPath: cand.path) {
            cand = dir.appendingPathComponent(ext.isEmpty ? "\(base) (\(i))" : "\(base) (\(i)).\(ext)")
            i += 1
        }
        return cand
    }

    public func progress() -> [String] {
        (try? FileManager.default.contentsOfDirectory(atPath: root.path))?.filter {
            !$0.hasSuffix(".tmp")
        } ?? []
    }
}
