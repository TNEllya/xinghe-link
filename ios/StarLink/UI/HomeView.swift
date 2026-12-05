//
//  HomeView.swift
//  StarLink —— 极简界面（SwiftUI 1，全部 API 均为 iOS 13 可用）
//
//  刻意不用 ProgressView / LazyVStack / @main 等 iOS 14+ API，
//  这样 deployment target = 13.0 时不会再冒出可用性报错。
//

import SwiftUI

struct HomeView: View {
    @EnvironmentObject private var svc: XHLShareService

    @State private var pickingFor: XHLPeerRecord?
    @State private var showPicker = false
    @State private var showScanner = false
    @State private var showLogs = false
    @State private var manualIP = ""
    @State private var showManual = false

    var body: some View {
        NavigationView {
            List {
                Section(header: Text("链路")) {
                    HStack {
                        Circle().fill(svc.peers.isEmpty ? Color.orange : Color.green)
                            .frame(width: 9, height: 9)
                        Text(svc.status).font(.footnote)
                        Spacer()
                        Button("刷新") { svc.rescan() }.font(.footnote)
                    }
                    Button(action: { showScanner = true }) {
                        HStack(spacing: 6) {
                            Image(systemName: "qrcode.viewfinder")
                            Text("扫鸿蒙端二维码（自动加入热点）")
                        }
                    }
                    Button(action: { showManual = true }) {
                        HStack(spacing: 6) {
                            Image(systemName: "keyboard")
                            Text("手动输入对端地址")
                        }
                    }
                }

                Section(header: Text("附近设备 · \(svc.peers.count)")) {
                    if svc.peers.isEmpty {
                        Text("未发现。确认鸿蒙端已打开「星河互联」，且与本机在同一热点/Wi-Fi。")
                            .font(.footnote).foregroundColor(.secondary)
                    }
                    // 用下标 ForEach（Range<Int> 重载），避免 SwiftUI 把集合误判成 Binding 版本
                    ForEach(0..<svc.peers.count, id: \.self) { i in
                        makePeerRow(svc.peers[i])
                    }
                }

                if svc.progress > 0 && svc.progress < 1 {
                    Section(header: Text("传输中")) {
                        ProgressBar(value: svc.progress)
                        Text(String(format: "%.0f%%", svc.progress * 100))
                            .font(.caption).foregroundColor(.secondary)
                    }
                }

                Section(header: Text("已接收 · \(svc.received.count)")) {
                    ForEach(svc.received, id: \.absoluteString) { u in
                        Text(u.lastPathComponent).font(.footnote)
                    }
                }

                Section(header: Text("我的身份")) {
                    Text("设备名 \(svc.identity.name)").font(.footnote)
                    Text("ID \(svc.identity.devID)").font(.caption).foregroundColor(.secondary)
                    Text("指纹 \(svc.identity.fingerprint)").font(.caption).foregroundColor(.secondary)
                    Button(showLogs ? "收起日志" : "查看日志") { showLogs.toggle() }
                }

                if showLogs {
                    Section(header: Text("日志")) {
                        ForEach(0..<svc.logs.count, id: \.self) { i in
                            Text(svc.logs[i]).font(.system(size: 11, design: .monospaced))
                        }
                    }
                }
            }
            .listStyle(GroupedListStyle())
            .navigationBarTitle("星河互联 · iOS 13", displayMode: .inline)
            .sheet(isPresented: $showPicker) {
                DocPicker { urls in
                    showPicker = false
                    if let p = pickingFor, let u = urls.first { svc.send([u], to: p) }
                    pickingFor = nil
                }
            }
            .sheet(isPresented: $showScanner) {
                QRScanView { code in
                    showScanner = false
                    if let t = XHLJoinTicket.parse(code) {
                        XHLHotspot.join(ssid: t.ssid, passphrase: t.passphrase) { _ in
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { svc.rescan() }
                        }
                    }
                }
            }
            .sheet(isPresented: $showManual) {
                ManualEntryView(text: $manualIP) { connectManual() }
            }
        }
        .navigationViewStyle(StackNavigationViewStyle())
    }

    private func makePeerRow(_ p: XHLPeerRecord) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(p.name).font(.body)
                Text("\(p.plat) · \(p.ip):\(p.port)")
                    .font(.caption).foregroundColor(.secondary)
                Text("指纹 \(p.fp)").font(.caption2).foregroundColor(.secondary)
            }
            Spacer()
            Button("发送") {
                self.pickingFor = p
                self.showPicker = true
            }
            .buttonStyle(BorderlessButtonStyle())
        }
    }

    private func connectManual() {
        let p = manualIP.split(separator: ":")
        guard let host = p.first else { return }
        let port = p.count > 1 ? UInt16(p[1]) ?? 47821 : 47821
        svc.peers.append(XHLPeerRecord(devID: "manual-\(host)", name: String(host), plat: "manual",
                                       port: port, fp: "", ip: String(host), caps: ["file"]))
        svc.logs.insert("手动添加 \(host):\(port)", at: 0)
    }
}

// MARK: - 手动输入对端（用 sheet 而不是 Alert.textField，后者是 iOS 15 API）

struct ManualEntryView: View {
    @Binding var text: String
    let onConnect: () -> Void
    @Environment(\.presentationMode) private var presentation

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("对端地址")) {
                    TextField("192.168.43.1:47821", text: $text)
                        .keyboardType(.numbersAndPunctuation)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                }
                Section(footer: Text("鸿蒙端「星河互联」页面会显示它的 IP 与端口。热点场景通常是 192.168.43.1。")) {
                    Button("连接") {
                        onConnect()
                        presentation.wrappedValue.dismiss()
                    }
                }
            }
            .navigationBarTitle("手动连接", displayMode: .inline)
            .navigationBarItems(trailing: Button("取消") { presentation.wrappedValue.dismiss() })
        }
        .navigationViewStyle(StackNavigationViewStyle())
    }
}

// MARK: - 进度条（不依赖 ProgressView）

struct ProgressBar: View {
    let value: Double
    var body: some View {
        GeometryReader { g in
            ZStack(alignment: .leading) {
                Capsule().fill(Color.secondary.opacity(0.2))
                Capsule().fill(Color.accentColor)
                    .frame(width: max(0, min(1, value)) * g.size.width)
            }
        }
        .frame(height: 8)
    }
}

// MARK: - 文件选择（UIDocumentPicker，iOS 13 API）

struct DocPicker: UIViewControllerRepresentable {
    let onPick: ([URL]) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let vc = UIDocumentPickerViewController(documentTypes: ["public.data"], in: .import)
        vc.allowsMultipleSelection = false
        vc.delegate = context.coordinator
        return vc
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(onPick) }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let onPick: ([URL]) -> Void
        init(_ onPick: @escaping ([URL]) -> Void) { self.onPick = onPick }

        func documentPicker(_ controller: UIDocumentPickerViewController,
                           didPickDocumentsAt urls: [URL]) {
            onPick(urls)
        }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onPick([])
        }
    }
}

// MARK: - 扫码（AVCaptureMetadataOutput）

struct QRScanView: UIViewControllerRepresentable {
    let onCode: (String) -> Void

    func makeUIViewController(context: Context) -> XHLQRScanController {
        let vc = XHLQRScanController()
        vc.onCode = onCode
        return vc
    }

    func updateUIViewController(_ uiViewController: XHLQRScanController, context: Context) {}
}
