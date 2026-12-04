//
//  Hotspot.swift
//  StarLink —— 免网络链路：加入华为手机热点 + 扫码票
//
//  iOS 不允许 App 自己开热点、也不允许 Wi-Fi Direct/P2P，这是硬限制。
//  唯一"完全离线且无需路由器"的链路是：华为/鸿蒙手机开「个人热点」→ iOS 用
//  NEHotspotConfiguration 自动加入（192.168.43.0/24），此后两端是纯二层局域网，
//  不产生任何蜂窝流量、也不需要互联网。
//
//  需要在 App ID 上勾选 Hotspot Configuration 能力（见 entitlements）。
//

import AVFoundation
import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation
import Network
import NetworkExtension
import SystemConfiguration.CaptiveNetwork
import UIKit

public enum XHLHotspot {
    /// 自动加入热点（iOS 11+）。joinOnce=false 表示长期保留该网络配置。
    public static func join(ssid: String, passphrase: String,
                            completion: @escaping (Result<Void, Error>) -> Void) {
        let cfg = NEHotspotConfiguration(ssid: ssid, passphrase: passphrase, isWEP: false)
        cfg.joinOnce = false
        NEHotspotConfigurationManager.shared.apply(cfg) { error in
            if let e = error as NSError? {
                if e.domain == NEHotspotConfigurationErrorDomain,
                   e.code == NEHotspotConfigurationError.alreadyAssociated.rawValue {
                    completion(.success(()))     // 已在该热点上，视为成功
                    return
                }
                completion(.failure(e))
                return
            }
            completion(.success(()))
        }
    }

    public static func forget(ssid: String) {
        NEHotspotConfigurationManager.shared.removeConfiguration(forSSID: ssid)
    }

    /// 当前 SSID：iOS 13 需要 Access WiFi Information 能力 + 定位授权；
    /// 拿不到不算失败，直接返回 nil 由 UI 提示用户手动确认。
    public static func currentSSID() -> String? {
        guard let ifs = CNCopySupportedInterfaces() as? [String] else { return nil }
        for i in ifs {
            if let info = CNCopyCurrentNetworkInfo(i as CFString) as? [String: Any],
               let ssid = info[kCNNetworkInfoKeySSID as String] as? String {
                return ssid
            }
        }
        return nil
    }

    /// iOS 13 的蜂窝/Wi-Fi 接口是否真的在 Wi-Fi 上（NWPathMonitor）
    public static func isOnWiFi(completion: @escaping (Bool) -> Void) {
        let m = NWPathMonitor(requiredInterfaceType: .wifi)
        m.pathUpdateHandler = { p in
            completion(p.status == .satisfied)
            m.cancel()
        }
        m.start(queue: DispatchQueue(label: "xhl.path"))
    }
}

// MARK: - 扫码票（把热点名/密码/对端地址编进一个二维码，扫一下就直连）

public struct XHLJoinTicket {
    public let ssid: String
    public let passphrase: String
    public let ip: String
    public let port: UInt16
    public let devID: String

    public init(ssid: String, passphrase: String, ip: String, port: UInt16, devID: String) {
        self.ssid = ssid; self.passphrase = passphrase
        self.ip = ip; self.port = port; self.devID = devID
    }

    /// xhl://join?ssid=..&pw=..&ip=..&port=..&id=..
    public var url: String {
        var c = URLComponents()
        c.scheme = "xhl"
        c.host = "join"
        c.queryItems = [
            URLQueryItem(name: "ssid", value: ssid),
            URLQueryItem(name: "pw", value: passphrase),
            URLQueryItem(name: "ip", value: ip),
            URLQueryItem(name: "port", value: String(port)),
            URLQueryItem(name: "id", value: devID),
        ]
        return c.string ?? ""
    }

    public static func parse(_ s: String) -> XHLJoinTicket? {
        guard let c = URLComponents(string: s), c.scheme == "xhl",
              let items = c.queryItems else { return nil }
        func v(_ k: String) -> String? { items.first(where: { $0.name == k })?.value }
        guard let ssid = v("ssid"), let ip = v("ip") else { return nil }
        return XHLJoinTicket(ssid: ssid, passphrase: v("pw") ?? "",
                             ip: ip, port: UInt16(v("port") ?? "47821") ?? 47821,
                             devID: v("id") ?? "")
    }
}

public enum XHLQRCode {
    public static func image(for text: String, scale: CGFloat = 10) -> UIImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(text.utf8)
        f.correctionLevel = "M"
        guard let out = f.outputImage else { return nil }
        let scaled = out.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let ctx = CIContext()
        guard let cg = ctx.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

// MARK: - 扫码控制器

public final class XHLQRScanController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    public var onCode: ((String) -> Void)?

    private let session = AVCaptureSession()
    private let preview = AVCaptureVideoPreviewLayer()
    private let hint = UILabel()

    public override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.addSublayer(preview)

        hint.text = "对准鸿蒙端“星河互联”二维码"
        hint.textColor = .white
        hint.font = .systemFont(ofSize: 15)
        hint.textAlignment = .center
        hint.frame = CGRect(x: 20, y: view.bounds.height - 90,
                            width: view.bounds.width - 40, height: 40)
        view.addSubview(hint)

        let close = UIButton(type: .system)
        close.setTitle("关闭", for: .normal)
        close.tintColor = .white
        close.frame = CGRect(x: view.bounds.width - 90, y: 48, width: 70, height: 36)
        close.addTarget(self, action: #selector(dismissSelf), for: .touchUpInside)
        view.addSubview(close)

        session.sessionPreset = .high
        guard let dev = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: dev),
              session.canAddInput(input) else { return }
        session.addInput(input)

        let out = AVCaptureMetadataOutput()
        guard session.canAddOutput(out) else { return }
        session.addOutput(out)
        out.setMetadataObjectsDelegate(self, queue: .main)
        out.metadataObjectTypes = [.qr]
        preview.session = session
        DispatchQueue.global(qos: .userInitiated).async { self.session.startRunning() }
    }

    public override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview.frame = view.bounds
    }

    @objc private func dismissSelf() {
        session.stopRunning()
        dismiss(animated: true)
    }

    public func metadataOutput(_ output: AVCaptureMetadataOutput,
                               didOutput metadataObjects: [AVMetadataObject],
                               from connection: AVCaptureConnection) {
        guard let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              let s = obj.stringValue else { return }
        session.stopRunning()
        dismiss(animated: true) { [weak self] in self?.onCode?(s) }
    }
}
