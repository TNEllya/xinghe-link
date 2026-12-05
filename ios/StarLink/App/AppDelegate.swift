//
//  AppDelegate.swift
//  StarLink —— 入口（iOS 13 部署目标：不用 @main App 协议，走 SceneDelegate）
//

import BackgroundTasks
import SwiftUI
import UIKit

@UIApplicationMain
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        BackgroundKeeper.register()
        return true
    }

    func application(_ application: UIApplication,
                     configurationForConnecting connectingSceneSession: UISceneSession,
                     options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let cfg = UISceneConfiguration(name: "Default", sessionRole: connectingSceneSession.role)
        cfg.delegateClass = SceneDelegate.self
        return cfg
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private let service = XHLShareService.shared

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession,
               options connectionOptions: UIScene.ConnectionOptions) {
        guard let ws = scene as? UIWindowScene else { return }
        let host = UIHostingController(rootView: HomeView().environmentObject(service))
        let w = UIWindow(windowScene: ws)
        w.rootViewController = host
        w.makeKeyAndVisible()
        window = w
        service.start()

        // 扫二维码冷启动进来的（xhl://join?...）
        if let url = connectionOptions.urlContexts.first?.url {
            handle(url)
        }
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        if let url = URLContexts.first?.url { handle(url) }
    }

    private func handle(_ url: URL) {
        guard let t = XHLJoinTicket.parse(url.absoluteString) else { return }
        XHLHotspot.join(ssid: t.ssid, passphrase: t.passphrase) { _ in
            // 加入热点后 DNS/ARP 需要一点时间，稍后再探测
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { self.service.rescan() }
        }
    }
}

// MARK: - 后台续传

enum BackgroundKeeper {
    static let processingID = "com.xhl.starlink.transfer"

    static func register() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: processingID, using: nil) { task in
            // 收到后台执行窗口：重扫一次，把未完成的 tid 续上（服务端位图会告诉我们缺哪片）
            XHLShareService.shared.rescan()
            schedule()
            task.setTaskCompleted(success: true)
        }
    }

    static func schedule() {
        let req = BGProcessingTaskRequest(identifier: processingID)
        req.requiresNetworkConnectivity = false     // 本地链路，不需要互联网
        req.requiresExternalPower = false
        try? BGTaskScheduler.shared.submit(req)
    }
}
