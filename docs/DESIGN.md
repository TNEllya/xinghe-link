# 设计说明：iOS 13 ⇄ HarmonyOS 的"星河互联"

> 一句话：**iOS 说不了华为分享，但说得动"我自己的华为分享"。**
> 本仓库给出一个两端可编译、协议有可执行规范、离线性与体验都对标华为分享的实现，
> 并明确标出与真·华为分享互通的那一道边界在哪里、怎么绕。

---

## 1. 总体结构

```
┌──────────────────────────── iPhone (iOS 13+) ────────────────────────────┐
│ UI (SwiftUI 1, UIHostingController)                                      │
│   └─ XHLShareService (ObservableObject: peers / progress / logs)          │
│        ├─ XHLBeacon      UDP 47820  广播探针 / 被动应答                    │
│        ├─ NWBrowser      _xhl._tcp  辅助发现                              │
│        ├─ XHLServer      TCP 47821  HTTP/1.1 + 路由 + 位图落盘             │
│        ├─ XHLSender      握手 → offer → PUT×N → finalize                 │
│        └─ XHLCrypto      CryptoKit: X25519 / Ed25519 / HKDF / AES-GCM    │
│ 支撑：Keychain 存密钥 · NEHotspotConfiguration 加入热点 · BGProcessingTask │
└──────────────────────────────────────────────────────────────────────────┘
                                   ▲
                    同一个 Wi-Fi / 鸿蒙个人热点（无互联网）
                                   ▼
┌──────────────────────────── HarmonyOS (API 12+) ─────────────────────────┐
│ Index.ets (ArkUI)                                                        │
│   └─ XhlApp (进程内单例：日志 / 对端 / 已接收)                             │
│        ├─ XhlDiscovery  UDP 47820 + mdns.addLocalService(_xhl._tcp)       │
│        ├─ XhlServer     @ohos.net.socket TCP 47821 + 手写 HTTP 解析        │
│        ├─ XhlStore      @ohos.file.fs 位图/预分配/finalize               │
│        └─ XhlCrypto     纯 ArkTS X25519 + cryptoFramework(SHA/HKDF/GCM)   │
│ 支撑：backgroundTaskManager DATA_TRANSFER 持续任务                        │
└──────────────────────────────────────────────────────────────────────────┘
```

Python 参考实现（`refimpl/`）是这套协议的"第三个端"，用来在**没有手机**的情况下把
协议跑通、回归、并给两端当对照实现。

## 2. 关键设计决策

### 2.1 链路：为什么是"鸿蒙开热点，iOS 加入"

| 方案 | 结论 |
|---|---|
| Wi-Fi Direct / P2P | iOS 无 API，直接排除 |
| iPhone 开热点 | App 无法编程开启热点，排除 |
| 同一路由器 | 可用，但"离线"要求下用户未必有路由器 |
| **鸿蒙开个人热点，iOS 用 `NEHotspotConfiguration` 加入** | ✅ 一条指令加进去，192.168.43.0/24，零流量 |
| 蓝牙 | 带宽太低（BLE ~100 KB/s 量级），只适合配对，不适合传文件 |

结论：热点是唯一的"无路由器、无互联网、iOS 可编程加入"的链路。二维码（`xhl://join?...`）
把 SSID + 密码 + 对端 IP/端口 打包，扫码即可自动加入并直连。

### 2.2 发现：双通道 + 探针/应答

鸿蒙侧 `mdns.addLocalService` 在部分机型/路由器（开了 IGMP snooping 或 AP 隔离）上
不跨设备可见，所以不能只靠 Bonjour。做法：

1. **主动探针**（主）：客户端向全 1 广播 + 各网段定向广播 + 本机各发一包，监听着**单播**回。
   只发广播、只收单播 → 不需要 `multicast` entitlement（那是要向 Apple 申请的）。
2. **mDNS**（辅）：双方都发布 `_xhl._tcp`，浏览器端只用来"知道有人"，IP 仍从广播应答取。
3. **手动/扫码**（兜底）：`192.168.43.1:47821` 直接连。

### 2.3 传输：HTTP/1.1 而不是自定义二进制

- 两端都要手写，HTTP 有 `Content-Length` + keep-alive 就够，调试时 `curl` 能直接打
  （先 `POST /xhl/v1/handshake` 拿到 sid，再发加密帧）。
- 避免 QUIC/HTTP2 的复杂度；1 MiB 分片 + 位图已经完全够用。
- 不用 `URLSession`：会走 ATS、会重试、不能绑 Wi-Fi 接口。用 `NWConnection` +
  `requiredInterfaceType = .wifi`，既避开 ATS 又保证不偷跑蜂窝流量。

### 2.4 续传：内容寻址 tid

`tid = sha256(发起方 devId + 文件清单)[:16]`。位图与 `.part` 按 `tid` 存。
于是"断网 → 换 IP → 重连（新 sid）"后仍能接着传；这是把"会话"与"传输"解耦的结果。
（第一版按 sid 存是错的，自测 T3 直接暴露了这一点。）

### 2.5 安全模型

| 威胁 | 对策 |
|---|---|
| 同网段被动嗅探 | AES-256-GCM 全链路加密（含 offer/文件名） |
| 中间人 | X25519 双静态+双临时（`DH(c,s)||DH(e,s)` 组合），Ed25519 签名绑定身份，6 位 SAS 人工核对 |
| 重放 | 每次握手新 sid、新 salt、新临时密钥；GCM 认证失败即丢 |
| 伪造设备 | 指纹 `fp` 可在 UI 上核对；扫码配对时二维码里带 `fp` |
| 路径穿越 | 接收端只接受 `offer` 里的 `name`，落盘前做 basename + 同名加 `(1)`，不拼路径 |
| 空间耗尽 | offer 前检查可用空间（鸿蒙侧 `statfs`，iOS 侧 `volumeAvailableCapacityForImportantUsage`） |

**不做**的：前向保密只在会话内（长期静态密钥参与 DH，故长期密钥泄露可解历史流量）。
需要更强可换成"纯临时 ECDH + 长期密钥只做签名"，代价是每次都要重新配对。

## 3. iOS 13 侧工程要点

- **入口**：`@UIApplicationMain` + `SceneDelegate` + `UIHostingController`。
  不能用 `@main App`（iOS 14）与 `ProgressView`/`Label`/`Lazy*`（iOS 14）。
- **无本地网络弹窗**：iOS 13 不弹权限框；iOS 14+ 会弹，`NSLocalNetworkUsageDescription`
  已写好。`NSBonjourServices` 也必须登记 `_xhl._tcp`，否则 14+ 上 Bonjour 静默失败。
- **广播**：BSD socket + `SO_BROADCAST` + `DispatchSourceRead`。`NWConnection` 发广播
  在部分系统版本上会被拒（未绑定接口），BSD 更稳。
- **密钥**：Keychain（`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`），不落 `UserDefaults`。
- **后台**：`UIBackgroundModes=processing` + `BGTaskScheduler`（标识已登记）；
  传输期间用 `beginBackgroundTask` 争取时间。iOS 不保证无限期，因此**必须**依赖位图续传。
- **ATS**：因为用原始 TCP，ATS 不生效；`NSAllowsLocalNetworking` 只是给将来用
  `URLSession` 兜底留的口子。
- **内存**：一次只持有一片（1 MiB）；上传用 `FileHandle.seek + readData(ofLength:)`，
  下载用 `truncate` 预分配 + `seek/write`，全程不整文件进内存。

## 4. HarmonyOS 侧工程要点

- **X25519 自己写**（RFC 7748 纯 BigInt）：不同机型/API 版本对 `X25519_256` 的支持不一致，
  纯函数 40 行就能稳定；SHA/HKDF/AES-GCM 用 `cryptoFramework`（有硬件加速）。
- **Ed25519 需要 DER 包装**：`cryptoFramework` 要 PKCS#8/SPKI，而我们只有 32 B 裸密钥，
  所以内置了固定前缀（PKCS#8 `30 2e …04 20`、SPKI `30 2a …03 21 00`）。
  若某版本仍不支持 Ed25519，按 `docs/PROTOCOL.md` §7 的 `salg` 降级（两端同步）。
- **HTTP 手写**：`socket.constructTCPSocketServerInstance()` 只给字节流，自己找
  `\r\n\r\n`、按 `Content-Length` 取体；每条连接一条 Promise 链保证顺序。
- **后台**：`backgroundTaskManager.startBackgroundRunning(ctx, DATA_TRANSFER, wantAgent)`，
  同时 `module.json5` 申请 `KEEP_BACKGROUND_RUNNING`。
- **热点**：鸿蒙没有开放"开热点"的第三方 API，需要用户手动在设置里开个人热点；
  App 只负责在热点内被发现（并把 IP 显示出来）。

## 5. 代码地图

```
refimpl/            Python 参考实现（唯一权威，selftest 全绿）
  xhl.py            协议原语 / 加密 / 发现 / HTTP 客户端
  server.py         接收端全部端点
  client.py         发送端状态机
  selftest.py       T1–T6 协议一致性自测
ios/
  project.yml       XcodeGen（deploymentTarget 13.0）
  StarLink/Core/    JSONValue · XHLCrypto · Beacon · HTTP · TransferStore
                    XHLServer · ShareService · Hotspot
  StarLink/App/     AppDelegate + SceneDelegate + BackgroundKeeper
  StarLink/UI/      HomeView（SwiftUI 1）
  StarLink/Support/ Info.plist · StarLink.entitlements · LaunchScreen.storyboard
harmony/entry/src/main/
  ets/xhl/          XhlCrypto · XhlProto · XhlNode（身份/存储/服务/发现）
  ets/pages/        Index（ArkUI）
  ets/entryability/ EntryAbility（起服务 + 后台任务）
  module.json5      权限与 Ability 声明
tools/
  probe_huaweishare.py   真·华为分享取证（mDNS + 端口 + banner）
docs/
  FEASIBILITY.md    能力矩阵与互通边界
  PROTOCOL.md       线格式规范
  DESIGN.md         本文
```

## 6. 已知限制与下一步

1. **单向投屏**：iOS→鸿蒙可以用 ReplayKit Broadcast Upload 推 H.264 + XHL 视频帧通道
   （协议已留 `mirror` 能力位，未实现）；反向不可能。
2. **多人/多设备**：当前一发送方对一接收方；并发多接收只需把 `XHLSender` 的串行链
   改成 `maxConcurrent=2~4`（协议无需改）。
3. **剪贴板**：`clip` 能力位已留，端点是 `POST /xhl/v1/clip`（明文 4 KB 上限 + 加密）。
4. **真·华为分享互通**：见 `docs/FEASIBILITY.md` §4，先探测再决定桥接路线。
5. **性能**：单流 1 MiB 分片在环回 76–79 MiB/s；真机瓶颈是 Wi-Fi 与 iOS 后台调度，
   不是协议本身。
