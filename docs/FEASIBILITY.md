# 可行性：iOS 13 到底能不能"用上华为分享"

先给结论，再给依据。

| 目标 | 可行性 | 说明 |
|---|---|---|
| **A. 不联网、iPhone ⇄ 鸿蒙手机互传文件/文字**（本仓库实现） | ✅ 完全可行 | 自研 XHL/1 协议，两端各装一个 App；链路走鸿蒙个人热点或同一路由器，全程无互联网 |
| **B. iPhone 作为客户端接入"华为分享"现有会话**（真·协议互通） | ❌ 纯 iOS 不可能 | 缺少 Wi-Fi Direct / P2P 组网 API 与 802.11 管理帧收发能力，见下 |
| **C. 用桥接器让 iPhone 间接用上华为分享** | ⚠️ 可行但需要一台"中间人" | 鸿蒙/Android 侧装桥接 App，或对已 root 设备做协议转发；iPhone 只说 XHL/1 |
| **D. 浏览器/HTTP 收件口兜底** | ✅ 部分机型可行 | 只传文件、无发现、无配对，体验远不如 A |

---

## 1. 华为分享在协议层是什么

鸿蒙/EMUI 的「华为分享」不是"局域网上跑个 HTTP"，它是四层叠起来的：

```
应用层   文件/剪贴板/多屏协同 载荷（私有 TLV + 设备证书链）
会话层   HiShare 私有握手（设备证书、能力协商、加密传输）
传输层   TCP（私有端口）或厂商自定义可靠传输
链路层   Wi-Fi Direct(P2P)：GO Negotiation + WPA2-PSK + 802.11 厂商私有 action frame
```

它的**发现**阶段依赖 Wi-Fi Direct 的 vendor-specific action frame（Probe Request /
Probe Response 里塞华为私有 IE）。这一步是所有后续步骤的前提。

## 2. iOS 13 的能力边界（这是硬约束，不是策略问题）

| 能力 | iOS 13 | 影响 |
|---|---|---|
| Wi-Fi Direct / P2P（创建或加入 P2P Group） | ❌ 无公开 API（MultipeerConnectivity 是 AWDL，只能连 Apple 设备） | 无法加入华为分享的 P2P 组 |
| 发送/接收 802.11 管理帧、原始帧注入、monitor 模式 | ❌ 无（需私有 entitlement，公开 App 拿不到） | 无法参与厂商私有发现流程 |
| 读取 P2P GO 的 WPA2 密钥 | ❌ | 即使知道 SSID 也连不上该组 |
| 创建 Wi-Fi 热点（SoftAP） | ❌（Personal Hotspot 只能用户手动开，App 不能编程开启） | iOS 不能当"热点提供方"，只能当加入方 |
| 加入指定 Wi-Fi（SSID+密码） | ✅ `NEHotspotConfiguration`（iOS 11+，需 entitlement） | **这是本方案能离线跑起来的关键** |
| TCP/UDP 监听与连接（局域网） | ✅ BSD socket / Network.framework | 承载自研协议 |
| Bonjour 发布与浏览 | ✅ `NWListener.service` / `NWBrowser` | 发现通道之一 |
| UDP 广播发送（`SO_BROADCAST`） | ✅ | 发现通道之二（比 mDNS 可靠） |
| 收组播 | ⚠️ 需 `com.apple.developer.networking.multicast`（需向 Apple 申请） | 因此本方案**只发广播、收单播**，绕开该 entitlement |
| 读取当前 SSID | ⚠️ 需 `wifi-info` entitlement + 定位授权 | 仅作展示，失败不影响传输 |
| CryptoKit（X25519/Ed25519/HKDF/AES-GCM） | ✅ iOS 13.0 起 | 决定了本项目的**最低版本就是 iOS 13** |
| 后台长时间传输 | ⚠️ `beginBackgroundTask` + `BGProcessingTask`（iOS 13+） | 息屏后可继续，但不保证无限期 |
| 屏幕采集推流 | ✅ ReplayKit Broadcast Upload Extension（iOS 12+） | 可做单向"投屏给鸿蒙看"，反向不行 |

结论：**B 路径被物理封死**。任何声称"iOS 装个 App 就能用华为分享"的方案，要么在讲
"华为分享"的某个 HTTP 兜底口，要么根本不是华为分享协议。

## 3. 为什么偏偏选 iOS 13

1. **CryptoKit 从 iOS 13 才有**，X25519+Ed25519+HKDF+AES-GCM 一套齐活，零第三方依赖。
2. **iOS 13 没有"本地网络"隐私弹窗**（iOS 14 引入）。这意味着 iOS 13 上扫描/连接局域网
   不会被系统拦一道，用户体验与实现都更简单；同一份代码在 iOS 14+ 会多一次授权弹窗。
3. iOS 13 仍是大量在用旧机器的实际系统版本，且越狱生态成熟（需要 B 路径的极端玩法时）。

## 4. 本仓库怎么解决"用上华为分享"这个诉求

把诉求拆成两件事，分别满足：

**（一）体验等价**：iPhone 与鸿蒙手机之间，不联网、秒发现、点一下传文件、断点续传、
传输加密、传完校验 —— 这些"华为分享给用户的感觉"全部实现（XHL/1，见 `docs/PROTOCOL.md`）。

**（二）协议互通**：给出可执行的桥接路线，而不是空谈：

```
[华为手机 华为分享]  ──私有协议──►  [桥接器]  ──XHL/1──►  [iPhone]
```

桥接器有两条实现路线：

- **路线 C1（推荐，无需 root）**：鸿蒙/Android 侧装本仓库的 Harmony 端 + 一个
  `HuaweiShareBridge` 模块。该模块在鸿蒙侧调用系统"分享到设备"的 Intent，
  由系统自己完成华为分享；XHL 只负责 iPhone ⇄ 鸿蒙的文件搬运。
  代价：中转一次（多占一份临时存储），但没有协议逆向成本。
- **路线 C2（需要取证）**：先跑 `tools/probe_huaweishare.py`，确认你那台设备在**普通
  局域网**上是否也暴露了华为分享的服务（mDNS 服务类型 / 固定端口 / HTTP 收件口）。
  有 → 针对该端点做最小实现；没有 → 只能走 C1。
  这也是为什么探测工具把 `_huawei-share/_huaweishare/_hwshare` 等服务类型和一批
  常见端口都列进去了：先量，再决定，不猜。

## 5. 明确做不到的事

- 不能在 iOS 上"打开华为分享开关"或"出现在华为手机的华为分享设备列表里"。
- 不能复用华为分享的配对/证书体系（那需要华为签发的设备证书）。
- 不能在没有鸿蒙/Android 端配合的情况下单向把文件"推"进华为分享会话。
- iOS 不能作为热点提供方，所以"iPhone 开热点让鸿蒙连"这条链路不存在；方向只能是
  鸿蒙开热点（或双方同连一个路由器）。

## 6. 验证清单（拿到真机后按顺序做）

1. 鸿蒙端跑起来 → 记下 `本机地址:47821`。
2. 鸿蒙开个人热点（或两台设备连同一路由器，且**关掉路由器的 AP 隔离**）。
3. iPhone 扫码/手动加入热点 → 打开 App → 看到对端出现在"附近设备"。
4. 传一个 ≥100 MB 的文件，中途关 Wi-Fi 再开 → 位图续传应当从断点继续。
5. 传完对比 sha256（App 日志会打印）。
6. 想试真·华为分享互通 → 跑 `python tools/probe_huaweishare.py --target <华为IP>`，
   把输出贴回来再决定走 C1 还是 C2。
