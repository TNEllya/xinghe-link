# 星河互联（XHL/1）— iOS 13 ⇄ HarmonyOS 免互联网互传

> 目标：在 **iOS 13** 上用上"华为分享"那种体验 —— 不联网、扫一下、点一下、传完校验。
> 结论先说：**iOS 无法加入华为分享的 Wi-Fi Direct 会话（物理限制）**，所以这里实现了
> 一套等价的跨端协议，并把"真·华为分享互通"的桥接路线和取证工具一起给出。
> 详见 [`docs/FEASIBILITY.md`](docs/FEASIBILITY.md)。

---

## 1. 它能做什么

- iPhone(iOS 13+) ⇄ 鸿蒙手机：**无互联网**传输任意文件，1 MiB 分片、断点续传、传输后 sha256 校验
- 链路：鸿蒙开个人热点 → iPhone 扫码自动加入（`NEHotspotConfiguration`）；或双方连同一路由器
- 发现：UDP 47820 广播探针（只发广播、收单播 → 不需要 Apple 的 multicast 申请）+ mDNS 辅助
- 安全：X25519 双 DH 协商 + Ed25519 身份签名 + 6 位 SAS 核对 + AES-256-GCM 全程加密
- 双向：谁发起都行（iPhone 可当服务端，鸿蒙反向推文件）

## 2. 目录

```
refimpl/   Python 参考实现（协议权威 + 自测，无需手机即可验证）
ios/       iOS 13 App（Swift 5 / CryptoKit / Network.framework / SwiftUI 1）
harmony/   鸿蒙 App（ArkTS / API 12+ / cryptoFramework / ArkUI）
tools/     probe_huaweishare.py —— 真·华为分享取证
docs/      FEASIBILITY（能力矩阵）· PROTOCOL（线格式）· DESIGN（设计）
```

## 3. 三分钟跑通协议（不用手机）

```bash
cd refimpl
python -m pip install cryptography          # 唯一依赖
python selftest.py                          # 见下方"自测输出"
```

单独跑一个接收端 + 发送端（同机即可）：

```bash
python server.py --name HarmonyPad --recv ./recv      # 终端 A
python client.py --file D:/big.bin --name iPhone      # 终端 B
# 中途 Ctrl-C 掉 A 再重开，B 再跑一次 → 会从断点续传
```

查看协议端点（明文那两个）：

```bash
curl http://127.0.0.1:47821/xhl/v1/info
```

### 自测输出（本机实测）

```
T1 发现            [PASS] 广播探针发现服务端
T2 握手与密钥      [PASS] 拿到 sid / SAS 6 位一致 / 服务端确认
T6 未授权会话      [PASS] 伪造 sid 返回 401
T3 分片/中断/续传  [PASS] 中断 3 片 → 新会话仍见 3 片 → 续传 → sha256 一致 → part 清理
T4 状态查询        [PASS] /xhl/v1/state 200
T5 哈希校验兜底    [PASS] 假 sha256 → hash mismatch
全部通过 ✓   （吞吐约 76–79 MiB/s，本机环回）
```

## 4. 编译 iOS 端

```bash
brew install xcodegen
cd ios && xcodegen generate && open StarLink.xcodeproj
```

前置条件（缺一不可）：

1. **deployment target 必须 ≥ 13.0**，且不要用 iOS 14+ API（本仓库已避开
   `ProgressView` / `Label` / `LazyVStack` / `@main`）。
2. App ID 勾选 **Hotspot Configuration** 能力；`StarLink.entitlements` 里已有
   `com.apple.developer.networking.HotspotConfiguration` 与 `wifi-info`。
3. `Info.plist` 已登记 `NSBonjourServices = ["_xhl._tcp"]`（iOS 14+ 不登记会静默失败）
   与 `NSLocalNetworkUsageDescription`（iOS 14+ 会弹窗）。
4. 真机调试需填 `DEVELOPMENT_TEAM`。

> `ios/StarLink/Support/LaunchScreen.storyboard` 必须保留，否则 iOS 13 会以兼容模式
> 320×480 启动。

## 5. 编译鸿蒙端

DevEco Studio → 新建 API 12+ 的 Empty Ability 工程 → 把本仓库 `harmony/entry/src/main`
下的 `ets/`、`resources/`、`module.json5` 覆盖进同名目录 → 同步。

需要 `module.json5` 里的三个权限：`INTERNET`、`GET_NETWORK_INFO`、`KEEP_BACKGROUND_RUNNING`。

## 6. 真机使用顺序

1. 两端分别启动 App（鸿蒙端显示 `本机地址:47821`）。
2. 鸿蒙端在系统设置里开**个人热点**（或用同一路由器，务必关掉 AP 隔离）。
3. iPhone 端扫鸿蒙端二维码（`xhl://join?ssid=&pw=&ip=&port=&id=`）→ 自动加入热点。
4. iPhone 端「附近设备」出现鸿蒙设备 → 选文件 → 发送。
5. 传大文件时故意关一次 Wi-Fi：重连后位图续传，从断点继续。

## 7. 关于"真·华为分享"

iOS 侧没有 Wi-Fi Direct / P2P API，也不能收发 802.11 管理帧，所以**无法**加入华为分享的
P2P 组。要做真互通，只能在鸿蒙/Android 侧放一个桥接器，或先确认你那台设备是否在
普通局域网上也暴露了华为分享的服务：

```bash
python tools/probe_huaweishare.py --target 192.168.43.1
```

输出里如果出现 `_huawei-share._tcp` / `_hwshare._tcp` 之类的 PTR+SRV，说明存在可对接的
局域网端点；否则按 `docs/FEASIBILITY.md` §4 的路线 C1（鸿蒙侧系统分享 Intent 中转）。

## 8. 文档

| 文档 | 内容 |
|---|---|
| [`docs/FEASIBILITY.md`](docs/FEASIBILITY.md) | iOS 13 能力矩阵、为什么做不到、三条互通路线、验证清单 |
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | 线格式：发现/握手/密钥派生/加密帧/分片/续传/错误码 |
| [`docs/DESIGN.md`](docs/DESIGN.md) | 架构、关键取舍、两端工程要点、安全模型、代码地图、限制 |

## 9. 许可与声明

自用/研究向代码。协议与实现为本仓库原创；"华为分享""鸿蒙""星河互联"等为其权利人商标，
本仓库与其权利人无关联。
