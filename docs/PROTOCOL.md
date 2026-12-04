# XHL/1 协议规范（星河互联 Lite）

版本 1。本文是可执行规范的可读版本；**唯一权威实现**是 `refimpl/xhl.py` +
`refimpl/server.py`，任何两端不一致以它们的字节行为为准。

```
端口      UDP 47820（发现） · TCP 47821（控制与数据）
服务类型  _xhl._tcp（Bonjour，辅助通道）
字符集    UTF-8
整数      十进制 JSON 数（时间戳为秒级 Unix 时间）
字节序    网络序（大端），仅 SAS 取模用到
```

---

## 1. 发现

### 1.1 广播探针（主通道）

客户端向 `255.255.255.255:47820`、各网段定向广播地址、以及 `127.0.0.1:47820`
各发一次（单包 ≤ 64 B）：

```json
{"t":"probe","v":1}
```

监听方收到后**单播**回自己的记录（不看发送方端口，直接回源地址:47820）。

### 1.2 信标（被动通道）

监听方每 ≥1 秒广播一次自身记录；客户端也可被动收。

```json
{"caps":["file","clip","mirror"],"fp":"a1b2c3d4e5f60718","id":"0f1e2d3c4b5a6978",
 "name":"HarmonyPad","pl":"harmony","port":47821,"t":"xhl","ts":1733241600,"v":1}
```

- `id`：设备 ID，8 字节随机 → 16 位小写 hex
- `fp`：设备指纹，`sha256(Ed25519 公钥)[:8]` 的 hex
- `pl`：`ios13` / `harmony` / `refimpl` / `manual`
- 记录用规范 JSON（键按码位排序、无空白），便于跨端做一致性校验

### 1.3 单播发现（兜底）

知道 IP 时直接 `POST /xhl/v1/info` 或对 `IP:47820` 发 probe 单播，不依赖广播。
手动输入、扫码后都用这条。

---

## 2. 规范 JSON（canon）

签名与 `tid` 依赖字节级规范形式，规则等价于 Python：

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
```

- 键按 Unicode 码位升序
- 无空格、无换行
- 非 ASCII 原样输出（不转 `\uXXXX`）
- `< 0x20` 的控制字符用 `\n \r \t \b \f` 短形式，其余 `\u00XX`
- `"` → `\"`，`\` → `\\`

> 三端实现：Python `canon()` / Swift `JSONValue.canonical` / ArkTS `canon(JVal)`。
> 三者必须逐字节一致，否则 Ed25519 验签失败——这是联调第一坑。

---

## 3. 身份与配对

### 3.1 长期身份

每台设备生成一次并持久化（iOS 存 Keychain，鸿蒙存 `filesDir/xhl.identity.json`）：

| 字段 | 长度 | 用途 |
|---|---|---|
| `xPriv` / `xPub` | 32 B | X25519 静态密钥，参与密钥交换 |
| `ePriv` / `ePub` | 32 B | Ed25519 签名密钥，握手身份认证 |
| `devId` | 8 B | 设备标识（随机，不随重装以外改变） |
| `fp` | 16 hex | `sha256(ePub)[:8]`，供人眼核对 |

### 3.2 握手

`POST /xhl/v1/handshake`，明文 JSON：

```json
{"v":1,"id":"<devId>","name":"iPhone","pl":"ios13",
 "spk":"<b64 x_pub>","epk":"<b64 本次临时 X25519 公钥>","edpk":"<b64 e_pub>",
 "salt":"<b64 32B 随机，仅客户端生成>","ts":1733241600,
 "sig":"<b64 Ed25519(canon(以上除 sig 外全部))>"}
```

服务端校验 `sig`、`ts` 偏移 ≤ 120 s，然后回：

```json
{"v":1,"id":...,"name":...,"pl":...,"spk":...,"epk":...,
 "edpk":...,"salt":"<原样回显>","ts":...,"sid":"<16 hex>",
 "sig":"<b64 Ed25519(canon(以上除 sig 外全部，含 sid))>"}
```

客户端必须：验签 → 校验 `salt` 回显一致 → 才能用。

### 3.3 密钥派生

```
s1 = X25519(static_c_priv, eph_s_pub)
s2 = X25519(eph_c_priv,    static_s_pub)
ikm = s1 || s2
info = "XHL/1|" + client_id + "|" + server_id
okm  = HKDF-SHA256(ikm, salt, info, 64)
k_c2s = okm[0:32]      k_s2c = okm[32:64]
sas  = zero_pad6(be32(HKDF-SHA256(okm, salt, "XHL/1 sas", 4)) mod 1000000)
```

注意两点（都踩过）：
- `ikm` 的拼接顺序由**角色**决定，但 `k_c2s/k_s2c` 的归属与角色无关。
- `sas` 的 IKM 是 `okm`，不是 `ikm`。

### 3.4 确认

`POST /xhl/v1/confirm`（加密），body `{"sas":"123456"}`。
服务端比对；不一致返回 403。扫码配对（二维码里带 `fp`）可跳过人工核对。

---

## 4. 帧格式

除 `info` / `handshake` 外，所有请求与响应 body 都是加密帧：

```
+--------+-------------+------------------+--------+
| XHL1   | nonce (12B) | ciphertext       | tag16  |
| 4B     | 随机        | 明文长度         | GCM    |
+--------+-------------+------------------+--------+
AEAD = AES-256-GCM，AAD = "XHL/1|" + sid（UTF-8）
```

`nonce` 随机（同会话消息数 ≤ 2³² 时安全），因此**多连接并发**不需要维护计数器，
也不会因为乱序而校验失败。

失败处理：解密失败一律 400 `{"ok":false,"err":"bad frame"}`，**不得**回显密钥或明文。

---

## 5. 传输

### 5.1 传输 ID

```
items  = offer 里的文件清单（含 idx/name/size/sha256/chunk）
tid    = sha256(canon({"f": from_devId, "i": items}))[:16]
```

内容寻址：同一次传输即使**换了会话**（重连、换 IP、App 重启）也算同一个 `tid`，
接收方据此找回位图 → 天然续传。这是整个协议最重要的一个设计点。

### 5.2 Offer

`POST /xhl/v1/offer`（加密）：

```json
{"from":"<devId>","from_name":"iPhone",
 "items":[{"idx":0,"name":"a.mov","size":52428800,
           "sha256":"<64 hex>","chunk":1048576}]}
```

响应：

```json
{"ok":true,"sid":"...","tid":"...","accept":[0],
 "need":[{"idx":0,"bitmap":"<b64，长度 = 分片数>"}]}
```

`bitmap[i] == 1` 表示第 i 片已收。接收方在 offer 时预分配 `size` 的 `.part` 文件。

### 5.3 分片上传

```
PUT /xhl/v1/blob/{tid}/{idx}?off={offset}
X-XHL-Sess: {sid}
body = seal(第 offset 起的明文分片)      # off 必须是 chunk 的整数倍
```

约束：`0 < len(plain) <= chunk`、`off + len(plain) <= size`。响应：

```json
{"ok":true,"tid":"...","idx":0,"got":4194304,"chunks_done":4,"chunks":50}
```

写入顺序：`pwrite` → `fsync` → 更新位图（原子替换）→ 回报。任何一步崩溃，
重连后位图与实际数据仍一致（最坏重传一片）。

### 5.4 完稿

`POST /xhl/v1/finalize`（加密），body `{"tid":"..."}`：

```json
{"ok":true,"tid":"...","items":[{"idx":0,"ok":true,"sha256":"...","err":""}]}
```

失败码：`incomplete`（位图未满，附 `missing` 前 16 个下标）/ `hash mismatch`。

### 5.5 状态

`GET /xhl/v1/state`（加密）→ `{"ok":true,"transfers":[{"tid","from","items":[{idx,name,done,chunks}]}]}`
供 UI 显示进度，也可作为断点续传的"发现还有哪些没传完"的入口。

### 5.6 分片大小为什么是 1 MiB

- 小于 1 MiB：HTTP 头开销与回调次数上升（每片一次往返确认），千兆 Wi-Fi 下吞吐掉明显。
- 大于 1 MiB：iOS 内存峰值与 GCM 单次分配变大；弱网重传代价变大。
- 1 MiB 实测（本机环回）76–79 MiB/s，且单次 `NWConnection.send` 不会被系统拆得过碎。

---

## 6. 错误码

| 状态 | 含义 | 客户端动作 |
|---|---|---|
| 400 | `bad json` / `bad frame` / `range` / `clock skew` | 握手重来；不要重试同一帧 |
| 401 | `no session` / `bad signature` | 重新握手（会话过期或伪造） |
| 403 | `sas mismatch` | 中止，提示用户核对 6 位码 |
| 404 | `no meta` / `no such idx` | 重新 offer |
| 500 | 落盘失败 | 退避重试，检查存储空间 |

---

## 7. 兼容与演进

- `v` 字段为协议主版本；不认识的 `v` 直接拒绝。
- 新字段一律**可选**，且**不参与签名**（签名体只包含本文列出的字段），避免老端验证失败。
- `caps` 用于能力协商（`file`/`clip`/`mirror`），未知能力忽略。
- 若要引入新签名算法，用 `salg` 字段扩展（默认 ed25519），并在 `docs/FEASIBILITY.md`
  记录的降级档里同步两端。
