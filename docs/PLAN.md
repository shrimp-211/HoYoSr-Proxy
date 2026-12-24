# HoYo-Proxy 目标与实现方案

本文档记录本轮改造的推断目标、需求来源与实现设计。代码实现以本文档为准。

## 一、推断出的真实目标

HoYo-Proxy（原 HoYoSr-Proxy）目前只是一个"按域名分流 + 可选自带证书终止 TLS"的通用反向/正向代理：
需要用户自己准备 TLS 证书，没有自动 CA，也不会改写响应正文，更没有和 Open Shen 客户端补丁/服务端
相关的任何产物。

结合两个参考仓库，推断用户希望把它做成一个**自包含的 HoYo 私服网络工具**，一个程序同时覆盖以下能力，
既可以单独使用某一部分，也可以组合使用：

1. **完整复刻 CyreneLauncher `pkg/patch-proxy` 的运行时行为**
   - 自动生成并持久化 ECDSA P-256 根 CA，按 SNI/主机名动态签发并缓存叶证书，对命中域名做 HTTPS MITM
     解密后转发到目标后端（不再要求用户手写证书）。
   - 文本/JSON/HTML/JS 响应中的 RSA 公钥替换：`rsa_public_key`、`client_secret_key`、`dispatch_seed`
     字段以及 `<RSAKeyValue>…</RSAKeyValue>` XML，默认使用 patch-proxy 的内置公钥。
   - 默认 miHoYo 域名集合（`hoyoverse.com`、`mihoyo.com`、`yuanshen.com`、`starrails.com`、`bhsr.com`、
     `bh3.com`、`honkaiimpact3.com`、`zenlesszonezero.com`）及默认网页主机集合的链接改写。
   - 从 `query_gateway` 响应中提取 2076 字节 Ec2b 密钥块并原子写入指定文件（供注入式 Hook 使用，一次捕获）。
   - 将生成的根 CA 安装到系统信任库（Windows 使用 `certutil`，其他系统给出导入指引）。

2. **实现 ys-compass 中与客户端补丁、服务端配置相关的可独立拆出的能力**
   - Open Shen 客户端补丁的 `server.json` 发现文件：字段与校验规则（`sdkServer`、`dispatchServer`、
     `sdkKey`、`dispatchKey`、`socials`，RSA-2048 SPKI PEM、`<RSAKeyValue>` XML、社交链接白名单）。
   - 客户端补丁 `config.toml`（`address`、`port`、`chainload`）的生成与保留注释的增量编辑。
   - Open Shen 本地服务端 `open-shen.toml` 的生成（区域、端口、资源包、管理令牌、对外宣告地址、限流、
     社交链接等），与 ys-compass 的默认/对外宣告两份黄金样例保持一致。
   - 作为"服务端"对外提供 `GET /server.json` 与 `GET /healthz`，可配合代理模式一起运行，也可单独作为
     客户端补丁的发现入口。

3. **"生成修补文件"与"作为代理"两种形态并存，并明确区分两种客户端**
   - 生成产物：`ca export`（CA 证书）、`server-json`（server.json + RSA 密钥对）、`patch-config`
     （客户端补丁 config.toml）、`server-toml`（open-shen.toml）。
   - 运行时：原有代理模式全部保留，并新增 `patchProxy` 一键配置与内置 CA MITM；`patchServer` 配置同时
     提供发现端点。命令行、代理、服务端可以一起用。
   - **代理客户端**（把代理指向本工具的浏览器/游戏/手机）与**补丁客户端**（加载 Open Shen 客户端补丁。
     用 `--server` 或 `config.toml` 直接请求 `/server.json`、`/healthz` 的游戏）是两类不同客户端：前者走
     HTTP 代理语义（CONNECT / absolute-form），受 `allowedClients` 与 `proxyAuthEnv` 约束；后者走直连
     origin-form HTTP，只应看到发现端点，使用独立的 `patchServer.allowedClients` 与可选独立监听端口。

### 非目标

- 不实现 Open Shen 游戏服务端协议本身（SDK / dispatch / KCP gate），不替代 `open-shen` 可执行文件，也不做
  版本下载与客户端 DLL 替换（swap）。
- 不自动提权，不修改系统代理设置，不注入游戏进程。
- 不引入任何第三方 npm 依赖，仍只使用 Node.js 标准库（Node.js ≥ 22.12）。

## 二、需求来源映射

| 参考实现 | 原行为 | 本项目实现 |
| --- | --- | --- |
| patch-proxy `cert.go` | 自动 CA、按主机签发/缓存叶证书、临近过期重建 | `src/x509.mjs`、规则 `mitm: true`、配置 `ca` |
| patch-proxy `trust_windows.go` | `certutil` 写入根信任 | `node src/cli.mjs ca install`（Windows 机器库→用户库；其他系统给出指引） |
| patch-proxy `rsa.go` | JSON 字段与 `<RSAKeyValue>` 公钥替换 | `src/patch.mjs` `patchRsaInBody`，规则 `patch.rsaPatch` / `rsaKey`、`patchProxy` |
| patch-proxy `redirect.go` | 默认网页主机链接改写 | 复用 `src/response.mjs` 的改写引擎，`webRedirect` / `webHosts` 填充 `rewriteHosts` |
| patch-proxy `ec2b.go` | `query_gateway` 响应提取 Ec2b 并原子落盘 | `src/patch.mjs` `extractEc2b` / 原子写，规则 `patch.ec2bFile` |
| patch-proxy `options.go` / `proxy.go` | 默认域名、默认公钥、默认网页主机、redirect 域集合 | `src/patch.mjs` 常量；`patchProxy` 配置块 |
| ys-compass `hosted.rs` | `server.json` 获取位置与严格校验、地址解析 | `src/openshen.mjs` 地址解析与 `server.json` 构建/校验 |
| ys-compass `socials.rs` | 社交链接白名单与顺序 | `src/openshen.mjs` `parseSocials` / `webLink` |
| ys-compass `patch_config.rs` | `chainload` 增量编辑、路径大小写/斜杠等价 | `src/openshen.mjs` `setChainload` / `setChainloadInFile` |
| ys-compass `config.rs` + 黄金样例 | `open-shen.toml` 生成（Local / frp 对外宣告） | `src/openshen.mjs` `openShenToml`、`server-toml` 命令 |
| ys-compass `readiness.rs` | `/healthz` 就绪探测 | `patchServer` 提供 `GET /healthz` |

## 三、架构与模块

```
src/
  cli.mjs          命令行：serve（默认）、ca、server-json、patch-config、server-toml
  config.mjs       配置解析与校验（新增 ca / patchProxy / patchServer、规则 mitm / patch）
  x509.mjs         纯 JS DER/X.509 编码：CA 生成/加载/续期、叶证书签发与缓存、信任安装
  patch.mjs        patch-proxy 等价物：常量、RSA 替换、Ec2b 提取与原子写、网关路径判断
  openshen.mjs     ys-compass 等价物：ServerAddress、server.json、socials、patch-config、open-shen.toml
  patch-server.mjs patchServer 运行时：密钥准备、/server.json 与 /healthz 服务
  proxy.mjs        代理入口：新增发现端点、把 patch 状态传入转发与响应管线
  response.mjs     响应改写：统一处理 RSA 替换、URL 改写、Ec2b 捕获（8 MiB 安全上限）
  tunnel.mjs       CONNECT：规则 mitm 使用内置 CA 叶证书终止 TLS
  panel.mjs / upstream.mjs / direct.mjs  原有面板、上游代理与直连策略保持不变
```

### 配置扩展

顶层新增：

- `ca`: `{ certFile, keyFile, commonName, organization }`，默认 `patch/hoyo-ca.pem`、
  `patch/hoyo-ca-key.pem`、`HoYo-Proxy CA`、`HoYo-Proxy`，路径相对配置文件。
- `patchProxy`: 一键复刻 patch-proxy 行为。
  - `target`（必填，`http(s)://origin` 或 `@server`）
  - `domains` 默认 8 个 miHoYo 后缀（同时匹配子域名）
  - `rsaPatch` 默认 `true`，`rsaKey` 默认内置公钥
  - `webRedirect` 默认 `true`，`webHosts` 默认 patch-proxy 的 7 个主机
  - `ec2bFile` 可选，相对配置文件的输出路径
  - `forwardCredentials` 默认 `true`（与 patch-proxy 一致，游戏 Cookie/Authorization 照常转发）
- `patchServer`: 发现端点（面向补丁客户端）。
  - `sdkServer` / `dispatchServer`：`@target`（取 `patchProxy.target`）或 `http(s)` origin
  - `dispatchKey`（内联 SPKI PEM）/ `dispatchKeyFile`（PEM 公钥或私钥，自动导出公钥）；
    二者都缺省时在 `patch/dispatch-key.pem` 生成并持久化 RSA-2048 私钥，导出公钥填入 `dispatchKey`
  - `sdkKey` 可选 `<RSAKeyValue>` XML
  - `socials` 可选对象，只允许 `youtube/twitter/discord/reddit/messenger/whatsapp/homepage` 且必须是无用户名的 http(s) 链接
  - `listen` / `port`：两者都不写时与代理客户端共用代理监听地址（默认，向后兼容）；写了任意一个即启用
    **独立补丁监听端口**，省略的另一项沿用代理监听的值，且不能与代理监听完全相同（端口 0 除外）。
    独立监听只响应 `GET/HEAD /healthz`、`/server.json`，拒绝代理请求与 CONNECT；代理端口不再响应发现端点。
  - `allowedClients`：补丁客户端专用私有 IPv4 白名单。独立监听为非回环地址时必填（不继承顶层
    `allowedClients`）；共用代理监听时可选，作为对代理白名单的进一步收窄；回环监听不接受该字段。
  - 发现端点不要求代理 Basic 认证；共用代理端口时先通过代理的 IP 白名单，再按补丁客户端策略检查。
- 规则新增：
  - `mitm: true`：用内置 CA 终止该规则命中域名的 HTTPS（与 `tls` 互斥）
  - `patch`: `{ rsaPatch, rsaKey, webRedirect, webHosts, ec2bFile }`，规则级控制改写行为

未显式设置 `maxRewriteBytes` 且使用 `patchProxy` 时，默认放宽到 8 MiB（与 patch-proxy 缓冲上限一致）。

### 命令行

```
node src/cli.mjs [serve] [-c config.json] [--check] [--install-ca]
node src/cli.mjs ca export  [-c config.json] [--out file]
node src/cli.mjs ca info    [-c config.json]
node src/cli.mjs ca install [-c config.json]
node src/cli.mjs server-json [-c config.json] [--sdk-server URL] [--dispatch-server URL]
                             [--key-file file] [--sdk-key XML] [--social k=url]... [--out file]
node src/cli.mjs patch-config [--out config.toml] [--address HOST] [--port N]
                             [--chainload entry]... [--remove-chainload entry]...
node src/cli.mjs server-toml [--out open-shen.toml] [--region R] [--title T] [--bind ADDR]
                             [--http-port N] [--game-port N] [--admin-port N]
                             [--advertise-host H] [--advertise-port N] [--resources PATH]
                             [--admin-token T] [--accept-version V]... [--social k=url]...
                             [--auto-create]
```

`--check` 只校验配置，不生成 CA、密钥或任何文件。

## 四、关键实现细节

### X.509（`src/x509.mjs`）

- 使用 `node:crypto` 生成 ECDSA P-256 密钥、`sha256` 签名（DER 编码），以小型 ASN.1/DER 编码器手工构造
  v3 证书，避免依赖 OpenSSL 或 npm 包。
- 根 CA：`BasicConstraints CA:TRUE`（critical）、`KeyUsage keyCertSign|cRLSign`（critical）、
  `SubjectKeyIdentifier`；有效期 10 年，距过期不足 48 小时或文件损坏/不匹配时重建。
- 叶证书：`KeyUsage digitalSignature`、`ExtendedKeyUsage serverAuth`、`SubjectAltName`（DNS 名或 IPv4/IPv6
  的 iPAddress）、`AuthorityKeyIdentifier`、`SubjectKeyIdentifier`；按主机名缓存 secure context（上限 256）。
- 从已加载 CA 的证书 DER 中解析 subject 原始 TLV，保证用外部/旧 CA 签发叶证书时 issuer 字节一致。

### 响应管线（`src/response.mjs`）

- 需要改写或捕获时，请求侧移除/置为 `accept-encoding: identity`。
- 文本缓冲条件沿用既有安全门：非 HEAD、非 204/205/206/304、无 `Content-Range`、identity 编码、
  `no-transform` 不触发改写、体积不超过 `maxRewriteBytes`；超限时原样流式转发，不丢字节。
- 依次应用：RSA 替换（json/text 内容类型）→ URL 改写；若响应为 `query_gateway` 且未捕获过，则提取
  Ec2b 并原子写入（临时文件 + rename），捕获为全局一次。
- 修改正文后移除 `ETag/Digest/Content-MD5/Last-Modified/Accept-Ranges` 并更新 `Content-Length`。

### 服务端模式与两类客户端（`src/patch-server.mjs`、`src/proxy.mjs`）

- `start()` 阶段为 `patchServer` 准备 `dispatchKey`（读取/生成并校验 RSA-2048）。
- 客户端分类：请求行是 origin-form 且路径为 `/healthz` 或 `/server.json`（`isPatchPath`）属于补丁客户端；
  `CONNECT` 与 absolute-form 请求属于代理客户端；面板请求仍由 `panel.mjs` 单独处理。
- 共用代理端口时（默认）：代理 IP 白名单通过后，若是补丁路径再按 `patchClientPermitted` 检查
  `patchServer.allowedClients`（未设置则沿用代理策略），然后才交给发现端点处理；代理客户端的代理认证
  与补丁端点互不影响。
- 独立补丁监听（`patchServer.listen`/`port`）：只创建发现端点 HTTP 服务，不接代理请求；`CONNECT` 返回 405，
  其余非发现路径返回 400；连接与请求均按 `patchServer.allowedClients` 或回环规则放行。代理端口不再拦截
  发现路径，而是按普通代理请求处理（origin-form → 400）。关闭代理时两个监听一起关闭。
- 仅处理非 MITM 会话的 origin-form `GET/HEAD /healthz`、`GET/HEAD /server.json`；`@target` 按当前设备
  所选服务器的 `patchProxy.target` 动态解析，因此支持面板切换后端。
- `/server.json` 输出会自检通过 ys-compass 等价校验规则；社交链接按白名单顺序输出，空则省略。
- `start()` 返回 `patchAddress`（无 `patchServer` 时为 null；共用端口时等于 `address`），CLI 据此打印补丁
  端点地址并标注是否为独立监听。

### Open Shen 产物（`src/openshen.mjs`）

- `ServerAddress`：实现 `http(s)://host[:port][path]` 与裸 `host[:port]` 的解析/显示/候选顺序/`server.json`
  URL 规则，错误类型与 ys-compass 对应（Empty、Whitespace、Fragment、UnsupportedScheme、BareHttpsPort 等）。
- `isRsa2048Pem`、`isRsaKeyValue`、`parseServerJson`、`parseSocials` 与 ys-compass 校验规则逐条对应。
- `setChainload` / `unlistedChainload`：保留注释与其他键，只增删 `chainload` 项；路径比较忽略大小写与斜杠方向。
- `openShenToml`：默认与对外宣告两种布局，与 ys-compass 黄金样例除首行注释外逐字节一致。

## 五、测试计划

- `test/x509.test.mjs`：CA 生成/持久化/续期、叶证书链校验（`X509Certificate.verify`、`checkHost`、IP SAN），
  以及通过 `mitm: true` 的真实 TLS 客户端信任 CA 后解密 HTTPS 的集成测试。
- `test/patch.test.mjs`：RSA JSON/XML 替换、默认主机 URL 改写、Ec2b 提取与网络路径捕获（一次捕获、原子写）、
  非文本/超限响应不被改动。
- `test/openshen.test.mjs`：地址解析与显示、`server.json` 构建与校验（含 RSA-2048 与 1024 拒绝）、社交链接过滤、
  `chainload` 编辑、`open-shen.toml` 两份黄金样例对比。
- `test/server.test.mjs`：`patchServer` 的 `/healthz`、`/server.json`（内联/自动密钥、`@target`、服务器切换、社交链接），
  独立补丁监听与代理端口的互相隔离（代理端口不再响应发现端点、补丁端口拒绝代理请求与 CONNECT），以及
  两类客户端各自的监听地址与 `allowedClients` 校验。
- CLI 冒烟测试覆盖 `ca export/info`、`server-json`、`patch-config`、`server-toml`。

## 六、兼容性与安全边界

- 原有配置字段、示例、端口切换面板、上游代理与直连策略保持不变。
- 内置 CA 私钥以 0600 写入配置文件目录下的 `patch/`；请勿提交或分发。
- 客户端必须显式信任导出的 CA 证书，代理只处理显式发往它的流量；不会静默安装根证书。
- 自动改写与 RSA 替换仅作用于显式配置的规则（`patchProxy` 或规则 `patch`），未命中流量不受影响。
- 代理客户端与补丁客户端各自使用独立的监听与白名单策略；补丁端点仅返回公开的发现信息，不转发任何代理
  流量，也不读取代理认证凭据。
