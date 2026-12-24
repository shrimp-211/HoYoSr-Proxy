# HoYo-Proxy

原名 HoYoSr-Proxy，仓库已更名为 HoYo-Proxy。独立运行的 HTTP / HTTPS 代理与服务端工具，支持本机、局域网和 VPN 内的移动设备。既可以把指定域名及其子域名的请求转到自定义后端，也内置了 CyreneLauncher `pkg/patch-proxy` 等价的自动 CA HTTPS 解密、响应改写与 Ec2b 捕获能力，以及 ys-compass（Open Shen）相关的 `server.json`、客户端补丁 `config.toml`、`open-shen.toml` 生成与发现端点。

使用 Node.js 标准库实现。无需启动器、管理员权限或第三方 npm 依赖。

参考项目：

- [Mar7thDev/CyreneLauncher · pkg/patch-proxy](https://github.com/Mar7thDev/CyreneLauncher/tree/main/pkg/patch-proxy)：自动 CA、RSA 公钥替换、默认 miHoYo 域名与网页主机改写、Ec2b 捕获、根证书信任。
- [Open-Shen/ys-compass](https://github.com/Open-Shen/ys-compass)：`server.json` 与社交链接校验、客户端补丁 `config.toml` 的 `chainload` 编辑、`open-shen.toml` 生成、`/healthz` 与 `/server.json` 服务端约定。

完整的编写目标、需求映射与实现方案见 [docs/PLAN.md](docs/PLAN.md)。

## 快速选择

- **手机接入或使用自建代理**　查看 [iOS、Android 与自建服务器指南](MOBILE.md)。手机通过受信任的 Wi-Fi 或 VPN 内网使用服务端代理，浏览器管理线路。
- **只切换已有上游**　复制 [上游示例](config.upstream.example.json) 为 `config.json`，修改为你的 HTTP CONNECT、HTTPS CONNECT 或 SOCKS5 地址。
- **切换多个后端**　使用 [双服务器配置](config.switch.example.json)，把规则的 `target` 设为 `@server`。面板在当前设备上切换，无需重启代理。
- **复刻 patch-proxy（自动 CA 解密 + 响应改写 + Ec2b 捕获）**　使用 [patch 示例](config.patch.example.json)，修改 `patchProxy.target` 为自有后端，再按需 `ca install` 信任根证书。
- **作为 Open Shen 客户端补丁的发现服务端**　在配置中添加 `patchServer`，默认与代理共用端口，也可用 `patchServer.listen`/`port` 为补丁客户端提供独立端口和独立白名单。
- **生成修补文件 / 服务端配置**　使用 `ca export`、`server-json`、`patch-config`、`server-toml` 命令，见下文。

## 两种客户端

本工具同时服务两类用途不同的客户端，二者的请求形式、访问控制与监听彼此区分：

| | 代理客户端 | 补丁客户端（Open Shen 客户端补丁） |
| --- | --- | --- |
| 是什么 | 浏览器、手机或游戏把 HTTP/HTTPS 代理指向本工具 | 加载 Open Shen 客户端补丁，用 `--server` 或 `config.toml` 直连本工具获取发现文件 |
| 请求形式 | `CONNECT` 隧道、absolute-form `GET http://…` | origin-form `GET /server.json`、`GET /healthz` |
| 相关配置 | `rules`、`patchProxy`、`mitm`/`tls`、上游代理、面板切换 | `patchServer`、`server.json`、`server-json`/`patch-config` 生成物 |
| 访问控制 | 顶层 `allowedClients`、`proxyAuthEnv`、`panel` | `patchServer.allowedClients`、独立 `patchServer.listen`/`port` |
| 是否需要信任 CA | 要让代理解密 HTTPS 时必须信任内置 CA（`ca install`） | 不需要 |

默认情况下 `patchServer` 与代理客户端共用代理端口；只要填写 `patchServer.listen` 或 `patchServer.port`，补丁客户端就改走独立的补丁端口：代理端口不再响应 `/server.json` 与 `/healthz`，补丁端口也只响应这两个发现端点，拒绝代理请求与 `CONNECT`。两类客户端都可以通过面板切换线路（`@target` / `@server`）。

## 立即试用服务器切换

使用 Node.js 22.12 或更高版本，无需安装依赖。运行下面的命令启动本机代理和两个演示后端，分别占用 7896、21000 和 21001 端口。

```sh
npm run demo
```

打开 [服务器面板](http://127.0.0.1:7896/)，选择「本地测试服」或「预览服务器」。另开终端，在切换前后各请求一次，返回的 `service` 和链接端口会随选择变化。

```sh
curl --noproxy "" -x http://127.0.0.1:7896 http://api.game.test/ping
```

按 Ctrl+C 退出演示。演示只在本机运行，不包含启动器或实际游戏服务器。

## 启动

安装 Node.js 22.12 或更高版本，在项目目录运行以下命令。Windows 也可以双击 `start.cmd`。

```sh
node src/cli.mjs
```

在客户端把 **HTTP 和 HTTPS 代理** 都设为 `http://127.0.0.1:7896`。程序默认仅监听本机，按 Ctrl+C 退出。默认读取当前目录的 `config.json`。没有该文件时启动普通正向代理，不启用任何域名重定向。

## 在本机验证分流

不需要改 hosts 文件或访问外网。先在第一个终端启动演示后端。

```sh
node examples/backend.mjs
```

在第二个终端启动带示例规则的代理。若先前已经启动默认代理，请先将它关闭。

```sh
node src/cli.mjs -c config.example.json
```

在第三个终端发出测试请求。Windows PowerShell 可使用 `curl.exe`。

```sh
curl --noproxy "" -x http://127.0.0.1:7896 "http://api.game.test/ping?lang=zh"
```

预期返回以下内容。请求路径保持不变，后端返回的 `https://web.game.test/news` 已被改写。

```json
{"service":"HoYo-Proxy demo","method":"GET","path":"/ping?lang=zh","link":"http://127.0.0.1:21000/news"}
```

演示后端只用于验证代理行为。使用自己的服务时，请将 `config.example.json` 复制为 `config.json`，替换 `domains`、`target` 和 `rewriteHosts`，然后校验并重新启动。

```sh
node src/cli.mjs --config config.json --check
node src/cli.mjs --config config.json
```

## 分流与 HTTPS

| 客户端请求 | 代理行为 |
| --- | --- |
| 命中规则的 HTTP | 按 `target` 的协议、主机和端口转发，保留请求方法、路径、查询串和请求体，更新 Host |
| 命中规则的 HTTPS，未配置 `tls` 或 `mitm` | 将 CONNECT 隧道转到 HTTPS 目标，保留客户端原始 SNI 和加密数据。目标需提供客户端信任且覆盖原域名的证书。目标是明文 HTTP 时返回 502 |
| 命中规则的 HTTPS，已配置 `tls` | 使用规则提供的证书处理客户端 TLS，再按 `target` 转发 HTTP/1.1。可使用 HTTP 或 HTTPS 后端 |
| 命中规则的 HTTPS，配置 `mitm: true` | 使用内置 CA 为该主机动态签发叶证书并终止 TLS，再按 `target` 转发 HTTP/1.1。可使用 HTTP 或 HTTPS 后端；客户端需信任导出的 CA |
| 未命中规则 | 根据 `unmatched` 访问原目标或返回 403。指定上游时先经过上游。HTTPS 只转发字节，不读取内容 |

普通 HTTPS 隧道不会改写加密内容。需要处理自有域名的 HTTPS 请求时，可使用如下配置。证书的 DNS SAN 应覆盖实际请求的域名，客户端需信任其签发者。

```json
{
  "listen": "127.0.0.1",
  "port": 7896,
  "unmatched": "deny",
  "rules": [
    {
      "domains": ["api.game.test"],
      "target": "https://backend.game.test:8443",
      "tls": {
        "certFile": "certs/api-chain.pem",
        "keyFile": "certs/api-key.pem"
      },
      "rewriteHosts": ["web.game.test"]
    }
  ]
}
```

`tls.certFile` 为 PEM 证书链，`tls.keyFile` 为匹配的 PEM 私钥。所有证书路径相对于配置文件。代理连接 HTTPS 后端时默认验证服务器证书和域名。若后端使用私有 CA，在对应规则的 `target` 同级添加 `"caFile": "certs/backend-ca.pem"`。该选项只影响代理主动发起的 HTTPS 请求。

## patch-proxy 兼容模式

在配置中添加 `patchProxy` 即可一次启用 CyreneLauncher `pkg/patch-proxy` 的全部运行时行为，无需手写证书：

- 默认拦截并改写 8 个 miHoYo 后缀：`hoyoverse.com`、`mihoyo.com`、`yuanshen.com`、`starrails.com`、`bhsr.com`、`bh3.com`、`honkaiimpact3.com`、`zenlesszonezero.com`（含全部子域名）。
- 使用内置 ECDSA P-256 根 CA 对命中域名做 HTTPS MITM，按主机动态签发并缓存叶证书；CA 保存在 `patch/hoyo-ca.pem` 与 `patch/hoyo-ca-key.pem`（可改）。
- 响应正文中的 RSA 公钥替换：`rsa_public_key`、`client_secret_key`、`dispatch_seed` JSON 字段（64+ 位 base64 值）以及 `<RSAKeyValue>…</RSAKeyValue>` XML，默认填入 patch-proxy 的内置公钥。
- 默认网页主机（`account.hoyoverse.com`、`user.hoyoverse.com`、`sdk.hoyoverse.com`、`webstatic.hoyoverse.com`、`webstatic-sea.hoyoverse.com`、`hkrpg-sdk-os-static.hoyoverse.com`、`sdk-os-static.hoyoverse.com`）的绝对链接改写为 `target` 源。
- 从 `query_gateway` 响应中提取 2076 字节 Ec2b 密钥块，原子写入 `ec2bFile`（整个进程只捕获一次）。

示例配置见 [config.patch.example.json](config.patch.example.json)：

```json
{
  "listen": "127.0.0.1",
  "port": 7896,
  "unmatched": "deny",
  "patchProxy": {
    "target": "https://server.example",
    "ec2bFile": "patch/ec2b.bin"
  },
  "patchServer": {
    "sdkServer": "@target",
    "dispatchServer": "@target"
  }
}
```

生成并信任根 CA（**只信任你自己生成的这个文件**，私钥留在本机）：

```sh
node src/cli.mjs ca info
node src/cli.mjs ca export --out hoyo-ca.pem
node src/cli.mjs ca install     # Windows 调用 certutil（机器库→用户库）；其他系统打印导入指引
```

客户端把对应代理端口设为 HTTP/HTTPS 代理后，游戏/浏览器发往命中域名的 HTTPS 会被解密并按规则转发。`--install-ca` 可在启动代理前自动执行安装。

`patchProxy` 支持的字段：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `target` | 必填 | `http(s)://主机[:端口]` 或 `@server`（配合 `servers` 切换后端） |
| `domains` | 8 个 miHoYo 后缀 | 要拦截的域名后缀，自动匹配子域名 |
| `rsaPatch` | `true` | 是否替换响应中的 RSA 公钥字段 |
| `rsaKey` | patch-proxy 内置公钥 | 自定义 `<RSAKeyValue>…</RSAKeyValue>` |
| `webRedirect` | `true` | 是否改写响应文本中的网页链接 |
| `webHosts` | patch-proxy 的 7 个默认主机 | 主机数组，或逗号/换行分隔的字符串 |
| `ec2bFile` | 关闭 | Ec2b 密钥块输出路径，相对配置文件 |
| `forwardCredentials` | `true` | 与 patch-proxy 一致，保留 Cookie / Authorization 与 Set-Cookie |

规则级配置也可以单独使用这些能力：

```json
{
  "rules": [
    {
      "domains": ["api.game.test"],
      "target": "http://127.0.0.1:21000",
      "mitm": true,
      "forwardCredentials": true,
      "patch": {
        "rsaPatch": true,
        "webRedirect": true,
        "webHosts": ["static.game.test"],
        "ec2bFile": "patch/ec2b.bin"
      }
    }
  ]
}
```

`mitm: true` 与 `tls` 互斥；`patch.rsaKey` 单独出现时自动启用 RSA 替换，`patch.webHosts` 单独出现时自动启用链接改写。使用 `patchProxy` 或规则 `patch` 且未显式设置 `maxRewriteBytes` 时，正文改写上限默认放宽到 8 MiB（与 patch-proxy 的缓冲上限一致）。

## 服务端模式（`/server.json` 与 `/healthz`）

配置 `patchServer` 后面向**补丁客户端**提供两个 origin-form 发现端点，供 Open Shen 客户端补丁和启动器使用：

- `GET /healthz`：返回 `200` 与 `ok`，用于就绪探测。
- `GET /server.json`：返回符合客户端补丁校验规则的发现文件，包含 `sdkServer`、`dispatchServer`、`dispatchKey`（RSA-2048 SPKI PEM）、可选 `sdkKey` 与 `socials`。

```json
{
  "patchProxy": { "target": "https://server.example" },
  "patchServer": {
    "listen": "127.0.0.1",
    "port": 8080,
    "sdkServer": "@target",
    "dispatchServer": "@target",
    "socials": { "discord": "https://discord.gg/x", "homepage": "https://server.example" }
  }
}
```

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `sdkServer` | `"@target"` | `@target` 取当前线路的 `patchProxy.target`，或填写 `http(s)` 源 |
| `dispatchServer` | `"@target"` | 同上 |
| `dispatchKey` | 自动生成 | 内联 RSA-2048 SPKI PEM 公钥 |
| `dispatchKeyFile` | `patch/dispatch-key.pem` | PEM 公钥或私钥（自动导出公钥）；缺省时在该路径生成 RSA-2048 私钥并持久化，重启复用 |
| `sdkKey` | 无 | 可选 `<RSAKeyValue>` XML |
| `socials` | `{}` | 允许 `youtube`、`twitter`、`discord`、`reddit`、`messenger`、`whatsapp`、`homepage`；值必须是不含用户名的 `http(s)` 链接，空字符串忽略 |
| `listen` / `port` | 与代理客户端共用 | 两项都省略时共用代理监听地址；填写任意一项即启用独立补丁监听（省略项沿用代理监听的值），不能与代理监听完全相同（端口 0 除外） |
| `allowedClients` | 共用端口时沿用顶层策略；独立非回环监听时必填 | 补丁客户端专用私有 IPv4 白名单（RFC 1918 与 100.64.0.0/10），与代理客户端白名单分开 |

行为说明：

- **共用代理端口（默认）**：先通过代理客户端的 IP 白名单，命中补丁路径后再检查 `patchServer.allowedClients`（若设置，则只允许这些地址访问发现端点；未设置则沿用代理策略）。代理 Basic 认证只约束代理请求，不约束发现端点。
- **独立补丁监听**：只响应 `GET/HEAD /healthz` 与 `/server.json`；对 `CONNECT` 返回 405，对其他代理请求或路径返回 400。代理端口此时不再响应发现端点（按普通代理请求返回 400）。补丁客户端与代理客户端因此可以使用不同的端口和不同的白名单。
- 回环监听不接受 `allowedClients`，也无需该项。
- `@target` 按当前设备在面板中选择的线路动态解析，因此切换服务器后 `/server.json` 会随之变化；补丁客户端切换线路使用其来源 IP 对应的设备选择。

## 生成修补文件与服务端配置

以下命令都不需要启动代理，生成物路径均可通过参数指定。`--check` 只校验配置，不会创建 CA、密钥或任何文件。

```sh
# 1. 根 CA 证书：导出为可安装到客户端的 PEM
node src/cli.mjs ca export --out hoyo-ca.pem
node src/cli.mjs ca info
node src/cli.mjs ca install

# 2. server.json（Open Shen 客户端补丁的发现文件），同时生成/复用 RSA-2048 密钥
node src/cli.mjs server-json \
  --sdk-server https://play.example.org \
  --dispatch-server http://127.0.0.1:8080 \
  --social discord=https://discord.gg/x \
  --out server.json

# 3. 客户端补丁 config.toml（保留注释的增量编辑）
node src/cli.mjs patch-config --out config.toml \
  --address 192.168.1.20 --port 8080 \
  --chainload mods/gm_overlay.dll
node src/cli.mjs patch-config --out config.toml --remove-chainload 'Mods\gm_overlay.dll'

# 4. Open Shen 服务端 open-shen.toml（默认本地布局 / 对外宣告布局）
node src/cli.mjs server-toml --out open-shen.toml \
  --resources resources.zip \
  --region local --http-port 8080 --game-port 22102 --admin-port 22400
node src/cli.mjs server-toml --out open-shen.toml \
  --region friends_1 --advertise-host play.example.org --advertise-port 41022
```

说明：

- `server-json` 若通过 `-c config.json` 指向含 `patchServer` 的配置，会复用其中的源、`socials`、密钥文件或内联公钥，命令行参数优先。
- `patch-config` 的 `chainload` 比较忽略大小写与 `/`、`\` 方向；新增/删除不会改动其他键与注释。删除唯一一项后保留 `chainload = []`。
- `server-toml` 生成的文件包含内联管理令牌（省略 `--admin-token` 时随机生成 32 字节十六进制），以 0600 权限写入；不要提交该文件。提供 `--advertise-host`/`--advertise-port` 时自动采用对外宣告与限流布局，`--auto-create` 可强制开启自动建号。

## 配置参考

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `127.0.0.1` | 允许 `127.0.0.1`、`::1` 或指定的私有 IPv4 地址 |
| `port` | `7896` | 设为 0 时由系统分配端口，实际地址在启动时显示 |
| `unmatched` | `"direct"` | `"deny"` 拒绝全部未匹配请求 |
| `directPorts` | `[80, 443]` | 仅用于未匹配的请求，过滤回环、私网、链路本地等地址。显式配置的后端可使用本机端口 |
| `timeoutMs` | `30000` | 建连、等待响应头和空闲超时基准，范围 1000–600000 毫秒 |
| `maxConnections` | `128` | 客户端连接数及并发 HTTP 请求数上限，范围 1–2048 |
| `maxRewriteBytes` | `1048576` | 单个响应正文改写上限，最大 8 MiB；使用 `patchProxy` 或规则 `patch` 时默认 8 MiB；设为 0 关闭正文改写 |
| `rules` | `[]` | 域名分流规则数组 |
| `servers` | 单一默认线路 | 最多 64 个可选服务器，每个含唯一 `id` 和可选的 `name`、`target`、`upstream` |
| `activeServer` | 第一项 | 没有历史选择的设备使用的服务器 ID |
| `upstream` | 无 | 上游代理地址、认证环境变量、可选 CA 和生效范围 |
| `allowedClients` | `[]` | 非回环监听时必填，逐个列出允许的私有 IPv4 地址，支持 RFC 1918 和 100.64.0.0/10 |
| `proxyAuthEnv` | 无 | 可选，指定存放客户端代理 Basic 凭据的环境变量名 |
| `panel` | 关闭 | 设置为 `{}` 启用本机面板。非回环地址需指定 `tokenEnv`，对应环境变量保存 16–256 位可见 ASCII 令牌。可选 `remember` 按设备保存选择 |
| `ca` | `patch/hoyo-ca.pem` 等 | 内置 CA 的 `certFile`、`keyFile`、`commonName`、`organization`，路径相对配置文件 |
| `patchProxy` | 关闭 | patch-proxy 兼容模式，字段见上文 |
| `patchServer` | 关闭 | 面向补丁客户端的 `/server.json` 与 `/healthz` 发现端点及可选独立监听/白名单，字段见上文 |

每条规则包含以下字段。

- **`domains`** 必填。裸域名同时匹配本身及其子域名，忽略大小写，不写 `*.`。多条规则命中时优先匹配最长域名。精确的后端主机名跳过分流，按未匹配策略处理。
- **`target`** 必填。可设为 `@server`，或填写 `http://主机:端口` 或 `https://主机:端口`，可省略默认端口。不能包含账号、路径、查询串或片段。
- **`rewriteHosts`** 可选。精确匹配要改写的链接主机，不自动匹配子域名。支持绝对 `Location` 和未压缩的文本、JSON、HTML、JavaScript 中的普通 HTTP(S) 链接。代理不会自动跟随跳转。超限、二进制、压缩、部分内容及禁止转换的响应正文原样转发。
- **`forwardCredentials`** 默认 `false`。跨域分流时移除请求的 `Authorization` 和 `Cookie`，以及响应的 `Set-Cookie` 和 `WWW-Authenticate`。仅对完全信任的后端启用。查询串、请求体和自定义请求头仍会传给后端。`patchProxy` 生成的规则默认为 `true`。
- **`tls`、`caFile`** 可选。用途见上方 HTTPS 示例。
- **`mitm`** 可选，默认 `false`。为 `true` 时使用内置 CA 终止该规则的 TLS，与 `tls` 互斥。
- **`patch`** 可选。`{ rsaPatch, rsaKey, webRedirect, webHosts, ec2bFile }`，见上方 patch-proxy 兼容模式。

## 使用边界与排查

- 仅处理客户端显式发给代理的流量。不会修改系统代理或注入游戏进程；内置 CA 只在你显式运行 `ca install`/`--install-ca` 或自行导入证书时进入信任库。RSA 公钥替换、URL 改写与 Ec2b 捕获只在显式配置的 `patchProxy` 或规则 `patch` 上生效。
- TLS 终止模式支持 HTTP/1.1。普通 CONNECT 隧道可透明承载其他 TLS 应用协议。支持 SOCKS5 上游。客户端入口仅接受 HTTP 代理协议，不支持 SOCKS 入站、明文 HTTP Upgrade、UDP 或 QUIC。
- `400` 通常表示请求格式或隧道内 Host 不匹配。`403` 表示分流策略拒绝、端口或地址受限，或证书未覆盖请求域名。`502` 请检查后端端口、协议及证书信任。`504` 请检查后端响应时间。
- `EADDRINUSE` 表示端口已占用（包括独立补丁监听端口）。修改端口后同步更新对应客户端的设置：代理客户端更新 HTTP/HTTPS 代理地址，补丁客户端更新 `--server` 或 `config.toml` 中的 `address`/`port`。
- 代理不记录请求头和正文。`patch/` 下的 CA 私钥、Ec2b 捕获文件与 `open-shen.toml` 已被 `.gitignore` 忽略，请勿提交或分发。

## 开发与测试

运行时只需要 Node.js。TLS 集成测试还要求 PATH 中有 OpenSSL，测试期间在临时目录生成短期测试证书并在完成后删除。内置 CA 与 X.509 证书完全由 `src/x509.mjs` 使用 Node.js 标准库生成。

```sh
npm run check
npm test
```

## 许可证

项目源码采用 [Mozilla Public License 2.0](LICENSE)。参考项目的归属信息和原始 MIT 声明见 [NOTICE](NOTICE)。
