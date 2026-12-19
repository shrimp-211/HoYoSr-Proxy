# HoYoSr-Proxy

独立运行的 HTTP / HTTPS 代理，支持本机、局域网和 VPN 内的移动设备。把指定域名及其子域名的请求转到自定义后端，其他流量可以直连或拒绝。适用于有权管理的客户端、测试域名和开发服务器。

参考 [CyreneLauncher 的代理模块](https://github.com/Mar7thDev/CyreneLauncher/tree/main/pkg/patch-proxy) 的分流和链接改写思路，使用 Node.js 标准库重新实现。无需启动器、管理员权限或第三方 npm 依赖。

## 快速选择

- **手机接入或使用自建代理**　查看 [iOS、Android 与自建服务器指南](MOBILE.md)。手机通过受信任的 Wi-Fi 或 VPN 内网使用服务端代理，浏览器管理线路。
- **只切换已有上游**　复制 [上游示例](config.upstream.example.json) 为 `config.json`，修改为你的 HTTP CONNECT、HTTPS CONNECT 或 SOCKS5 地址。
- **切换多个后端**　使用 [双服务器配置](config.switch.example.json)，把规则的 `target` 设为 `@server`。面板在当前设备上切换，无需重启代理。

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
{"service":"HoYoSr-Proxy demo","method":"GET","path":"/ping?lang=zh","link":"http://127.0.0.1:21000/news"}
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
| 命中规则的 HTTPS，未配置 `tls` | 将 CONNECT 隧道转到 HTTPS 目标，保留客户端原始 SNI 和加密数据。目标需提供客户端信任且覆盖原域名的证书。目标是明文 HTTP 时返回 502 |
| 命中规则的 HTTPS，已配置 `tls` | 使用规则提供的证书处理客户端 TLS，再按 `target` 转发 HTTP/1.1。可使用 HTTP 或 HTTPS 后端 |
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

## 配置参考

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `127.0.0.1` | 允许 `127.0.0.1`、`::1` 或指定的私有 IPv4 地址 |
| `port` | `7896` | 设为 0 时由系统分配端口，实际地址在启动时显示 |
| `unmatched` | `"direct"` | `"deny"` 拒绝全部未匹配请求 |
| `directPorts` | `[80, 443]` | 仅用于未匹配的请求，过滤回环、私网、链路本地等地址。显式配置的后端可使用本机端口 |
| `timeoutMs` | `30000` | 建连、等待响应头和空闲超时基准，范围 1000–600000 毫秒 |
| `maxConnections` | `128` | 客户端连接数及并发 HTTP 请求数上限，范围 1–2048 |
| `maxRewriteBytes` | `1048576` | 单个响应正文改写上限，最大 8 MiB。设为 0 关闭正文改写 |
| `rules` | `[]` | 域名分流规则数组 |
| `servers` | 单一默认线路 | 最多 64 个可选服务器，每个含唯一 `id` 和可选的 `name`、`target`、`upstream` |
| `activeServer` | 第一项 | 没有历史选择的设备使用的服务器 ID |
| `upstream` | 无 | 上游代理地址、认证环境变量、可选 CA 和生效范围 |
| `allowedClients` | `[]` | 非回环监听时必填，逐个列出允许的私有 IPv4 地址，支持 RFC 1918 和 100.64.0.0/10 |
| `proxyAuthEnv` | 无 | 可选，指定存放客户端代理 Basic 凭据的环境变量名 |
| `panel` | 关闭 | 设置为 `{}` 启用本机面板。非回环地址需指定 `tokenEnv`，对应环境变量保存 16–256 位可见 ASCII 令牌。可选 `remember` 按设备保存选择 |

每条规则包含以下字段。

- **`domains`** 必填。裸域名同时匹配本身及其子域名，忽略大小写，不写 `*.`。多条规则命中时优先匹配最长域名。精确的后端主机名跳过分流，按未匹配策略处理。
- **`target`** 必填。可设为 `@server`，或填写 `http://主机:端口` 或 `https://主机:端口`，可省略默认端口。不能包含账号、路径、查询串或片段。
- **`rewriteHosts`** 可选。精确匹配要改写的链接主机，不自动匹配子域名。支持绝对 `Location` 和未压缩的文本、JSON、HTML、JavaScript 中的普通 HTTP(S) 链接。代理不会自动跟随跳转。超限、二进制、压缩、部分内容及禁止转换的响应正文原样转发。
- **`forwardCredentials`** 默认 `false`。跨域分流时移除请求的 `Authorization` 和 `Cookie`，以及响应的 `Set-Cookie` 和 `WWW-Authenticate`。仅对完全信任的后端启用。查询串、请求体和自定义请求头仍会传给后端。
- **`tls`、`caFile`** 可选。用途见上方 HTTPS 示例。

## 使用边界与排查

- 仅处理客户端显式发给代理的流量。不会修改系统代理、安装根证书、注入游戏进程、替换密钥或提取会话密钥。没有预置第三方服务的重定向规则。
- TLS 终止模式支持 HTTP/1.1。普通 CONNECT 隧道可透明承载其他 TLS 应用协议。支持 SOCKS5 上游。客户端入口仅接受 HTTP 代理协议，不支持 SOCKS 入站、明文 HTTP Upgrade、UDP 或 QUIC。
- `400` 通常表示请求格式或隧道内 Host 不匹配。`403` 表示分流策略拒绝、端口或地址受限，或证书未覆盖请求域名。`502` 请检查后端端口、协议及证书信任。`504` 请检查后端响应时间。
- `EADDRINUSE` 表示端口已占用。修改 `port` 后同步更新客户端代理设置。
- 代理不记录请求头和正文。请勿提交本地配置、证书和私钥。

## 开发与测试

运行时只需要 Node.js。TLS 集成测试还要求 PATH 中有 OpenSSL，测试期间在临时目录生成短期测试证书并在完成后删除。

```sh
npm run check
npm test
```

## 许可证

项目源码采用 [Mozilla Public License 2.0](LICENSE)。参考项目的归属信息和原始 MIT 声明见 [NOTICE](NOTICE)。
