# 手机接入与自建代理

HoYo-Proxy（原 HoYoSr-Proxy）运行在自己的电脑、家庭服务器或 VPN 内的服务器上。手机通过 HTTP 代理使用它，并在浏览器切换服务器。手机上不需要安装 Node.js，也无需启动游戏。服务端需要 Node.js 22.12 或更高版本。

## 选一种用法

| 需要的功能 | 起始配置 | 改哪里 |
| --- | --- | --- |
| 只切换已有代理，保持目标域名不变 | [config.upstream.example.json](config.upstream.example.json) | 修改每个 `upstream.url` |
| 在多个自有后端之间切换 | [config.switch.example.json](config.switch.example.json) | 修改每个 `target` 和 `rules[].domains` |
| 手机访问，切换后端和上游 | [config.mobile.example.json](config.mobile.example.json) | 修改 IP、域名、后端和上游 |
| 直接把自己的服务器作为普通 HTTP 代理 | 下方最小手机配置 | 无需再配置上游 |

`target` 表示实际处理请求的后端服务。`upstream` 表示到达后端前经过的代理。两者可以独立使用。示例中的 IP、端口和域名为占位值，程序不会提供外部服务器。

## 第一步 · 运行服务器

假设服务器的内网 IP 是 `192.168.1.10`，手机 IP 是 `192.168.1.20`。将以下内容保存为项目下的 `config.json`，将这两个 IP 替换为实际值。已有配置时请合并相应字段。

```json
{
  "listen": "192.168.1.10",
  "port": 7896,
  "allowedClients": ["192.168.1.20"],
  "panel": {
    "tokenEnv": "HOYOSR_PANEL_TOKEN",
    "remember": true
  }
}
```

此配置直接由服务器访问目标地址。要切换自有上游，可把 [上游配置示例](config.upstream.example.json) 的 `servers` 和 `activeServer` 复制到配置顶层。要切换目标后端，可直接使用 [移动端配置示例](config.mobile.example.json)。

在同一个终端中生成随机面板令牌、校验配置并启动服务。保存终端显示的令牌以便手机登录。重启时如需保持令牌不变，请通过服务管理器保存环境变量。

**Linux / macOS**

```sh
export HOYOSR_PANEL_TOKEN="$(node -p "require('node:crypto').randomBytes(24).toString('hex')")"
printf '%s\n' "$HOYOSR_PANEL_TOKEN"
node src/cli.mjs -c config.json --check
node src/cli.mjs -c config.json
```

**Windows PowerShell**

```powershell
$env:HOYOSR_PANEL_TOKEN = node -p "require('node:crypto').randomBytes(24).toString('hex')"
$env:HOYOSR_PANEL_TOKEN
node src/cli.mjs -c config.json --check
node src/cli.mjs -c config.json
```

仅在受信任的局域网或加密 VPN 内使用。面板和客户端代理入口使用 HTTP，令牌、Basic 认证及明文 HTTP 请求在这段链路上没有传输加密。远程接入请先接入自己的 VPN，再绑定 VPN 的私有地址。不要把 7896 端口映射到公网。防火墙仅放行允许的客户端到该 TCP 端口。

## 第二步 · 连接手机

1. 先在手机浏览器打开 `http://192.168.1.10:7896/`，使用实际服务器地址输入面板令牌。面板和代理共用一个端口。
2. 在当前 Wi-Fi 的设置中填写代理。主机栏只填 IP，端口填 `7896`。
   - **iPhone / iPad** 在「设置 → 无线局域网 → 当前网络旁的 ⓘ → 配置代理」中选择「手动」。
   - **Android** 编辑当前 Wi-Fi，展开「高级选项」，将代理设为「手动」。菜单名称随厂商和系统版本变化。
3. 回到面板选择服务器并确认。已建立的代理隧道会断开。重新连接应用后，新请求使用新选择。
4. 停止代理前，将手机的 Wi-Fi 代理恢复为「关闭」或原有设置，避免其他应用断网。

面板令牌和 HTTP 代理账号分开管理。默认接入使用客户端 IP 白名单。若另设 `proxyAuthEnv`，需在支持代理认证的客户端填写相应的用户名和密码。面板令牌仅保留在页面内存，重新载入页面需要重新输入。

手机和服务器必须网络互通。Wi-Fi 代理只影响采用该设置的应用。蜂窝网络、忽略系统代理的应用、原生 TCP/UDP 游戏流量和 QUIC 不会自动进入此代理。连接 VPN 也不会自动配置 HTTP 代理。应用必须显式支持相应的代理设置。客户端需要原域名证书时，单纯换后端不能替代证书。

## 第三步 · 选择后端和上游

下方示例将 `api.game.test` 发往当前选中的自有后端。选中 `office` 时，命中规则的流量额外经过自己的 HTTPS 代理。未命中的流量按 `unmatched` 和 `directPorts` 控制。该示例默认只供本机使用，手机接入时合并第一步的 `listen`、`allowedClients` 和 `panel`。

```json
{
  "panel": { "remember": true },
  "activeServer": "home",
  "servers": [
    {
      "id": "home",
      "name": "家庭服务",
      "target": "https://home.example.org"
    },
    {
      "id": "office",
      "name": "开发服务",
      "target": "https://dev.example.org",
      "upstream": {
        "url": "https://proxy.example.org:8443",
        "authEnv": "HOYOSR_UPSTREAM_AUTH",
        "scope": "matched"
      }
    }
  ],
  "rules": [
    { "domains": ["api.game.test"], "target": "@server" }
  ]
}
```

- 规则的 `target` 为 `@server` 时，每个服务器都要有 `target`。写死 URL 的规则保持固定目标。没有后端切换需求时，可省略服务器中的 `target` 和全部分流规则。
- `upstream.url` 支持 `http://`、`https://`、`socks5://`，默认端口分别为 80、443、1080。HTTP(S) 上游必须允许向目标端口发送 CONNECT，包括明文 HTTP 的目标端口。SOCKS5 使用 TCP CONNECT。
- `upstream.scope` 可选 `all`、`matched`、`unmatched`。默认全部经上游，也可限于命中规则或未命中规则的请求。配置顶层 `upstream` 后所有服务器继承该设置。单个服务器可覆盖它或用 `null` 明确直连。上游故障时不会自动改为直连。
- `upstream.authEnv` 指向存放 `用户名:密码` 的环境变量，例如 `HOYOSR_UPSTREAM_AUTH`。不需要认证时删掉该字段。即使某条线路暂未启用，启动时也需要为它配置好凭据。HTTP 和 SOCKS5 本身不加密认证信息，跨网络时请用 HTTPS 或加密 VPN。
- `upstream.caFile` 可为 HTTPS 上游指定私有 CA，规则中的 `caFile` 用于目标 HTTPS 后端。两段 TLS 分别校验。
- 未匹配的域名在本地解析，筛除受限地址后将 IP 交给上游。显式配置的目标可由上游解析。通过上游访问 `127.0.0.1` 时指向的是上游所在机器。
- 设备按服务器看到的来源 IP 区分。同一 NAT 地址后的客户端可能共用选择。建议使用固定 DHCP 地址或独立的 VPN 地址。启用 `remember` 会在配置旁写入 `配置文件名.state.json`，只记录 IP 和服务器 ID。停止服务并移走该文件即可恢复默认选择。

## 排查

| 现象 | 检查项 |
| --- | --- |
| 手机无法打开面板 | 服务端绑定 IP、实际手机 IP、同网段隔离、防火墙、是否启用 `panel`。手机上的 `127.0.0.1` 指向手机自身 |
| 面板返回 401 或代理返回 407 | 分别检查面板令牌和客户端代理认证 |
| 显示切换成功但应用不变 | 面板只确认线路选择。确认应用使用了代理、规则使用 `@server`、域名匹配且应用已经重连 |
| 使用上游时出现 502 / 504 | 核对上游协议、认证、目标端口、证书和 CONNECT 权限。面板可以访问并不意味着上游已连通 |
| 端口已被其他代理占用 | 给两个服务配置不同端口，不能把上游指回本代理 |

相关系统说明见 [Apple Wi-Fi 设置](https://support.apple.com/guide/iphone/manage-wi-fi-settings-iphw5gjwl8k2/ios) 和 [Android HTTP 代理行为](https://developer.android.com/reference/android/net/LinkProperties#setHttpProxy(android.net.ProxyInfo))。
