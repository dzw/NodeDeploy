我先看一下 `buildNodes` 的实现，才能准确说明“一个服务器为什么能生成多个节点”。
核心结论：**这不是一台服务器上跑了多个代理进程，而是一个 VLESS 服务端被“包装”成了很多个入口地址。** 订阅里的“多个节点”本质是同一个后端的多个 Cloudflare 前置地址（域名 / Anycast IP / 端口组合）。

## 代码流程

1. 服务端本身只有一个：`server.js:278` 里 `server.listen(PORT, '0.0.0.0')`，一个 Node 进程、一个 UUID、一个 WebSocket 路径 `WS_PATH`。

2. 客户端访问订阅地址时，`server.js:146-147` 调用 `buildNodes(host)` 生成节点列表：
   - `host` 来自 `requestHost()`（`server.js:126`），优先用 `SUB_HOST`，否则从 `X-Forwarded-Host`、`Forwarded`、`Host` 等请求头里挑一个像域名的值，避免拿到平台注入的 `0.0.0.0`。

3. `buildNodes()`（`preferred.js:196`）把好几个来源的地址合并：
   - 原生地址：就是你的项目域名，例如 `xxx.enzonic.dev`，记为「原生地址-01」。
   - 8 个直连优选域名：`preferred.js:14` 的 `directDomains`。
   - 优选 IP：从 `preferred-catalog.json` 或 cfnew-panel 在线榜单读，默认按移动 / 联通 / 电信拆出 IPv4 15 条 + IPv6 15 条。
   - 可选：`yx` 手填地址、`yxURL` 在线列表。
   - `yxby=yes` 时只保留原生地址。

4. `expand()`（`preferred.js:176`）把每个地址展开成节点：
   - 不带端口 → 默认 443 + TLS；`dkby=no` 时再加 80 明文。
   - 带端口 → 按端口判断 TLS 还是明文，并去重。
   - 用 `namer()` 加后缀，得到「移动-HKG-01」「优选域名-01」这类名字。

5. `server.js:29` 的 `vlessLink()` 和后面的 `clashConfig()` / `singboxConfig()` 只是把 `nodes` 数组逐条序列化成对应客户端格式。`?target=clash` / `?target=singbox` 只改格式，不改节点数量。

按默认配置，节点数大约是：**1 个原生 + 8 个域名 + 15 IPv4 + 15 IPv6 = 39 个 TLS 节点**，这正好对应 README 里写的 39 个全通。

## 为什么这些地址都能连到同一个服务器

关键在于节点链接里写的不只是 IP，还写了：

- `sni = host`
- `host = host`（WebSocket 的 Host 头）
- `path = /?ed=2048`

也就是说，客户端虽然连的是某个优选 IP 或优选域名，但 TLS SNI 和 HTTP Host 仍然填的是**你自己的项目域名**。这些优选 IP 是 Cloudflare 的 Anycast 入口，Cloudflare 边缘收到请求后，根据 SNI / Host 判断这是哪个站点，再把 WebSocket 转发到后面那一个真实的 Node 服务。

可以类比为 CDN：同一个网站可以用很多 CDN 节点 IP 访问，页面内容都来自同一个源站。这里“节点列表”给客户端的是多条可选入口线路，客户端可以挑延迟低的，但流量最终都进同一个进程、同一个出口。

## 实际数据面

`server.js:174` 起 `WebSocketServer`，`server.js:215` 的 `handleVless()` 处理连接：

- 校验 VLESS 头里的 UUID；
- early data 放在 `Sec-WebSocket-Protocol` 里，握手时原样回给客户端；
- TCP 请求用 `net.connect()` 转发到目标地址；
- UDP 只放行 53 端口 DNS。

所以多个节点**不是**多台机器、不是负载均衡到不同出口，只是**同一个代理的不同 Cloudflare 前置门牌号**。

一个需要注意的点：如果你用 `yx` 或 `yxURL` 填了并不指向你域名的第三方地址，那些节点虽然会出现在订阅里，但不会真的连到这个服务端；默认那批优选域名 / IP 能工作，是因为它们最终都由 Cloudflare 按你的域名路由回来。