## 📦 Argo + TUIC Python 版部署指南（内存 > 100MB）

功能与 `3. Argo+TUIC ram gt 100MB+` 的 Node.js 版一致，主程序改为纯 Python 3 实现（仅标准库，无需 `npm install`）。

### ✨ 核心特性

* **Argo 隧道**：TCP/UDP 双模切换、连接数可调；Cloudflare CDN 边缘节点可见。
* **自适应**：自动识别容器内存（cgroup v1/v2），6 级匹配 `GOMEMLIMIT` / `GOGC` / `GOMAXPROCS`。
* **安全性**：自动生成 UUID / 32 位密码并持久化到 `.tmp`，重启复用。
* **保活**：sing-box / cloudflared 意外退出自动重连；`start.sh` 负责进程级兜底重启。
* **订阅输出**：同时输出明文链接的 Base64 订阅内容并写入 `sub.txt`。

---

### 1. 部署流程

1. 将 `start.sh`、`index.py`、`token` 上传至面板服务器根目录。
2. 编辑 `token`：填入 TUIC 端口号；固定隧道需填写 `ARGO_DOMAIN` 与 `ARGO_AUTH`。
3. 选择隧道协议（`http2` / `quic`）与连接数，开机。
4. 也可直接把 `3. Argo+TUIC ram gt 100MB+/token` 复制过来使用。

> [!NOTE]
> **临时隧道**默认优先单连接模式：连接数不超过 1。
> **固定隧道**：`http2` 并发建议 ≤4；`quic` 建议 `ARGO_CONNECTIONS=1`，多条 QUIC 可能触发机房 QoS。

### 2. 参数说明

| 参数 | 默认值 | 说明 |
|:---| :--- | :--- |
| `TUIC_PORT` | 空 | TUIC 监听端口，留空/0 不部署 |
| `ARGO_PORT` | `8001` | Argo 回源端口，留空/0 不部署隧道 |
| `ARGO_PROTOCOL` | `quic` | `http2` 或 `quic` |
| `ARGO_CONNECTIONS` | `1` | 隧道连接数 |
| `ARGO_DOMAIN` / `ARGO_AUTH` | 空 | 固定隧道域名与 Token |
| `CFIP` / `CFPORT` | `www.visa.co.jp` / `443` | 优选地址与端口 |
| `FILE_PATH` | `.tmp` | 运行时目录（二进制、证书、配置） |
| `URL_FILE_PATH` | `sub.txt` | Base64 订阅输出文件 |
| `TOKEN_FILE_PATH` | `./token` | 参数文件路径 |
| `KILL_STALE` | `1` | 设为 `0` 可跳过启动时清理残留进程 |

启动命令：

```bash
chmod +x start.sh
./start.sh
```

也可直接运行 `python3 index.py`。`PYTHON_CMD` 可指定 Python 解释器路径。
