# gemini-web-local-mcp

[![CI](https://github.com/zaixiakongyiji/gemini-web-local-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/zaixiakongyiji/gemini-web-local-mcp/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP 2025-11-25 Streamable HTTP](https://img.shields.io/badge/MCP-2025--11--25%20Streamable%20HTTP-0F766E)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B)](./LICENSE)
[![Platform: Windows (tested) | macOS & Linux (experimental)](https://img.shields.io/badge/Platform-Windows%20%28tested%29%20%7C%20macOS%20%26%20Linux%20%28experimental%29-4F46E5)](#接入模式一3-分钟零域名快速启动cloudflare-免费-trycloudflarecom)

将 **Gemini 网页端 / 手机端（含 `@Deep research`）** 安全桥接到本机开发环境的 **Streamable HTTP（`2025-11-25`）MCP 服务**。

无需 OAuth 复杂配置、无需重启即可热增删项目工作区，开箱即用支持**免费 `trycloudflare.com` 临时隧道**与**自有固定域名一键切换**，并按 MCP 规范标注 `ToolAnnotations` 读写语义：7 个只读工具（`readOnlyHint=True`）在 Gemini 网页端首次即零弹窗直通（同时允许 `@Deep research` 在后台研究期间自主读取本地私有代码与项目级 Skill）；8 个变更与执行工具（`readOnlyHint=False`）默认 `Always ask` 按工具粒度弹窗审批（可按需对补丁、预设任务等高频受控工具点「始终允许」，对 `run_command`、`control_job` 与 `delete_path` 保持「允许一次」每次确认）。

---

## 与桌面端本地 Agent 的互补定位

`gemini-web-local-mcp` 并非替代本地 IDE / CLI 编码代理，而是打通 **Gemini 网页端 / 手机端独占能力**与**本机代码仓库**的轻量安全桥梁：

| 维度 | 桌面端本地 Agent（IDE / CLI） | `gemini-web-local-mcp`（Gemini 网页端 / 手机端） |
|---|---|---|
| **典型场景** | 大规模多文件重构、深度终端交互、长期驻留开发 | 手机/平板随时查代码与改小补丁、借助网页端订阅额度读码评审、结合 `@Deep research` 做深度架构调研 |
| **`@Deep research` 联动** | 无法直接调用网页端 `@Deep research` 闭环 | 后台深度调研期间**零弹窗**直读本地代码、Git 与 `.agents/skills`；报告出炉后在原会话下方追问一句即可调用 `submit_research_report` 将完整 Markdown + 引用源元数据落盘到本机 |
| **移动与跨设备访问** | 绑定本机桌面环境 | 电脑开机挂隧道，手机 App / 平板 / 另一台设备浏览器随时接入指定项目白名单 |
| **安全与暴露边界** | 拥有本机广泛 Shell 与全局配置权限 | 严格限制在 `workspaces.json` 白名单目录、纯项目级 Skill、高熵路径密钥、七层纵深防护 |
| **配置维护成本** | 随 IDE 环境管理 | 3 分钟启动，支持 `workspace add / remove` 免重启热生效 |

---

## 目录

- [架构与请求流](#架构与请求流)
- [接入模式一：3 分钟零域名快速启动（Cloudflare 免费 `trycloudflare.com`）](#接入模式一3-分钟零域名快速启动cloudflare-免费-trycloudflarecom)
- [接入模式二：切换为自有固定域名（3 种开箱方案）](#接入模式二切换为自有固定域名3-种开箱方案)
  - [方案 2A（最简推荐）：Cloudflare Zero Trust Tunnel Token 一键启动](#方案-2a最简推荐cloudflare-zero-trust-tunnel-token-一键启动)
  - [方案 2B：本地 `cloudflared` Named Tunnel（`config.yml`）一键启动](#方案-2b本地-cloudflared-named-tunnelconfigyml一键启动)
  - [方案 2C：自有反向代理（Nginx / Caddy / Tailscale Funnel）](#方案-2c自有反向代理nginx--caddy--tailscale-funnel)
- [Cloudflare 生产安全加固指南](#cloudflare-生产安全加固指南)
- [`workspaces.json` 完整配置项参考](#workspacesjson-完整配置项参考)
- [CLI 全命令参数速查](#cli-全命令参数速查)
- [15 个 MCP 工具完整参考与实战示例](#15-个-mcp-工具完整参考与实战示例)
  - [ToolAnnotations 权限标注与网页端真实审批机制](#toolannotations-权限标注与网页端真实审批机制)
  - [项目级 `.agents/skills` 渐进式加载规范](#项目级-agentsskills-渐进式加载规范)
  - [3 个高频实战工作流与 Prompt 示例](#3-个高频实战工作流与-prompt-示例)
- [七层安全架构详解](#七层安全架构详解)
- [常见问题与排错（Troubleshooting）](#常见问题与排错troubleshooting)
- [本地开发与测试](#本地开发与测试)

---

## 架构与请求流

```mermaid
flowchart LR
    subgraph Cloud["Google Cloud（Gemini 网页端 / 手机端 / Deep Research）"]
        Web["Gemini Chat / 报告后追问<br/>(@Gemini Web Local MCP)"]
        DR["@Deep research<br/>(调研期后台零弹窗只读查码)"]
    end

    subgraph Ingress["HTTPS 公网入口（任选其一）"]
        QT["免费 Quick Tunnel<br/>(*.trycloudflare.com)"]
        CF["自有域名 Cloudflare Tunnel<br/>(Zero Trust Token / Named Tunnel + ASN WAF)"]
        RP["自有反向代理<br/>(Nginx / Caddy / Tailscale Funnel)"]
    end

    subgraph Bridge["gemini-web-local-mcp (127.0.0.1:18765)"]
        ASGI["纯 ASGI 零缓冲中间件<br/>常量时间校验 /mcp/&lt;256-bit-secret&gt; · 纯回环 /health · 脱敏审计"]
        TS["DNS Rebinding Host 校验<br/>(配置 public_hostname 自动锁定)"]
        SM["StreamableHTTPSessionManager<br/>(MCP 2025-11-25, stateless=False, idle_timeout=4200s)"]
        Schema["Schema $defs 递归内联 &amp; 60K 输出熔断"]
        WS["WorkspaceRegistry<br/>(workspaces.json mtime 免重启热重载)"]
        PS["ProjectSkills<br/>(&lt;workspace&gt;/.agents/skills)"]
        FS["工作区沙箱 &amp; CRLF 原子补丁引擎"]
        Exec["进程树托管 (Win32 Job Object / 进程组)<br/>Wait-Then-Background &amp; 文件增量轮询"]
        Rep["研究报告收件箱<br/>(reports_dir: .md + .meta.json)"]
    end

    Web --> Ingress
    DR --> Ingress
    QT --> ASGI
    CF --> ASGI
    RP --> ASGI
    ASGI --> TS --> SM --> Schema --> WS
    WS --> PS
    WS --> FS
    WS --> Exec
    WS --> Rep
```

**关键协议与工程设计要点**：
- **对齐 Google 云端会话池**：有状态 `StreamableHTTPSessionManager`（`stateless=False`）显式设置 `session_idle_timeout=4200s`（70 分钟），覆盖 Google 侧 60 分钟 `Mcp-Session-Id` 复用周期并预留 10 分钟余量。
- **零缓冲纯 ASGI 透传**：不经过会缓存流式响应体的包装层，直接透传 SSE 与 JSON-RPC 流。
- **Schema 扁平化**：启动时递归展开所有工具输入 Schema 中的 `$defs` / `$ref` 并关闭 `outputSchema`，避免网页端导入时报 Schema 校验错误。

---

## 接入模式一：3 分钟零域名快速启动（Cloudflare 免费 `trycloudflare.com`）

无需购买域名、无需 Cloudflare 账号，即可体验完整功能。

### 前置要求

- **Python `>= 3.11`**（推荐使用 [`uv`](https://docs.astral.sh/uv/) 管理虚拟环境）
- **[`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)**（支持自动从 `PATH` 或仓库内 `.tools/cloudflared(.exe)` 发现）
- **可选**：[`ripgrep (rg)`](https://github.com/BurntSushi/ripgrep)（未安装时 `search_code` 会自动依次回退到 `git grep` 和纯 Python UTF-8 扫描）

### Windows（PowerShell）

```powershell
# 1. 克隆仓库并安装依赖
git clone https://github.com/zaixiakongyiji/gemini-web-local-mcp.git
cd gemini-web-local-mcp

uv venv .venv
uv pip install --python .\.venv\Scripts\python.exe -e .

# 2. 安装 cloudflared（或手动下载放到 .tools\cloudflared.exe）
winget install Cloudflare.cloudflared

# 3. 初始化 workspaces.json 与 256-bit .bridge_secret（均已加入 .gitignore）
.\.venv\Scripts\gemini-web-local-mcp.exe init

# 4. 注册本地项目目录（服务运行期间可随时在另一终端热增删）
.\.venv\Scripts\gemini-web-local-mcp.exe workspace add demo C:/Projects/demo-app `
    --description "Demo web application" --default

# 5. 一键拉起本地服务与 trycloudflare.com 临时 HTTPS 隧道（默认 HTTP/2 防 QUIC 丢包）
.\scripts\start_quick_tunnel.ps1
```

也可以不经过脚本，直接用 CLI 启动：

```powershell
.\.venv\Scripts\gemini-web-local-mcp.exe serve --quick-tunnel --port 18765
```

### macOS / Linux（Bash / Zsh）

> **兼容性说明**：服务端已实现 POSIX 进程组（`/bin/sh` + `os.killpg`）与跨平台回收站分支，且 Windows 保留设备名与 NTFS ADS 冒号拦截仅在 Windows（`nt`）生效（POSIX 下可正常访问 `aux.py` 与含冒号路径）；目前仅在 Windows 10/11 完成真机联调，已配置 GitHub Actions 三端（Windows / macOS / Ubuntu）`pytest` 矩阵用于自动化验证，macOS / Linux 仍标注为实验性兼容状态（需自行通过包管理器安装 `cloudflared`）。

```bash
# 1. 克隆仓库并安装依赖
git clone https://github.com/zaixiakongyiji/gemini-web-local-mcp.git
cd gemini-web-local-mcp

uv venv .venv
uv pip install --python .venv/bin/python -e .

# 2. 安装 cloudflared（macOS 使用 Homebrew；Linux 参考 Cloudflare 官方仓库或放入 .tools/cloudflared）
brew install cloudflared

# 3. 初始化配置并注册本地项目
.venv/bin/gemini-web-local-mcp init
.venv/bin/gemini-web-local-mcp workspace add demo /home/user/projects/demo-app \
    --description "Demo web application" --default

# 4. 一键拉起本地服务与 trycloudflare.com 临时隧道
.venv/bin/gemini-web-local-mcp serve --quick-tunnel --port 18765
```

启动成功后，终端会高亮打印即拷即用的连接串：

```text
========================================================================
[Quick Tunnel 已就绪] Gemini 网页端自定义 MCP 连接地址：
  https://<random-subdomain>.trycloudflare.com/mcp/<256-bit-secret>
  Auth: None | 支持免重启执行 `workspace add/remove` 热更新工作区
========================================================================
```

### 在 Gemini 网页端添加自定义连接器

1. 打开 `https://gemini.google.com/app`，点击左下角 **设置（Settings） → 连接器（Connectors / Apps） → `+ Custom`（添加自定义 MCP）**。
2. **名称（Name）**：填写 `Gemini Web Local MCP`。
3. **服务器地址（URL）**：粘贴终端输出的完整 HTTPS 地址（含 `/mcp/<secret>`）。
4. **身份验证（Authentication）**：选择 **None / 无**（鉴权由 256-bit 高熵路径密钥完成）。
5. 保存后即可看到全部 **15 个工具**同步成功。新建对话并在输入框中挂载 `@Gemini Web Local MCP` 即可开始协作。

> **免重启热管理工作区**：`WorkspaceRegistry` 每次调用前按文件 `mtime` 热重载 `workspaces.json`。服务运行期间，可在另一个终端随时执行 `workspace add / remove / list`，**无需重启服务，也不会断开当前的 `trycloudflare.com` 临时隧道**。

---

## 接入模式二：切换为自有固定域名（3 种开箱方案）

免费 `trycloudflare.com` 每次重启进程都会更换随机子域名，需要回网页端更新连接器 URL。如果你有自己的域名，可在**完全不改代码**的前提下，用以下 3 种方式之一切换到永久固定域名（例如 `mcp.example.com`）。

只要通过 `--public-hostname mcp.example.com`（或在 `workspaces.json` 中设置 `"public_hostname": "mcp.example.com"`）指定固定域名，服务会自动完成两件事：
1. **自动开启 DNS Rebinding 防护**：将 `allowed_hosts` 锁定为 `mcp.example.com` 以及本机回环（`127.0.0.1` / `localhost` / `[::1]`，确保本机 `/health` 和本地自测继续可用），拒绝伪造 `Host` 头的请求（返回 `421`）。
2. **启动即高亮打印固定连接串**：`https://mcp.example.com/mcp/<256-bit-secret>`。

### 方案 2A（最简推荐）：Cloudflare Zero Trust Tunnel Token 一键启动

无需在本地手写 `config.yml` 与管理 JSON 凭证文件，全部路由在 Cloudflare 控制台可视化配置：

1. 前往 [Cloudflare Zero Trust 控制台](https://one.dash.cloudflare.com/) → **Networks → Tunnels → Create a tunnel** → 选择 **Cloudflared**，命名为 `gemini-local-mcp`。
2. 在 **Public Hostname（公开主机名）** 标签页添加一条路由：
   - **Subdomain / Domain**：`mcp.example.com`
   - **Type**：`HTTP`
   - **URL**：`127.0.0.1:18765`
3. 在安装指引页复制生成的 **Tunnel Token**（以 `eyJ...` 开头）。
4. 通过环境变量传递 Token 并一键启动（**推荐 `--tunnel-token-env`，Token 不会留在命令行历史，且子进程 `cloudflared` 始终通过环境变量 `TUNNEL_TOKEN` 接收，绝不出现在 `ps` / 任务管理器的进程参数中**）：

**Windows（PowerShell）**：
```powershell
# 推荐：Token 放环境变量，单命令同时拉起本地服务 + 固定域名隧道
$env:CLOUDFLARE_TUNNEL_TOKEN = "<YOUR_CLOUDFLARE_TUNNEL_TOKEN>"
.\.venv\Scripts\gemini-web-local-mcp.exe serve --tunnel-token-env --public-hostname mcp.example.com

# 或继续沿用同一份启动脚本（通过 -TunnelToken 与 -PublicHostname 切换）
.\scripts\start_quick_tunnel.ps1 -TunnelToken $env:CLOUDFLARE_TUNNEL_TOKEN -PublicHostname mcp.example.com
```

**macOS / Linux（Bash / Zsh）**：
```bash
# 安全读入环境变量（不落盘到 shell 历史记录）
read -rs CLOUDFLARE_TUNNEL_TOKEN && export CLOUDFLARE_TUNNEL_TOKEN
.venv/bin/gemini-web-local-mcp serve --tunnel-token-env --public-hostname mcp.example.com
```

### 方案 2B：本地 `cloudflared` Named Tunnel（`config.yml`）一键启动

适合习惯用本地配置文件管理隧道的用户：

1. 登录并创建固定隧道与 DNS 记录（仅首次执行一次）：

```bash
cloudflared tunnel login
cloudflared tunnel create gemini-local-mcp
cloudflared tunnel route dns gemini-local-mcp mcp.example.com
```

2. 创建 `~/.cloudflared/config.yml`（Windows 位于 `%USERPROFILE%/.cloudflared/config.yml`）：

```yaml
tunnel: <YOUR-TUNNEL-UUID>
credentials-file: /path/to/.cloudflared/<YOUR-TUNNEL-UUID>.json
protocol: http2

ingress:
  - hostname: mcp.example.com
    service: http://127.0.0.1:18765
  - service: http_status:404
```

3. 单命令同时拉起本地服务与 Named Tunnel：

```powershell
# Windows（CLI 或脚本二选一）
.\.venv\Scripts\gemini-web-local-mcp.exe serve --named-tunnel gemini-local-mcp --public-hostname mcp.example.com
.\scripts\start_quick_tunnel.ps1 -NamedTunnel gemini-local-mcp -PublicHostname mcp.example.com
```

```bash
# macOS / Linux
.venv/bin/gemini-web-local-mcp serve --named-tunnel gemini-local-mcp --public-hostname mcp.example.com
```

### 方案 2C：自有反向代理（Nginx / Caddy / Tailscale Funnel）

如果你已有公网服务器或内网穿透（Nginx、Caddy、Tailscale Funnel 等），只需单独启动本地 MCP 服务并传入 `--public-hostname`（不加任何内置隧道参数）：

```bash
gemini-web-local-mcp serve --host 127.0.0.1 --port 18765 --public-hostname mcp.example.com
```

#### Nginx 生产可用配置（关键：禁用 SSE 缓冲）

> **重要**：MCP Streamable HTTP 依赖长连接与服务端 SSE 流。Nginx 默认开启 `proxy_buffering on` 与 60 秒读超时，会**直接卡死或中断 MCP 会话**！请务必保留下方标注的关键指令：

```nginx
server {
    listen 443 ssl http2;
    server_name mcp.example.com;

    ssl_certificate     /etc/letsencrypt/live/mcp.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/mcp.example.com/privkey.pem;

    # 仅放行 /mcp/ 路径，其余路径直接静默 404
    location /mcp/ {
        proxy_pass http://127.0.0.1:18765;

        # === MCP Streamable HTTP / SSE 必需配置 ===
        proxy_http_version 1.1;          # 必须使用 HTTP/1.1 保持长连接与分块传输
        proxy_set_header Connection "";  # 避免上游误关 Keep-Alive
        proxy_buffering off;             # 关键：关闭响应缓冲，否则 SSE 事件会被攒在缓冲区导致客户端卡死
        proxy_cache off;                 # 关键：禁止缓存动态 JSON-RPC 与 SSE 流
        proxy_request_buffering off;     # 及时透传请求体
        chunked_transfer_encoding on;
        proxy_read_timeout 3600s;        # 匹配长会话与后台任务轮询窗口
        proxy_send_timeout 3600s;

        # 透传真实 Host 与来源 IP（服务会据此进行 DNS Rebinding 校验并拦截外部 /health）
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        add_header X-Accel-Buffering no;
    }

    location / {
        return 404;
    }
}
```

#### Caddy / Tailscale Funnel 速览

- **Caddy**（`Caddyfile` 中显式设置 `flush_interval -1` 实时刷新 SSE 流）：
  ```caddyfile
  mcp.example.com {
      handle /mcp/* {
          reverse_proxy 127.0.0.1:18765 {
              flush_interval -1
          }
      }
      respond 404
  }
  ```
- **Tailscale Funnel**：
  ```bash
  tailscale funnel --bg 18765
  gemini-web-local-mcp serve --port 18765 --public-hostname <machine>.<tailnet>.ts.net
  ```

---

## Cloudflare 生产安全加固指南

切换到自有固定域名并接入 Cloudflare 后，强烈建议完成以下 3 项生产加固，将暴露面收敛到最低：

### 1. 关闭免费版 Bot Fight Mode（必做）

Google Cloud 侧发起 MCP 连接器握手与工具调用时，请求头通常携带 `User-Agent: Google`（**不是** `Googlebot` 搜索引擎爬虫，不会命中 Cloudflare 的已验证爬虫白名单）。Cloudflare 免费的 **Bot Fight Mode**（或 **Super Bot Fight Mode**）会将其判定为自动化脚本并返回 JS Challenge，导致 Gemini 网页端导入或调用间歇性失败：

- 前往 Cloudflare 控制台 → 选择你的域名 → **Security → Bots** → **关闭 Bot Fight Mode**。
- 若为 Pro / Business 付费套餐，也可在 **WAF → Custom Rules** 中为 `http.host eq "mcp.example.com"` 添加 `Skip` 规则跳过 Super Bot Fight Mode 与托管挑战。

### 2. 配置 Google Cloud ASN 白名单 WAF 规则（强烈推荐）

在 Cloudflare 边缘节点直接丢弃所有**非 Google 官方出站 ASN** 的访问，任何互联网扫描器甚至连本地隧道都碰不到：

1. 前往 Cloudflare 控制台 → **Security → WAF → Custom Rules → Create rule**。
2. 规则名称：`Allow Only Google ASN for MCP`
3. 切换到 **Edit expression**，粘贴现代 Cloudflare Ruleset 表达式（必须使用 **`ip.src.asnum`** 字段）：

```text
(http.host eq "mcp.example.com" and not ip.src.asnum in {15169 396982 16591})
```

如果该域名同时承载其他业务，也可按路径精确限定：

```text
(http.request.uri.path contains "/mcp/" and not ip.src.asnum in {15169 396982 16591})
```

4. **Action（操作）**：选择 **`Block`** 并部署。

> **ASN 说明**：`15169`（Google LLC）、`396982`（Google Cloud）、`16591`（Google Fiber / Cloud 关联段）覆盖 Gemini 网页端与 `@Deep research` 云端出站节点。

### 3. 定期或应急轮换 256-bit 桥接密钥

如果怀疑 URL 泄露或需要定期轮换密钥，只需附带 `--rotate-secret` 启动一次：

```bash
gemini-web-local-mcp serve --rotate-secret --tunnel-token-env --public-hostname mcp.example.com
```

系统会生成全新 256-bit 高熵密钥并原子覆写 `.bridge_secret`，旧路径立刻返回静默空 `404`。随后到 Gemini 网页端 **Settings → Connectors** 更新一次新 URL 即可。

---

## `workspaces.json` 完整配置项参考

完整示例见 [`workspaces.example.json`](./workspaces.example.json)。该文件支持按 `mtime` 自动热重载，修改后无需重启服务即可生效（其中 `public_hostname` / `allowed_hosts` 的传输安全设置会在服务启动时读取）。

### 顶层配置字段

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `default_workspace` | `string \| null` | `null` | 默认工作区别名；当工具调用未传 `workspace` 且存在多个工作区时使用。仅注册 1 个工作区时会自动兜底。 |
| `reports_dir` | `string` | `"reports"` | `submit_research_report` 默认落盘目录（相对配置文件所在目录，或填绝对路径）。 |
| `audit_log_path` | `string` | `"logs/audit.jsonl"` | 脱敏 JSONL 审计日志输出路径。 |
| `max_output_chars` | `integer` (`>= 1000`) | `60000` | 单次工具返回的最大文本字符数，超限时自动头尾截断熔断，防止撑爆模型上下文。 |
| `allow_git_push` | `boolean` | `false` | 全局是否允许 `git_mutate(action="push")`，默认严格关闭。 |
| `ripgrep_path` | `string \| null` | `null` | 显式指定 `rg` 可执行文件路径；为 `null` 时按 `PATH` → IDE 内置 `@vscode/ripgrep` → `git grep` → Python 扫描自动回退。 |
| `public_hostname` | `string \| null` | `null` | 自有固定公网域名（如 `"mcp.example.com"`，支持自动剥离 `https://` 与尾部斜杠）。设置后自动锁定 DNS Rebinding `Host` 白名单（同时保留 `127.0.0.1` / `localhost`）并在启动时打印完整连接串。 |
| `allowed_hosts` | `list[string]` | `[]` | 显式允许的 HTTP `Host` 头列表；为空且未设 `public_hostname` 时关闭 DNS Rebinding 检查以兼容随机 `trycloudflare.com` 域名。 |
| `sensitive_globs` | `list[string]` | 见下表注 | 读写双向拦截的敏感文件 glob 规则（默认含 `.env`、`.env.*`、`*.pem`、`*.key`、`*.pfx`、`id_rsa*`、`id_ed25519*`、`.git/hooks/**`、`.git/config`；`.env.example` 显式放行）。 |
| `workspaces` | `object` | `{}` | 工作区别名到项目配置的映射字典（键名须匹配 `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`）。 |

### 工作区条目字段（`workspaces.<alias>`）

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `path` | `string`（必填） | — | 本地项目根目录绝对路径（或相对 `workspaces.json` 的路径），支持 `~` 展开。 |
| `description` | `string` | `""` | 项目简介，会通过 `list_workspaces` 展示给 Gemini，帮助模型选择正确工作区。 |
| `allow_git_push` | `boolean \| null` | `null` | 项目级 `git push` 覆写开关；为 `null` 时继承顶层 `allow_git_push`。 |
| `tasks` | `dict[string, TaskConfig]` | `{}` | 预设任务白名单，供低摩擦工具 `run_task` 调用。支持对象格式、字符串简写（`"pytest -q"`）或数组简写（`["pytest", "-q"]`）。 |

### 预设任务字段（`workspaces.<alias>.tasks.<name>`）

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `argv` | `list[string] \| null` | `null` | 推荐写法：以 `shell=False` 直接执行的命令参数数组（与 `command` 二选一）。 |
| `command` | `string \| null` | `null` | 需通过系统 Shell 解析执行的命令字符串（与 `argv` 二选一）。 |
| `description` | `string` | `""` | 任务说明，展示给 Gemini 以便按场景调用。 |
| `cwd` | `string \| null` | `null` | 相对工作区根目录的执行子目录（不可逃逸出工作区）。 |

---

## CLI 全命令参数速查

所有命令均可通过 `gemini-web-local-mcp <subcommand>`（或 `python -m gemini_web_local_mcp.cli <subcommand>`）调用。

### 全局选项

| 参数 | 说明 |
|---|---|
| `--version` | 输出当前版本号并退出 |
| `-h, --help` | 查看命令帮助 |

### `init`：初始化配置与密钥

```bash
gemini-web-local-mcp init [--config workspaces.json] [--force]
```

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--config PATH` | `workspaces.json` | 配置文件生成路径 |
| `--force` | `False` | 强制覆写已存在的配置文件（不会重置已有 `.bridge_secret`） |

### `workspace`：工作区免重启热管理

```bash
# 新增或更新工作区
gemini-web-local-mcp workspace add <alias> <path> [--description TEXT] [--default] [--allow-git-push] [--config PATH]

# 列出全部已注册工作区（含默认标记 *、目录存在状态、push 权限与任务数）
gemini-web-local-mcp workspace list [--config PATH]

# 移除工作区（立即对运行中的服务生效）
gemini-web-local-mcp workspace remove <alias> [--config PATH]
```

### `serve`：启动 Streamable HTTP MCP 服务

```bash
gemini-web-local-mcp serve [OPTIONS]
```

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--host HOST` | `127.0.0.1` | 监听地址（推荐保持 `127.0.0.1`，由隧道或本机反代承接公网流量） |
| `--port PORT` | `18765` | 本地监听端口 |
| `--config PATH` | `workspaces.json` | 工作区配置文件路径（不存在时自动初始化空白配置） |
| `--quick-tunnel` | `False` | 自动拉起免费 `trycloudflare.com` HTTP/2 临时隧道并高亮打印连接串 |
| `--named-tunnel NAME_OR_UUID` | `None` | 一键拉起 Cloudflare Named Tunnel（执行 `cloudflared tunnel --protocol http2 --no-autoupdate run <NAME_OR_UUID>`） |
| `--tunnel-token TOKEN` | `None` | 一键拉起 Cloudflare Zero Trust Token 隧道（安全通过子进程环境变量 `TUNNEL_TOKEN` 注入，绝不写入 `cloudflared` 命令行参数） |
| `--tunnel-token-env [VAR]` | `None` | 从环境变量读取 Tunnel Token 启动隧道（省略变量名时默认读取 `CLOUDFLARE_TUNNEL_TOKEN`） |
| `--public-hostname DOMAIN` | `None` | 自有固定公网域名（如 `mcp.example.com`），覆盖配置中的 `public_hostname`，自动锁定 `allowed_hosts` 并打印完整 HTTPS 连接串 |
| `--cloudflared PATH` | `None` | 显式指定 `cloudflared` 可执行文件路径 |
| `--rotate-secret` | `False` | 轮换生成新的 256-bit `.bridge_secret` 桥接密钥 |
| `--allowed-hosts HOST ...` | `None` | 显式指定 DNS Rebinding 允许的 `Host` 头列表 |

> **互斥约束**：`--quick-tunnel`、`--named-tunnel`、`--tunnel-token`、`--tunnel-token-env` 最多只能启用其中一种，同时指定将返回退出码 `1` 并提示错误。

### Windows 一键启动脚本 `scripts/start_quick_tunnel.ps1` 参数

同一份脚本同时支持免费临时隧道与自有固定域名切换：

```powershell
# 免费 trycloudflare.com 临时隧道（默认）
.\scripts\start_quick_tunnel.ps1 [-Port 18765] [-BindHost 127.0.0.1] [-Config PATH] [-Cloudflared PATH] [-RotateSecret]

# 自有域名：Zero Trust Tunnel Token 模式
.\scripts\start_quick_tunnel.ps1 -TunnelToken $env:CLOUDFLARE_TUNNEL_TOKEN -PublicHostname mcp.example.com

# 自有域名：Named Tunnel 模式
.\scripts\start_quick_tunnel.ps1 -NamedTunnel gemini-local-mcp -PublicHostname mcp.example.com
```

---

## 15 个 MCP 工具完整参考与实战示例

### ToolAnnotations 权限标注与网页端真实审批机制

服务端按 MCP 规范为 15 个工具标注了三类 `ToolAnnotations` 语义（供支持细粒度标注的 MCP 客户端区分只读、受控变更与高危操作），但经实测，**Gemini 网页端现行运行时仅按 `readOnlyHint` 划分为两档，且审批严格按工具名生效、不检查参数内容**：

- **`Read only`（7 个，`readOnlyHint=True`）**：**首次即零弹窗静默直通**，同时允许 `@Deep research` 在长时间后台研究中自主调用。
- **`Write / delete`（8 个，`readOnlyHint=False`）**：Gemini 网页端当前**不区分 `destructiveHint=True` 与 `destructiveHint=False`**；全部 8 个工具均默认 `Always ask`，每次调用弹出完全相同的三键审批卡（**`不允许 / 允许一次 / 始终允许`**，即 `Don't allow / Allow once / Always allow`）。

> [!WARNING]
> **高危工具审批边界（请勿对高危工具点「始终允许」）**：
> Gemini 网页端的授权粒度**只认工具名，不审具体命令或路径参数**（并非本地 IDE 编码代理那种区分 `pytest` 与 `rm -rf` 的命令级审批），且本服务端不会弹出二次本地确认框。
> - **一旦对任意 `Write / delete` 工具（包括 `run_command`、`control_job`、`delete_path`）点击「始终允许（`Always allow`）」**，后续所有该工具调用都会**免弹窗直接执行**（`delete_path` 仅受服务端内置的 `send2trash` 回收站机制及禁止删工作区根目录/`.git`/敏感文件规则约束）。
> - **推荐用法**：仅对受服务端 `sha256` 乐观锁、预设 `tasks` 白名单或高危 Git 子命令拦截保护的 5 个受控变更工具（`apply_patch`、`write_file`、`run_task`、`git_mutate`、`submit_research_report`）按需点「始终允许」；**对 `run_command`、`control_job`、`delete_path` 请始终点「允许一次（`Allow once`）」**以保留每次调用前的人工确认。
> - **误点恢复方式**：若不慎点了「始终允许」，可随时前往 Gemini 网页端 **`Customize → Connectors → Gemini Web Local MCP`**，将对应工具的权限从 `Always allow` 改回 `Always ask`。

| 权限分层与 `ToolAnnotations` | 工具名 | 核心参数 | 功能与安全边界 |
|---|---|---|---|
| **只读感知层（7 个）**<br>`readOnlyHint=True`<br>`destructiveHint=False`<br>零弹窗静默直通，支持 `@Deep research` | `list_workspaces` | 无 | 列出全部已注册工作区别名、说明、当前 Git 分支、预设 `tasks` 列表与项目级 `project_skills` 摘要（每次自动热重载 `workspaces.json`） |
| | `load_skill` | `name`, `workspace`, `relative_file` | 读取指定工作区 `.agents/skills/<name>/SKILL.md` 全文或同目录附属参考文档，路径严格锁定在 Skill 目录内 |
| | `list_dir` | `workspace`, `path`, `max_depth`, `max_entries`, `include_hidden` | 限深度目录树浏览，默认折叠 `.git`、`node_modules`、`.venv`、`__pycache__`、`dist`、`target` 等噪音目录 |
| | `search_code` | `query`, `workspace`, `path`, `glob`, `regex`, `case_sensitive`, `max_matches` | 代码正则/字面检索：自动发现 `rg`（`config` → `PATH` → `@vscode/ripgrep`），依次回退 `git grep` 与纯 Python 扫描 |
| | `read_files` | `targets`, `workspace` | 单次批量读取多个文件或指定行区间，返回带行号内容、原始字节 `sha256`、`encoding` 与 `CRLF`/`LF` 换行符类型 |
| | `git_inspect` | `action`, `workspace`, `paths`, `ref`, `staged`, `limit`, `stat_only` | `shell=False` + `--` 参数隔离，安全查询 `status`、`diff`、`log`、`show`、`branches` |
| | `poll_job` | `job_id`, `offset`, `wait_sec` | 按字节 `offset` 阻塞最多 `30s` 增量拉取后台任务日志与退出状态（零弹窗持续跟进耗时构建） |
| **受控变更层（5 个）**<br>`readOnlyHint=False`<br>`destructiveHint=False`<br>支持网页端「始终允许」跨会话免弹窗 | `apply_patch` | `patches`, `workspace` | 多文件多 hunk 原子补丁：强制校验 `expected_sha256` 乐观锁、`LF` 归一化唯一匹配、还原原文件 `CRLF`/`LF` 与 BOM，任一失败整体回滚 |
| | `write_file` | `path`, `content`, `workspace`, `overwrite`, `expected_sha256`, `encoding`, `newline` | 创建新文件，或凭 `overwrite=True` + `expected_sha256` 原子覆写现有文件 |
| | `run_task` | `task`, `workspace`, `wait_sec` | 仅允许执行 `workspaces.json` 中预设的 `tasks` 白名单命令，支持 Wait-Then-Background（≤40s） |
| | `git_mutate` | `action`, `workspace`, `files`, `message`, `branch`, `remote` | 显式文件列表 `stage`（硬禁 `.` / `-A` / `--all`）、`unstage`、`commit`、`create_branch`、`switch_branch`；硬禁 `reset` / `restore` / `checkout --` / `clean` / `rebase` / `--amend`；默认禁 `push` |
| | `submit_research_report` | `title`, `markdown_content`, `job_id`, `summary`, `sources`, `tags`, `workspace`, `subpath` | 将 Markdown 研究报告（≤2 MB）与引用源元数据（`.md` + `.meta.json`）原子落盘到 `reports_dir` 或指定工作区子目录 |
| **高危执行与回收站层（3 个）**<br>`readOnlyHint=False`<br>`destructiveHint=True`<br>网页端同样归入 Write / delete 三键弹窗（只认工具名不审参数；建议仅点「允许一次」保持 Always ask） | `run_command` | `command`, `workspace`, `cwd`, `wait_sec` | 在指定工作区目录执行任意命令，托管于进程树（Windows 下绑定 Win32 Job Object）+ Wait-Then-Background（≤40s） |
| | `control_job` | `action`, `job_id` | 查询任务状态（`status`）或通过 `TerminateJobObject` / 进程组信号一键终止整棵进程树（`kill`） |
| | `delete_path` | `path`, `workspace` | 严禁物理删除，仅通过 `send2trash` 移入操作系统回收站，并禁止删除工作区根目录与 `.git` |

### 项目级 `.agents/skills` 渐进式加载规范

如果在本地项目仓库中包含符合 Agent Skills 规范的说明目录：

```text
<workspace>/
└── .agents/
    └── skills/
        └── backend-conventions/
            ├── SKILL.md
            └── db-migration-checklist.md
```

（同时兼容 `<workspace>/.agent/skills/*/SKILL.md`，同名时 `.agents` 优先）

在 `SKILL.md` 顶部提供 YAML frontmatter：

```markdown
---
name: backend-conventions
description: 后端目录约定、数据库迁移规范与本地测试命令
---

# 后端研发规范
...
```

**渐进式加载流程**：
1. 对话开始时，Gemini 零弹窗调用 `list_workspaces()`，仅拿到精简的 `project_skills: [{name, description}]` 索引，避免无关规范占用上下文窗口。
2. 当任务与某个 Skill 相关时，Gemini 零弹窗调用 `load_skill(workspace="demo", name="backend-conventions")` 加载正文与 `companion_files` 列表，按需再用 `relative_file` 读取附属参考文档。
3. 所有 Skill 扫描与读取严格限定在项目目录内部，经过软链接逃逸与敏感文件过滤，**绝不读取 `~/.gemini` 等用户全局目录**。

### 3 个高频实战工作流与 Prompt 示例

#### 实战 1：多文件读码 + 原子补丁 + 跑预设单测微循环

在 Gemini 网页端或手机端直接发：

> `@Gemini Web Local MCP` 先查看 `demo` 工作区里有没有项目 Skill，然后检索 `calculate_discount` 的定义和调用方，批量读取相关源码，把负数折扣的边界校验补上（保留原文件 CRLF），最后运行预设任务 `test` 确认全部通过，并告诉我 `git diff` 摘要。

**预期工具链**：`list_workspaces` → `load_skill` → `search_code` → `read_files` → `apply_patch`（校验 `sha256` 原子落盘）→ `run_task(task="test")` → `git_inspect(action="diff")`。

#### 实战 2：`@Deep research` 结合本地私有代码深度调研 + 原会话追问落盘报告

1. **第 1 步（开启 `@Deep research` 深度调研，只读查码）**：在 Gemini 网页端开启 **`@Deep research`** 发送调研指令（云端调研容器自动挂载 7 个 `readOnlyHint=True` 只读工具，零弹窗自主读取本地源码、Git 历史与 `.agents/skills`；受云端容器限制，调研与成稿当轮仅挂载只读工具，不会在同一回合自动调用写工具）：

   > 请结合我本地 `demo` 工作区的架构代码和项目规范（通过已挂载的 Gemini Web Local MCP 只读工具查看目录、项目 Skill、核心模块和 `pyproject.toml`），对比调研当前主流的 Python 异步任务队列方案与我们现有代码的迁移成本，并在报告中结合具体模块路径给出分阶段改造建议。

2. **第 2 步（报告生成后，直接在原会话下方追问一键落盘）**：报告生成完毕后，无需新建对话或手动复制全文，直接在**同一会话下方**确认取消 `Deep research` 标签、模型档位选择 **`Neon Medium`**（或更高推理档位，避开轻量 `Hydrogen` / `Neon` Low 偶发漏注入自定义 MCP 工具声明），发送：

   > `@Gemini Web Local MCP` 调用 `submit_research_report` 把上方这份调研报告保存到本地（也可传 `workspace="demo"`, `subpath="docs/research"` 存入项目目录）。

**预期闭环**：首次点击审批卡的 **「始终允许」** 后，`submit_research_report` 自动提取标题、摘要、全部引用源 URL、标签与全文，在本地原子生成 `<job_id>.md` + `<job_id>.meta.json` 并返回 SHA-256；此后每次调研完只需在下方追问一句即可免弹窗归档到本地收件箱或项目目录。

#### 实战 3：耗时构建 / 全量测试的 Wait-Then-Background + 零弹窗轮询

> `@Gemini Web Local MCP` 在 `demo` 工作区运行预设任务 `full-build`；如果超过 30 秒还没结束转入后台，请持续调用 `poll_job` 增量跟踪日志直到完成，并总结失败用例或构建产物。

**预期闭环**：`run_task` 最多同步等待 `wait_sec`（上限 40 秒），超时后立刻返回 `status="running"` 与 `job_id`，避免触发 Google 云端 HTTP 超时；随后 Gemini 零弹窗调用只读的 `poll_job(job_id, offset)` 增量拉取日志，必要时由用户审批调用 `control_job(action="kill")` 清理整棵进程树。

---

## 七层安全架构详解

| 层级 | 防护机制 | 防御威胁 |
|---|---|---|
| **L1 边缘网络层** | Cloudflare HTTPS 隧道（HTTP/2）+ Google Cloud ASN 白名单 WAF（`ip.src.asnum in {15169 396982 16591}`） | 公网扫描器、非 Google 来源的未授权探测 |
| **L2 应用鉴权层** | 256-bit URL 安全高熵路径密钥（`.bridge_secret`，支持 `--rotate-secret`）+ `hmac.compare_digest` 常量时间校验 + 错路径静默空 `404`（无 `WWW-Authenticate` 头） | 暴力枚举、时序侧信道、服务指纹暴露 |
| **L3 主机与健康边界** | 配置 `public_hostname` 自动启用 DNS Rebinding `Host` 校验（拒绝伪造 Host 返回 `421`）+ `/health` 仅放行直连回环且无 `CF-Connecting-IP`/`X-Forwarded-For` 头的本机请求 | DNS Rebinding 攻击、公网健康端点信息泄露 |
| **L4 工作区路径沙箱** | 严格白名单工作区 + 阻断 `..` 穿越、符号链接/目录联接逃逸（强制 `resolved.is_relative_to(ws_root)`）；Windows（`nt`）平台额外阻断保留设备名（`CON`/`NUL`/`COM1` 等）与盘符/NTFS ADS（`:stream`） | 目录穿越、跨项目越权读写 |
| **L5 敏感文件双向隔离** | 读写与补丁双向拦截 `.env`、`.env.*`（显式放行 `.env.example`）、`*.pem`/`*.key`/`*.pfx`、`id_rsa*`/`id_ed25519*`、`.git/hooks/**`、`.git/config`；纯项目级 Skill 绝不访问全局目录 | 私钥/环境变量泄露、Git Hook 持久化注入 |
| **L6 执行与变更护栏** | `ToolAnnotations` 读写分离（只读零弹窗 / 写删默认 Always ask 按工具名授权）；`apply_patch` 乐观锁 `sha256` + 原子提交；`git_mutate` 硬禁 `add .`/`-A`/`reset`/`restore`/`clean`/`rebase`/`--amend` 且默认禁 `push`；`delete_path` 仅移入回收站；Win32 Job Object 托管进程树 | 误改覆盖、历史破坏、不可逆删文件、僵尸进程锁文件 |
| **L7 可观测与密钥脱敏** | 60K 字符输出熔断防撑爆上下文；关闭 Uvicorn 原始 access log 防 URL 密钥刷屏；`logs/audit.jsonl` 自动脱敏路径密钥与敏感字段；Zero Trust Tunnel Token 仅经子进程 `TUNNEL_TOKEN` 环境变量注入并脱敏子进程日志 | 凭据落盘泄露、命令行 `argv` 泄密、上下文溢出 |

---

## 常见问题与排错（Troubleshooting）

### 1. Gemini 网页端冷启动提示 `Could not load your notebooks.` 或看不到自定义连接器
这是 Gemini 网页端长时间闲置或首次加载时偶发的客户端初始化抖动：
- 刷新 `https://gemini.google.com/app`，等待左侧栏与连接器列表加载完成后再发起对话；
- 如果你使用的是免费 `trycloudflare.com` 临时隧道且刚重启过服务，子域名已变化，请前往 **Settings → Connectors** 更新连接器 URL（或按上文切换为**自有固定域名**一劳永逸解决）。

### 2. Cloudflare 自有域名配置完成后，Gemini 连接器导入失败或报超时
按顺序核查以下 3 项：
1. **Bot Fight Mode 未关闭**：前往 Cloudflare **Security → Bots** 关闭免费的 Bot Fight Mode（Google 出站 `User-Agent: Google` 会被 JS Challenge 拦截）。
2. **ASN WAF 规则写错了旧字段**：确认规则使用的是 **`ip.src.asnum`**（`not ip.src.asnum in {15169 396982 16591}`），而非已废弃语法。
3. **DNS Rebinding `Host` 不匹配**：检查启动命令中的 `--public-hostname`（或 `workspaces.json` 中的 `public_hostname`）是否与 Gemini 连接器里填写的域名完全一致（大小写不敏感，可自动去除 `https://`）。

### 3. Nginx 反代后，工具调用一直转圈或 SSE 流中断
检查 Nginx `location /mcp/` 配置中是否同时包含：
- `proxy_buffering off;`
- `proxy_cache off;`
- `proxy_http_version 1.1;`
- `proxy_set_header Connection "";`
- `proxy_read_timeout 3600s;`

### 4. 首次点击「始终允许」后，自动续写的那一轮偶发提示工具未挂载
对受控变更类工具（如 `apply_patch`、`run_task`）点击 **始终允许（Always allow）** 后，若当轮自动续写偶发未触发工具，在当前对话重新输入 `@Gemini Web Local MCP` 再发一次指令即可恢复；此后该工具跨全新对话均可免弹窗直通。

### 5. 本地端口 `18765` 被占用
通过 `-Port` / `--port` 切换其他端口即可：
```powershell
.\scripts\start_quick_tunnel.ps1 -Port 18766
```

### 6. `trycloudflare.com` 或 Named Tunnel 频繁断连、握手超时
在代理或受限网络环境中，Cloudflare 默认 QUIC（UDP 7844）常被丢包。使用本项目的内置启动命令（`--quick-tunnel` / `--named-tunnel` / `--tunnel-token` / `--tunnel-token-env`）会自动传入 `--protocol http2 --no-autoupdate` 强制走 TCP HTTP/2 通道，稳定性显著提升。

---

## 本地开发与测试

```powershell
# Windows
uv venv .venv
uv pip install --python .\.venv\Scripts\python.exe -e ".[dev]"
.\.venv\Scripts\pytest.exe -v
```

```bash
# macOS / Linux
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/pytest -v
```

## License

[MIT](./LICENSE) © 2026 zaixiakongyiji
