# gemini-web-local-mcp

将 **Gemini 网页端 / 手机端（含 `@Deep research`）** 安全桥接到本机开发环境的 **Streamable HTTP（`2025-11-25`）MCP 服务**。

无需 OAuth 复杂配置、无需重启即可热增删项目工作区，原生适配 Gemini 网页端三档 `ToolAnnotations` 审批模型：只读工具零弹窗直通（并允许 `@Deep research` 在后台研究期间自主读取本地源码与项目级 Skill），受控变更工具支持网页端「始终允许」，高危命令与回收站删除保留每次强审批护栏。

---

## 核心特性

- **原生 Streamable HTTP（`2025-11-25`）**：有状态会话模式（`stateless=False`），显式配置 `session_idle_timeout=4200s`（70 分钟）对齐 Google 云端 60 分钟会话复用池；启动前自动递归内联展开所有工具 JSON Schema 中的 `$defs` / `$ref`，杜绝网页端导入报错。
- **白名单工作区 + 免重启热重载**：仅暴露 `workspaces.json` 中显式注册的项目目录，服务按文件 `mtime` 自动热重载配置——使用 CLI `workspace add / remove` 增删项目**无需重启服务，也不会断开 `trycloudflare.com` 临时隧道**。
- **纯项目级 Skill 渐进式加载**：自动扫描每个注册项目内的 `<workspace>/.agents/skills/*/SKILL.md`（兼容 `.agent/skills/`），在 `list_workspaces` 中返回精简 `name + description` 索引，按需由 `load_skill` 加载正文与附属参考文档。**绝不读取 `~/.gemini` 全局目录或任何本机凭据。**
- **CRLF 安全原子补丁引擎**：`read_files` 返回原始字节 `sha256`、`encoding` 与 `CRLF`/`LF` 换行符；`apply_patch` 校验乐观锁、做 `LF` 归一化唯一匹配、自动还原原文件换行符与 UTF-8 BOM，并以同目录临时文件 `os.replace` 原子提交（失败整体回滚）。
- **Win32 Job Object 进程树托管**：`run_task` / `run_command` 绑定 Win32 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）并重定向输出到临时日志文件，采用 Wait-Then-Background（≤40s）+ `poll_job` 增量轮询，彻底解决孙进程孤儿锁文件与管道继承死锁。
- **自包含离屏窗口截图**：纯 `ctypes` + `Pillow` 实现 Win32 `PrintWindow` 客户区离屏捕获，无 `mss` 全屏回退、内置密码管理器/IM/隐私标签页黑名单，防止跨窗口泄密。
- **`@Deep research` 闭环**：后台研究期间可零弹窗调用全部 8 个只读工具读源码、查 Git 与加载项目 Skill，研究结束后通过 `submit_research_report` 将完整 Markdown 报告与引用元数据落盘到本地收件箱。

---

## 整体架构

```mermaid
flowchart LR
    subgraph Cloud["Google Cloud (Gemini Web / Mobile / Deep Research)"]
        Web["Gemini Chat (@Gemini Web Local MCP)"]
        DR["@Deep research (自主调用只读工具 & 回传报告)"]
    end

    subgraph Tunnel["HTTPS Ingress"]
        CF["Cloudflare Quick Tunnel / Named Tunnel"]
    end

    subgraph Bridge["gemini-web-local-mcp (127.0.0.1:18765)"]
        ASGI["纯 ASGI 密钥路由 (/mcp/256-bit-secret) & 回环 /health & 脱敏审计"]
        SM["StreamableHTTPSessionManager (stateless=False, idle_timeout=4200s)"]
        Schema["Schema $defs 递归内联 & 60K 输出截断"]
        WS["WorkspaceRegistry (workspaces.json mtime 热重载)"]
        PS["ProjectSkills (<workspace>/.agents/skills)"]
        FS["工作区沙箱 & CRLF 原子补丁引擎"]
        Exec["Win32 Job Object 进程树 & 文件增量轮询"]
        Vis["Win32 PrintWindow 离屏截图 (隐私黑名单)"]
        Rep["Deep Research Markdown 落盘收件箱"]
    end

    Web --> CF
    DR --> CF
    CF --> ASGI --> SM --> Schema --> WS
    WS --> PS
    WS --> FS
    WS --> Exec
    Schema --> Vis
    WS --> Rep
```

---

## 3 分钟快速上手（`trycloudflare.com` 临时隧道）

### 环境要求

- Python `>= 3.11`（推荐使用 [`uv`](https://docs.astral.sh/uv/)）
- Windows 10/11（进程树托管与离屏窗口截图针对 Windows 原生优化；核心文件、Git、Skill 与协议能力跨平台兼容）
- [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)（支持 `winget install Cloudflare.cloudflared`，或手动放入仓库内 `.tools/cloudflared.exe`）
- 可选：[`ripgrep (rg)`](https://github.com/BurntSushi/ripgrep)（未安装时 `search_code` 会自动回退到 `git grep` 或纯 Python UTF-8 扫描）

### 第 1 步：安装依赖

```powershell
git clone https://github.com/zaixiakongyiji/gemini-web-local-mcp.git
cd gemini-web-local-mcp

uv venv .venv
uv pip install --python .\.venv\Scripts\python.exe -e .
```

### 第 2 步：初始化配置并注册本地项目

```powershell
# 生成本地 workspaces.json 与 256-bit .bridge_secret（均已加入 .gitignore）
.\.venv\Scripts\gemini-web-local-mcp.exe init

# 注册一个允许 Gemini 访问的本地项目目录（可重复添加多个）
.\.venv\Scripts\gemini-web-local-mcp.exe workspace add demo C:\Projects\demo-app `
    --description "Demo web application" --default
```

### 第 3 步：一键拉起本地服务与临时 HTTPS 隧道

```powershell
.\scripts\start_quick_tunnel.ps1
```

或直接通过 CLI 启动：

```powershell
.\.venv\Scripts\gemini-web-local-mcp.exe serve --quick-tunnel --port 18765
```

> 内置启动器默认附带 `--protocol http2 --no-autoupdate`，在代理/受限网络环境下比默认 QUIC 更稳定。

启动成功后，终端会高亮打印完整连接串，形如：

```text
https://<random-subdomain>.trycloudflare.com/mcp/<256-bit-secret>
```

### 第 4 步：在 Gemini 网页端添加自定义连接器

1. 打开 `https://gemini.google.com/app`，进入 **设置（Settings） → 连接器（Connectors / Apps） → `+ Custom`（添加自定义 MCP）**。
2. **名称** 填写 `Gemini Web Local MCP`。
3. **服务器地址（URL）** 粘贴终端输出的完整 `https://*.trycloudflare.com/mcp/<secret>`。
4. **身份验证（Auth）** 选择 **None / 无**（鉴权由 256-bit 高熵密钥路径完成）。
5. 保存后即可看到全部 **16 个工具**同步成功。打开新对话，在输入框挂载 `@Gemini Web Local MCP`（或直接让 Gemini 查看已注册工作区）即可开始协作。

---

## 工作区热管理（免重启增删项目）

`WorkspaceRegistry` 在每次工具调用前检查 `workspaces.json` 的 `mtime`。服务运行期间，你可以在**另一个终端**随时管理项目白名单，无需重启服务，也**不会断开当前的 `trycloudflare.com` 隧道**：

```powershell
# 添加新项目
.\.venv\Scripts\gemini-web-local-mcp.exe workspace add backend C:\Projects\api-server `
    --description "FastAPI backend service"

# 查看当前已注册工作区（含默认标记与预设任务数）
.\.venv\Scripts\gemini-web-local-mcp.exe workspace list

# 移除项目（立即从网页端隔离）
.\.venv\Scripts\gemini-web-local-mcp.exe workspace remove backend
```

你也可以直接编辑 `workspaces.json`（参考 [`workspaces.example.json`](./workspaces.example.json)）为某个项目配置预设 `tasks`（供低摩擦的 `run_task` 调用，支持网页端「始终允许」）：

```json
{
  "default_workspace": "demo",
  "reports_dir": "reports",
  "max_output_chars": 60000,
  "allow_git_push": false,
  "workspaces": {
    "demo": {
      "path": "C:/Projects/demo-app",
      "description": "Demo application workspace",
      "tasks": {
        "test": ["pytest", "-q"],
        "lint": ["ruff", "check", "."]
      }
    }
  }
}
```

---

## 项目级 `.agents/skills` 渐进式加载

如果你的项目目录下包含符合 Agent Skills 规范的说明文件：

```text
<workspace>/
└── .agents/
    └── skills/
        └── build-guide/
            ├── SKILL.md
            └── release-checklist.md
```

（同时兼容 `<workspace>/.agent/skills/*/SKILL.md`，同名时 `.agents` 优先）

在 `SKILL.md` 顶部提供标准的 YAML frontmatter：

```markdown
---
name: build-guide
description: 本地构建、测试命令与发布核对流程
---

# 构建与测试规范
...
```

运行机制：

1. Gemini 调用零弹窗的 `list_workspaces()` 时，每个工作区都会附带精简的 `project_skills: [{name, description}]` 索引，避免开局塞入大段无关上下文。
2. 当任务命中某个 Skill，Gemini 零弹窗调用 `load_skill(workspace="demo", name="build-guide")` 获取 `SKILL.md` 全文及同目录附属文件列表；如需进一步阅读参考资料，可传 `relative_file="release-checklist.md"`。
3. 所有路径严格限制在命中的 `<skill_dir>` 之内，经过软链接与敏感文件检查，**完全不触碰用户全局目录（如 `~/.gemini`）**。

---

## 与 `@Deep research` 联动

Gemini 网页端的 `@Deep research` 在后台研究阶段能够自主调用标注为 `readOnlyHint=True` 的只读 MCP 工具：

1. 在对话中同时启用 `@Deep research`（或在研究提示词中告知目标工作区别名），Deep Research 会**零弹窗**调用 `list_workspaces`、`load_skill`、`list_dir`、`search_code`、`read_files`、`git_inspect` 深入分析你的本地代码架构与文档。
2. 研究完成后，只需让 Gemini 调用 `submit_research_report`，即可将完整 Markdown 报告与引用源元数据（`.md` + `.meta.json`）自动落盘到 `reports/` 或指定工作区子目录，方便后续由本地编码代理继续执行。

---

## 16 个工具权限分级表

| 权限分层与 `ToolAnnotations` | 工具名 | 功能与安全边界 |
|---|---|---|
| **只读感知层（8 个）**<br>`readOnlyHint=True`<br>`destructiveHint=False`<br>零弹窗静默直通，支持 `@Deep research` 自主调用 | `list_workspaces` | 列出已注册工作区别名、说明、当前 Git 分支、预设 `tasks` 与项目级 `project_skills` 摘要 |
| | `load_skill` | 读取指定工作区内 `.agents/skills/<name>/SKILL.md` 或同目录附属参考文档 |
| | `list_dir` | 限深度目录树浏览（默认折叠 `.git`、`node_modules`、`.venv`、`__pycache__`、`dist`、`target` 等） |
| | `search_code` | 代码正则/文本检索：自动发现 `rg`（`config` → `PATH` → IDE 内置 `@vscode/ripgrep`），依次回退 `git grep` 与纯 Python UTF-8 扫描 |
| | `read_files` | 单次批量读取多个文件或指定行区间，返回带行号文本、原始字节 `sha256`、`encoding` 与 `CRLF`/`LF` |
| | `git_inspect` | `shell=False` + `--` 参数隔离，安全查询 `status`、`diff`、`log`、`show`、`branches` |
| | `poll_job` | 按 `job_id` + 字节 `offset` 阻塞最多 `30s` 拉取后台任务增量日志 |
| | `window_screenshot` | `action="list" \| "capture"`；Win32 `PrintWindow` 离屏截取非敏感桌面窗口，返回图文 `CallToolResult` |
| **受控变更层（5 个）**<br>`readOnlyHint=False`<br>`destructiveHint=False`<br>网页端支持「始终允许」 | `apply_patch` | 多文件多 hunk 原子补丁：校验 `expected_sha256`、`LF` 归一化唯一匹配、保持原 `CRLF`/`LF` 与 BOM，失败整体回滚 |
| | `write_file` | 创建新文件，或凭 `overwrite=True` + `expected_sha256` 原子覆写现有文件 |
| | `run_task` | 仅允许执行 `workspaces.json` 中预设的 `tasks` 命令（Wait-Then-Background ≤40s） |
| | `git_mutate` | 显式文件列表 `stage`（硬禁 `.` / `-A` / `--all`）、`unstage`、`commit`、`create_branch`、`switch_branch`；硬禁 `reset`/`restore`/`checkout --`/`clean`/`rebase`/`--amend`；默认禁 `push` |
| | `submit_research_report` | 将 Markdown 报告（≤2 MB）与引用元数据写入 `reports_dir` 或指定工作区子目录 |
| **高危执行与回收站层（3 个）**<br>`readOnlyHint=False`<br>`destructiveHint=True`<br>每次网页/手机端强审批 | `run_command` | 在指定工作区根目录执行任意命令（Win32 Job Object 进程树托管 + Wait-Then-Background ≤40s） |
| | `control_job` | `action="kill" \| "status"`，通过 `TerminateJobObject` 一键终止整棵进程树 |
| | `delete_path` | 严禁物理删除，仅通过 `send2trash` 移入系统回收站 |

---

## 安全防线一览

- **256-bit 路径密钥 + 静默 404**：密钥存储在 `.bridge_secret`（已 gitignore），支持 `--rotate-secret` 随时轮换；路径校验使用 `hmac.compare_digest`，错路径直接返回空 body `404` 且**不返回 `WWW-Authenticate` 响应头**，降低扫描暴露面。
- **纯回环 `/health`**：仅当直连客户端为 `127.0.0.1` / `::1` 且请求不含 `CF-Connecting-IP` 与 `X-Forwarded-For` 时才返回健康状态，经隧道转发的公网访问一律返回空 `404`。
- **工作区路径沙箱**：阻断 `..` 穿越、软链接/目录联接逃逸（强制 `resolved.is_relative_to(ws_root)`）、Windows 保留设备名（`CON`/`NUL`/`COM1` 等）与 NTFS ADS（`:stream`）；读写双向拦截 `.env`、`.env.*`（放行 `.env.example`）、`*.pem`/`*.key`/`*.pfx`、`id_rsa*`/`id_ed25519*`、`.git/hooks/**`、`.git/config`。
- **离屏截图防泄密**：绝不使用全屏截屏（无 `mss` 依赖），仅捕获目标窗口客户区并检测全黑帧报错，默认过滤密码管理器、常见即时通讯软件及含 `Incognito`/`InPrivate`/`无痕`/`密码`/`Vault` 等敏感标题窗口。
- **输出熔断与脱敏审计**：单次文本输出上限 `60,000` 字符防止撑爆上下文；工具调用与请求事件自动脱敏密钥后写入 `logs/audit.jsonl`。

---

## 常见问题、已知平台边界与排错（Troubleshooting）

### 1. Gemini 网页端冷启动出现 `Could not load your notebooks.` 或自定义连接器暂时不可见
这是 Gemini 网页端在首次打开或长时间闲置后偶尔出现的客户端初始化抖动：
- 刷新 `https://gemini.google.com/app` 页面，等待左侧边栏与连接器列表加载完成后再发起对话；
- 若刚重启了 `trycloudflare.com` 临时隧道，域名会发生变化，请前往 **Settings → Connectors** 更新连接器 URL（使用下方 Cloudflare Named Tunnel 固定域名可彻底避免每次更换 URL）。

### 2. 首次点击「始终允许」后自动续写偶发提示工具未挂载
对受控变更类工具（如 `apply_patch`、`run_task`）点击网页端的 **始终允许（Always allow）** 后，若自动续写的那一轮偶发提示工具未挂载，在当前对话重新输入 `@Gemini Web Local MCP` 再发一次指令即可立即恢复；此后该工具跨全新对话均可免审批静默直通。

### 3. `window_screenshot` 与 Gemini 网页端 `ImageContent` 透传现状
服务端已严格按照 MCP 规范返回 `[TextContent, ImageContent(mimeType="image/jpeg")]`（在支持多模态图片块的标准 MCP 客户端中可直接看图）。但在当前 Gemini 网页端 Custom Connectors 通道下，云端仅向模型透传了 `TextContent` JSON 元数据，会丢弃 `ImageContent` 图片块——待 Google 后续开放网页端 MCP 图片块透传后无需修改代码即可自动生效。

### 4. `window_screenshot` 提示目标窗口已最小化或渲染为全黑帧
出于防跨窗口泄密设计，本工具严格只使用 Win32 `PrintWindow` 离屏抓取单个窗口，**绝不回退到物理全屏截图**。若窗口处于最小化状态或启用了独占硬件加速层，请先在桌面还原/取消最小化目标窗口后重试。

### 5. 端口 `18765` 被占用
改用其他本地端口即可，例如：
```powershell
.\scripts\start_quick_tunnel.ps1 -Port 18766
```

### 6. `trycloudflare.com` 隧道频繁重连或握手超时
确认未使用默认 QUIC（UDP）协议——直接通过 `gemini-web-local-mcp serve --quick-tunnel` 或 `scripts/start_quick_tunnel.ps1` 启动，会自动传入 `--protocol http2 --no-autoupdate` 走 TCP HTTP/2 通道。

---

## 生产进阶：Cloudflare Named Tunnel 固定域名与 Google ASN WAF 加固

如果你希望长期稳定使用固定域名（不再每次重启更换 `trycloudflare.com` URL），推荐切换到 **Cloudflare Named Tunnel** 并配合 WAF 限制仅放行 Google 出站 ASN：

### 1. 创建固定隧道并指向本机服务

```powershell
cloudflared tunnel login
cloudflared tunnel create gemini-local-mcp
cloudflared tunnel route dns gemini-local-mcp mcp.example.com
```

在 `~/.cloudflared/config.yml` 中配置路由：

```yaml
tunnel: <YOUR-TUNNEL-UUID>
credentials-file: C:/Users/<you>/.cloudflared/<YOUR-TUNNEL-UUID>.json
protocol: http2

ingress:
  - hostname: mcp.example.com
    service: http://127.0.0.1:18765
  - service: http_status:404
```

运行服务时通过 `--allowed-hosts` 锁定允许的 `Host` 头（无需 `--quick-tunnel`）：

```powershell
.\.venv\Scripts\gemini-web-local-mcp.exe serve --port 18765 --allowed-hosts mcp.example.com
cloudflared tunnel run gemini-local-mcp
```

### 2. 关闭 Bot Fight Mode（关键）

Cloudflare 免费的 **Bot Fight Mode**（或 **Super Bot Fight Mode**）可能将 Google Cloud 发起的自动化 MCP 请求拦截或返回挑战页，导致 Gemini 连接器握手失败：
- 前往 Cloudflare 控制台 → **Security → Bots**，**关闭 Bot Fight Mode**；
- 或在付费套餐的 **WAF → Custom Rules** 中为路径 `/mcp/*` 配置 `Skip` 规则跳过 Bot 检测与托管挑战。

### 3. 配置 Google ASN WAF 白名单规则

前往 Cloudflare 控制台 → **Security → WAF → Custom Rules → Create rule**，仅放行 Google 官方云端出站 ASN（`15169`、`396982`、`16591`）：

- **Expression（自定义表达式）**：
  ```text
  (http.request.uri.path contains "/mcp/" and not ip.geoip.asnum in {15169 396982 16591})
  ```
- **Action**：`Block`

配合定期轮换密钥（`gemini-web-local-mcp serve --rotate-secret`），即可同时获得网络层 ASN 白名单与 256-bit 应用层高熵路径双重防护。

---

## 本地开发与测试

```powershell
uv venv .venv
uv pip install --python .\.venv\Scripts\python.exe -e ".[dev]"
.\.venv\Scripts\pytest.exe -v
```

## License

[MIT](./LICENSE) © 2026 zaixiakongyiji
