"""FastMCP Streamable HTTP（2025-11-25）服务组装与零缓冲纯 ASGI 密钥路由中间件。"""

from __future__ import annotations

import hmac
import json
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings

from gemini_web_local_mcp import __version__
from gemini_web_local_mcp.config import WorkspaceRegistry, normalize_public_hostname
from gemini_web_local_mcp.jobs import JobManager
from gemini_web_local_mcp.schema_utils import flatten_fastmcp_tool_schemas
from gemini_web_local_mcp.security import AuditLogger
from gemini_web_local_mcp.tools_exec import register_exec_tools
from gemini_web_local_mcp.tools_fs import register_fs_tools
from gemini_web_local_mcp.tools_git import register_git_tools
from gemini_web_local_mcp.tools_research import register_research_tools

# 对齐 Google 云端 60 分钟 Mcp-Session-Id 复用池并留出 10 分钟安全余量
SESSION_IDLE_TIMEOUT_SECONDS = 4200.0

SERVER_INSTRUCTIONS = (
    "Gemini Web Local MCP bridges Gemini Web/Mobile and @Deep research to explicitly registered local "
    "development workspaces on the user's machine. "
    "During @Deep research runs, only the 7 readOnlyHint=True tools are mounted for read-only inspection of "
    "local code, Git history, and project skills. "
    "Workflow guidelines: "
    "(1) Start by calling list_workspaces() to see registered workspace aliases, current Git branches, preset tasks, "
    "and each project's .agents/skills summaries (list_workspaces reloads workspaces.json live without restart). "
    "(2) Always pass the explicit workspace alias on subsequent calls when multiple workspaces exist. "
    "(3) If a workspace lists relevant project_skills, call load_skill(workspace, name) before editing or running builds. "
    "(4) Prefer batching file reads with read_files and applying atomic edits via apply_patch using the exact sha256 "
    "returned by read_files. "
    "(5) For builds and tests, prefer run_task (whitelisted preset tasks) over run_command; if a command returns "
    "status='running' with a job_id, use zero-popup poll_job(job_id, offset) until completion. "
    "(6) In normal chats or follow-up turns after a completed Deep Research report, call submit_research_report "
    "to save the full Markdown report and companion .meta.json metadata (title, summary, sources, tags, sha256) "
    "into reports_dir or a workspace subpath."
)

ASGIApp = Callable[[dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]], Awaitable[None]]

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1"})
_DEFAULT_LOOPBACK_ALLOWED_HOSTS: tuple[str, ...] = (
    "127.0.0.1",
    "127.0.0.1:*",
    "localhost",
    "localhost:*",
    "[::1]",
    "[::1]:*",
)
_PROXY_HEADER_NAMES: frozenset[bytes] = frozenset({b"cf-connecting-ip", b"x-forwarded-for"})


async def _send_empty_404(send: Callable[[dict[str, Any]], Awaitable[None]]) -> None:
    """发送静默空体 404（绝不附带 WWW-Authenticate 等暴露鉴权形态的响应头）。"""
    await send(
        {
            "type": "http.response.start",
            "status": 404,
            "headers": [(b"content-length", b"0")],
        }
    )
    await send({"type": "http.response.body", "body": b"", "more_body": False})


async def _send_json_200(send: Callable[[dict[str, Any]], Awaitable[None]], payload: dict[str, Any]) -> None:
    """发送标准 UTF-8 JSON 200 响应。"""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _resolve_effective_allowed_hosts(
    registry: WorkspaceRegistry,
    *,
    allowed_hosts: list[str] | None,
    public_hostname: str | None,
) -> list[str]:
    """合并计算 DNS Rebinding 允许主机列表（自定义域名自动锁定并保留本机回环访问）。"""
    normalized_override = normalize_public_hostname(public_hostname)
    if allowed_hosts is not None:
        hosts = [h.strip() for h in allowed_hosts if h and h.strip()]
        effective_public = normalized_override
    else:
        hosts = [h.strip() for h in registry.config.allowed_hosts if h and h.strip()]
        effective_public = (
            normalized_override
            if normalized_override is not None
            else registry.config.public_hostname
        )

    if effective_public:
        merged: list[str] = []
        for item in [*hosts, effective_public, *_DEFAULT_LOOPBACK_ALLOWED_HOSTS]:
            if item not in merged:
                merged.append(item)
        return merged
    return hosts


def _build_transport_security(allowed_hosts: list[str] | None) -> TransportSecuritySettings:
    """根据配置构建 DNS Rebinding 保护策略（默认放行临时隧道域名，固定域名可显式锁定）。"""
    cleaned = [h.strip() for h in (allowed_hosts or []) if h and h.strip()]
    if cleaned:
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=cleaned,
        )
    return TransportSecuritySettings(enable_dns_rebinding_protection=False)


def create_mcp_server(
    registry: WorkspaceRegistry,
    *,
    secret: str | None = None,
    job_manager: JobManager | None = None,
    audit_logger: AuditLogger | None = None,
    allowed_hosts: list[str] | None = None,
    public_hostname: str | None = None,
) -> FastMCP:
    """组装注册全部 15 个工具、扁平化 Schema 且预置 4200s 会话池的 FastMCP 实例。"""
    effective_secret = secret if (secret is not None and secret.strip()) else registry.get_secret()
    effective_job_manager = job_manager if job_manager is not None else JobManager()
    effective_audit_logger = (
        audit_logger
        if audit_logger is not None
        else AuditLogger(registry.resolve_audit_log_path(), secrets_to_mask=[effective_secret])
    )
    effective_audit_logger.add_secret(effective_secret)

    effective_allowed_hosts = _resolve_effective_allowed_hosts(
        registry,
        allowed_hosts=allowed_hosts,
        public_hostname=public_hostname,
    )
    transport_security = _build_transport_security(effective_allowed_hosts)

    mcp = FastMCP(
        "Gemini Web Local MCP",
        instructions=SERVER_INSTRUCTIONS,
        streamable_http_path=f"/mcp/{effective_secret}",
        stateless_http=False,
        json_response=False,
        transport_security=transport_security,
    )

    # 注册全部 15 个工具（7 只读 + 5 受控变更 + 3 高危）
    register_fs_tools(mcp, registry, effective_audit_logger)
    register_git_tools(mcp, registry, effective_audit_logger)
    register_exec_tools(mcp, registry, effective_job_manager, effective_audit_logger)
    register_research_tools(mcp, registry, effective_audit_logger)

    # 递归内联全部 $defs/$ref 并关闭 outputSchema
    flatten_fastmcp_tool_schemas(mcp)

    # 在调用 streamable_http_app() 前显式预置 session_idle_timeout=4200.0 的会话管理器
    mcp._session_manager = StreamableHTTPSessionManager(
        app=mcp._mcp_server,
        event_store=None,
        retry_interval=None,
        json_response=False,
        stateless=False,
        security_settings=mcp.settings.transport_security,
        session_idle_timeout=SESSION_IDLE_TIMEOUT_SECONDS,
    )

    # 挂载便于 ASGI 包装层与测试检视的内部引用
    mcp._bridge_registry = registry  # type: ignore[attr-defined]
    mcp._bridge_job_manager = effective_job_manager  # type: ignore[attr-defined]
    mcp._bridge_audit_logger = effective_audit_logger  # type: ignore[attr-defined]
    mcp._bridge_secret = effective_secret  # type: ignore[attr-defined]
    return mcp


class SecretPathASGIMiddleware:
    """零 SSE 缓冲纯 ASGI 密钥路由、纯回环 /health 保护与 lifespan 清理包装器。"""

    def __init__(
        self,
        app: ASGIApp,
        *,
        registry: WorkspaceRegistry,
        secret: str,
        job_manager: JobManager,
        audit_logger: AuditLogger,
        mcp: FastMCP,
    ) -> None:
        self.app = app
        self.registry = registry
        self.secret = secret
        self.expected_path_bytes = f"/mcp/{secret}".encode("utf-8")
        self.job_manager = job_manager
        self.audit_logger = audit_logger
        self.mcp = mcp
        self.session_manager = mcp._session_manager

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        scope_type = scope.get("type")

        # 非 HTTP 作用域（特别是 lifespan）必须原样透传，并在退出时清理 JobManager
        if scope_type == "lifespan":
            try:
                await self.app(scope, receive, send)
            finally:
                self.job_manager.shutdown()
            return

        if scope_type != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        method: str = scope.get("method", "")
        client = scope.get("client")
        client_host = client[0] if isinstance(client, (tuple, list)) and client else ""
        header_names = {k.lower() for k, _v in scope.get("headers", [])}

        # 仅允许直连本机回环且不含代理转发头的 /health 请求
        if path == "/health":
            is_loopback = client_host in _LOOPBACK_HOSTS
            has_proxy_headers = bool(header_names & _PROXY_HEADER_NAMES)
            if is_loopback and not has_proxy_headers:
                await _send_json_200(
                    send,
                    {
                        "status": "ok",
                        "version": __version__,
                        "workspaces": len(self.registry.list_workspaces()),
                    },
                )
                return

            self.audit_logger.log(
                "http_health_blocked",
                status="blocked",
                details={"method": method, "client": client_host, "has_proxy_headers": has_proxy_headers},
            )
            await _send_empty_404(send)
            return

        # 使用常量时间比较校验 /mcp/<secret>，错路径直接静默空 404
        path_bytes = path.encode("utf-8", errors="ignore")
        if not hmac.compare_digest(path_bytes, self.expected_path_bytes):
            self.audit_logger.log(
                "http_auth_rejected",
                status="rejected",
                details={"method": method, "path": path, "client": client_host},
            )
            await _send_empty_404(send)
            return

        # 零缓冲透传 SSE 与 JSON-RPC 流，仅轻量观测 HTTP 起始状态码写入脱敏审计
        status_holder: list[int] = []

        async def _observing_send(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                status_holder.append(int(message.get("status", 0)))
            await send(message)

        try:
            await self.app(scope, receive, _observing_send)
        finally:
            self.audit_logger.log(
                "http_mcp_request",
                status="ok" if (status_holder and status_holder[0] < 400) else "error",
                details={
                    "method": method,
                    "path": path,
                    "http_status": status_holder[0] if status_holder else None,
                },
            )


def create_asgi_app(
    registry: WorkspaceRegistry,
    secret: str | None = None,
    *,
    job_manager: JobManager | None = None,
    audit_logger: AuditLogger | None = None,
    allowed_hosts: list[str] | None = None,
    public_hostname: str | None = None,
    mcp: FastMCP | None = None,
) -> SecretPathASGIMiddleware:
    """构建可直接交由 Uvicorn 运行的纯 ASGI 应用。"""
    if mcp is None:
        mcp = create_mcp_server(
            registry,
            secret=secret,
            job_manager=job_manager,
            audit_logger=audit_logger,
            allowed_hosts=allowed_hosts,
            public_hostname=public_hostname,
        )

    effective_secret: str = (
        secret
        if (secret is not None and secret.strip())
        else getattr(mcp, "_bridge_secret", None) or registry.get_secret()
    )
    effective_job_manager: JobManager = (
        job_manager
        if job_manager is not None
        else getattr(mcp, "_bridge_job_manager", None) or JobManager()
    )
    effective_audit_logger: AuditLogger = (
        audit_logger
        if audit_logger is not None
        else getattr(mcp, "_bridge_audit_logger", None)
        or AuditLogger(registry.resolve_audit_log_path(), secrets_to_mask=[effective_secret])
    )
    effective_audit_logger.add_secret(effective_secret)

    # 若外部传入自定义 mcp 且尚未注入 session_manager，在此兜底预置 4200s 会话池
    if getattr(mcp, "_session_manager", None) is None:
        mcp._session_manager = StreamableHTTPSessionManager(
            app=mcp._mcp_server,
            event_store=None,
            retry_interval=None,
            json_response=False,
            stateless=False,
            security_settings=mcp.settings.transport_security,
            session_idle_timeout=SESSION_IDLE_TIMEOUT_SECONDS,
        )

    inner_app = mcp.streamable_http_app()
    return SecretPathASGIMiddleware(
        inner_app,
        registry=registry,
        secret=effective_secret,
        job_manager=effective_job_manager,
        audit_logger=effective_audit_logger,
        mcp=mcp,
    )


__all__ = [
    "SERVER_INSTRUCTIONS",
    "SESSION_IDLE_TIMEOUT_SECONDS",
    "SecretPathASGIMiddleware",
    "create_asgi_app",
    "create_mcp_server",
]
