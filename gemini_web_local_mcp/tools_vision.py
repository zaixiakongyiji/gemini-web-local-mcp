"""自包含 Win32 离屏窗口截图 MCP 工具（1 个）。"""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, ImageContent, TextContent, ToolAnnotations
from pydantic import Field

from gemini_web_local_mcp.config import WorkspaceRegistry
from gemini_web_local_mcp.security import AuditLogger
from gemini_web_local_mcp.win_capture import CaptureError, capture_window, list_windows

_READONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def register_vision_tools(
    mcp: FastMCP,
    registry: WorkspaceRegistry,
    audit_logger: AuditLogger | None = None,
) -> None:
    """注册 `window_screenshot` 离屏截图工具（返回原生 CallToolResult 以透传 ImageContent）。"""

    def _audit(tool: str, status: str, details: dict[str, Any] | None = None) -> None:
        if audit_logger is not None:
            audit_logger.log("tool_call", tool=tool, status=status, details=details)

    @mcp.tool(
        name="window_screenshot",
        description=(
            "List or capture non-sensitive desktop windows offscreen using Win32 PrintWindow (never captures the "
            "full physical screen and filters password managers, messaging apps, and private/incognito titles). "
            "Use action='list' first to find a target hwnd/title, then action='capture' with hwnd or query."
        ),
        annotations=_READONLY_ANNOTATIONS,
        structured_output=False,
    )
    async def window_screenshot(
        action: Literal["list", "capture"] = "list",
        hwnd: int | None = None,
        query: str | None = None,
        max_dim: int = Field(default=1280, ge=256, le=2560),
        quality: int = Field(default=80, ge=30, le=95),
    ) -> CallToolResult:
        """列出非敏感可见窗口或离屏捕获指定窗口客户区 JPEG 图像。"""
        cfg = registry.config
        blocked_procs = cfg.blocked_window_processes
        blocked_titles = cfg.blocked_window_titles

        try:
            if action == "list":
                windows = await asyncio.to_thread(
                    list_windows,
                    filter_text=query or "",
                    blocked_processes=blocked_procs,
                    blocked_titles=blocked_titles,
                )
                _audit("window_screenshot", "ok", details={"action": "list", "count": len(windows)})
                payload = {
                    "ok": True,
                    "action": "list",
                    "count": len(windows),
                    "windows": windows,
                }
                return CallToolResult(
                    content=[TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))]
                )

            if action == "capture":
                meta, jpeg_bytes = await asyncio.to_thread(
                    capture_window,
                    hwnd=hwnd,
                    query=query,
                    max_dim=max_dim,
                    quality=quality,
                    blocked_processes=blocked_procs,
                    blocked_titles=blocked_titles,
                )
                b64_data = base64.b64encode(jpeg_bytes).decode("ascii")
                _audit(
                    "window_screenshot",
                    "ok",
                    details={
                        "action": "capture",
                        "hwnd": meta.get("hwnd"),
                        "process_name": meta.get("process_name"),
                        "size_bytes": len(jpeg_bytes),
                    },
                )
                meta_payload = {"ok": True, "action": "capture", **meta}
                return CallToolResult(
                    content=[
                        TextContent(type="text", text=json.dumps(meta_payload, ensure_ascii=False)),
                        ImageContent(type="image", data=b64_data, mimeType="image/jpeg"),
                    ]
                )

            raise CaptureError("invalid_argument", f"不支持的 action: {action!r}")

        except CaptureError as exc:
            _audit("window_screenshot", "error", details={"action": action, "code": exc.code, "error": exc.message})
            err_payload = {"ok": False, "action": action, **exc.to_dict()}
            return CallToolResult(
                content=[TextContent(type="text", text=json.dumps(err_payload, ensure_ascii=False))],
                isError=True,
            )
        except Exception as exc:
            _audit("window_screenshot", "error", details={"action": action, "error": str(exc)})
            err_payload = {"ok": False, "action": action, "code": "error", "message": str(exc)}
            return CallToolResult(
                content=[TextContent(type="text", text=json.dumps(err_payload, ensure_ascii=False))],
                isError=True,
            )


__all__ = ["register_vision_tools"]
