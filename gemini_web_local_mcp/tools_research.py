"""Deep Research 报告落盘 MCP 工具（1 个）。"""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from gemini_web_local_mcp.config import WorkspaceRegistry
from gemini_web_local_mcp.patcher import compute_sha256_bytes
from gemini_web_local_mcp.security import (
    AuditLogger,
    PathTraversalError,
    SensitivePathError,
    has_windows_reserved_name,
    is_sensitive_path,
    resolve_workspace_path,
    truncate_output,
    validate_relative_path_syntax,
)

# 单份报告最大体积限制：2 MB
MAX_REPORT_BYTES = 2 * 1024 * 1024

_CONTROLLED_WRITE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)

_NON_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _dump_json(payload: dict[str, Any], max_chars: int) -> str:
    text = json.dumps(payload, ensure_ascii=False)
    if len(text) <= max_chars:
        return text
    return truncate_output(text, max_chars=max_chars)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """同目录临时文件 + fsync + os.replace 原子写入字节。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def sanitize_report_job_id(raw_job_id: str | None) -> str:
    """清洗报告 job_id，去除路径穿越与非法字符并限制长度。"""
    if raw_job_id and raw_job_id.strip():
        cleaned = _NON_SAFE_ID_RE.sub("-", raw_job_id.strip())
        cleaned = cleaned.strip(".-_")
        cleaned = re.sub(r"-{2,}", "-", cleaned)
        cleaned = cleaned[:80].strip(".-_")
    else:
        cleaned = ""

    if not cleaned or has_windows_reserved_name(cleaned):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        cleaned = f"report-{stamp}-{secrets.token_hex(4)}"
    return cleaned


def register_research_tools(
    mcp: FastMCP,
    registry: WorkspaceRegistry,
    audit_logger: AuditLogger | None = None,
) -> None:
    """注册 `submit_research_report` 工具。"""

    def _audit(tool: str, status: str, workspace: str | None = None, details: dict[str, Any] | None = None) -> None:
        if audit_logger is not None:
            audit_logger.log("tool_call", tool=tool, workspace=workspace, status=status, details=details)

    @mcp.tool(
        name="submit_research_report",
        description=(
            "Save a completed Markdown research report (<= 2 MB) and companion JSON metadata with a sanitized job_id "
            "into the configured reports_dir, or into an optional relative subpath of a registered workspace."
        ),
        annotations=_CONTROLLED_WRITE_ANNOTATIONS,
        structured_output=False,
    )
    def submit_research_report(
        title: str,
        markdown_content: str,
        job_id: str | None = None,
        summary: str = "",
        sources: list[str] | None = None,
        tags: list[str] | None = None,
        workspace: str | None = None,
        subpath: str | None = None,
    ) -> str:
        """将网页端生成的 Markdown 研究报告与引用源元数据安全落盘。"""
        cfg = registry.config
        clean_title = title.strip()
        if not clean_title:
            raise ValueError("报告标题 title 不能为空")
        if "\x00" in markdown_content:
            raise ValueError("报告正文不能包含 NUL 字节")

        md_bytes = markdown_content.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
        if not md_bytes.strip():
            raise ValueError("报告正文 markdown_content 不能为空")
        if len(md_bytes) > MAX_REPORT_BYTES:
            raise ValueError(
                f"报告体积超出 2 MB 上限（当前 {len(md_bytes)} 字节，最大 {MAX_REPORT_BYTES} 字节）"
            )

        safe_job_id = sanitize_report_job_id(job_id)
        md_filename = f"{safe_job_id}.md"
        meta_filename = f"{safe_job_id}.meta.json"

        target_workspace: str | None = None
        display_base: Path
        try:
            if workspace and workspace.strip():
                rel_sub = (subpath or "reports").strip()
                resolved_dir = resolve_workspace_path(
                    registry,
                    workspace,
                    rel_sub,
                    allow_missing=True,
                    check_sensitive=True,
                )
                target_dir = resolved_dir.path
                target_workspace = resolved_dir.workspace
                display_base = resolved_dir.workspace_root
            else:
                reports_root = registry.resolve_reports_dir()
                reports_root.mkdir(parents=True, exist_ok=True)
                reports_root_resolved = reports_root.resolve(strict=True)
                if subpath and subpath.strip():
                    rel_posix = validate_relative_path_syntax(subpath)
                    candidate_dir = (
                        reports_root_resolved
                        if str(rel_posix) == "."
                        else (reports_root_resolved / Path(*rel_posix.parts))
                    )
                    resolved_candidate = candidate_dir.resolve(strict=False)
                    if not resolved_candidate.is_relative_to(reports_root_resolved):
                        raise PathTraversalError(f"报告子目录越出 reports_dir 边界: {subpath!r}")
                    target_dir = resolved_candidate
                else:
                    target_dir = reports_root_resolved
                display_base = reports_root_resolved

            target_dir.mkdir(parents=True, exist_ok=True)
            target_dir_resolved = target_dir.resolve(strict=True)
            if not target_dir_resolved.is_relative_to(display_base):
                raise PathTraversalError("解析后的报告目录越界")

            md_path = (target_dir_resolved / md_filename).resolve(strict=False)
            meta_path = (target_dir_resolved / meta_filename).resolve(strict=False)
            if not md_path.is_relative_to(target_dir_resolved) or not meta_path.is_relative_to(target_dir_resolved):
                raise PathTraversalError("目标报告文件路径越界")

            rel_md = md_path.relative_to(display_base).as_posix()
            rel_meta = meta_path.relative_to(display_base).as_posix()
            if is_sensitive_path(rel_md, cfg.sensitive_globs) or is_sensitive_path(rel_meta, cfg.sensitive_globs):
                raise SensitivePathError("目标报告路径命中敏感文件黑名单")

            sha256 = compute_sha256_bytes(md_bytes)
            saved_at = datetime.now(timezone.utc).isoformat()
            metadata: dict[str, Any] = {
                "job_id": safe_job_id,
                "title": clean_title,
                "summary": summary.strip(),
                "sources": list(sources or []),
                "tags": list(tags or []),
                "workspace": target_workspace,
                "saved_at": saved_at,
                "markdown_file": rel_md,
                "size_bytes": len(md_bytes),
                "sha256": sha256,
            }
            meta_bytes = (json.dumps(metadata, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

            _atomic_write_bytes(md_path, md_bytes)
            _atomic_write_bytes(meta_path, meta_bytes)
        except Exception as exc:
            _audit(
                "submit_research_report",
                "error",
                workspace=workspace,
                details={"job_id": safe_job_id, "error": str(exc)},
            )
            raise

        _audit(
            "submit_research_report",
            "ok",
            workspace=target_workspace,
            details={"job_id": safe_job_id, "markdown_file": rel_md, "size_bytes": len(md_bytes)},
        )
        return _dump_json(
            {
                "ok": True,
                "job_id": safe_job_id,
                "title": clean_title,
                "workspace": target_workspace,
                "markdown_file": rel_md,
                "metadata_file": rel_meta,
                "size_bytes": len(md_bytes),
                "sha256": sha256,
                "saved_at": saved_at,
            },
            cfg.max_output_chars,
        )


__all__ = ["MAX_REPORT_BYTES", "register_research_tools", "sanitize_report_job_id"]
