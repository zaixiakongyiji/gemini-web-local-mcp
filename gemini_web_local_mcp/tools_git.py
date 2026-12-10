"""Git 只读检视与受控变更 MCP 工具（2 个）。"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from gemini_web_local_mcp.config import WorkspaceRegistry
from gemini_web_local_mcp.security import (
    AuditLogger,
    resolve_workspace_path,
    truncate_output,
    truncate_output_with_meta,
)

_READONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
_CONTROLLED_WRITE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)

# 严禁通过 git_mutate 执行的历史改写或工作区丢弃命令
_HARD_BLOCKED_GIT_ACTIONS: frozenset[str] = frozenset(
    {
        "reset",
        "restore",
        "checkout",
        "checkout --",
        "clean",
        "rebase",
        "amend",
        "--amend",
        "force_push",
        "force-push",
    }
)

# 严禁在 git_mutate(action="stage") 中使用的通配或全量暂存参数
_FORBIDDEN_STAGE_TOKENS: frozenset[str] = frozenset(
    {
        ".",
        "./",
        ".\\",
        "*",
        "-a",
        "-A",
        "--all",
        "-u",
        "--update",
    }
)

_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/@~^{}-]+$")
_SAFE_REMOTE_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _dump_json(payload: dict[str, Any], max_chars: int) -> str:
    text = json.dumps(payload, ensure_ascii=False)
    if len(text) <= max_chars:
        return text
    return truncate_output(text, max_chars=max_chars)


def _validate_ref(ref: str, label: str = "ref") -> str:
    """校验 Git 引用/分支名，阻断参数注入（禁止以 '-' 开头与空白控制字符）。"""
    cleaned = ref.strip()
    if not cleaned:
        raise ValueError(f"{label} 不能为空")
    if cleaned.startswith("-"):
        raise ValueError(f"非法的 {label} {ref!r}：不能以 '-' 开头")
    if "\x00" in cleaned or ".." in cleaned and label == "branch":
        raise ValueError(f"非法的 {label}: {ref!r}")
    if not _SAFE_REF_RE.match(cleaned):
        raise ValueError(f"非法的 {label} 字符: {ref!r}")
    return cleaned


def _run_git(cwd: Path, args: list[str], timeout: float = 30.0) -> tuple[int, str, str]:
    """统一以 shell=False 执行 git 子进程。"""
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("系统未找到 git 可执行文件")
    proc = subprocess.run(
        [git_bin, *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _resolve_git_paths(
    registry: WorkspaceRegistry,
    workspace_alias: str,
    paths: list[str] | None,
) -> list[str]:
    """将传入路径列表逐一校验为工作区内非敏感相对 POSIX 路径。"""
    if not paths:
        return []
    result: list[str] = []
    for raw in paths:
        item = raw.strip()
        if not item:
            continue
        if item.startswith("-"):
            raise ValueError(f"非法路径参数（不能以 '-' 开头）: {raw!r}")
        resolved = resolve_workspace_path(
            registry,
            workspace_alias,
            item,
            allow_missing=True,
            check_sensitive=True,
        )
        if not resolved.relative_path:
            raise ValueError(f"不能将工作区根目录作为单个文件路径参数: {raw!r}")
        result.append(resolved.relative_path)
    return result


def register_git_tools(
    mcp: FastMCP,
    registry: WorkspaceRegistry,
    audit_logger: AuditLogger | None = None,
) -> None:
    """注册 `git_inspect` 与 `git_mutate` 工具。"""

    def _audit(tool: str, status: str, workspace: str | None = None, details: dict[str, Any] | None = None) -> None:
        if audit_logger is not None:
            audit_logger.log("tool_call", tool=tool, workspace=workspace, status=status, details=details)

    @mcp.tool(
        name="git_inspect",
        description=(
            "Read-only Git inspection inside a registered workspace using shell=False and '--' path isolation. "
            "Supports action='status' | 'diff' | 'log' | 'show' | 'branches'."
        ),
        annotations=_READONLY_ANNOTATIONS,
        structured_output=False,
    )
    def git_inspect(
        action: Literal["status", "diff", "log", "show", "branches"],
        workspace: str | None = None,
        paths: list[str] | None = None,
        ref: str | None = None,
        staged: bool = False,
        limit: int = Field(default=20, ge=1, le=200),
        stat_only: bool = False,
    ) -> str:
        """只读查看指定工作区的 Git 状态、差异、日志、提交详情或分支清单。"""
        cfg = registry.config
        resolved_ws = resolve_workspace_path(registry, workspace, "", allow_missing=False, check_sensitive=False)
        ws_root = resolved_ws.workspace_root

        try:
            rel_paths = _resolve_git_paths(registry, resolved_ws.workspace, paths)
            safe_ref = _validate_ref(ref, "ref") if (ref and ref.strip()) else None

            args: list[str]
            if action == "status":
                args = ["status", "--short", "--branch"]
                if rel_paths:
                    args.extend(["--", *rel_paths])
            elif action == "diff":
                args = ["diff", "--no-color"]
                if staged:
                    args.append("--staged")
                if stat_only:
                    args.append("--stat")
                if safe_ref:
                    args.append(safe_ref)
                if rel_paths:
                    args.extend(["--", *rel_paths])
            elif action == "log":
                clamped_limit = max(1, min(int(limit), 200))
                args = [
                    "log",
                    f"-n{clamped_limit}",
                    "--date=iso",
                    "--pretty=format:%h | %ad | %an | %s",
                ]
                if safe_ref:
                    args.append(safe_ref)
                if rel_paths:
                    args.extend(["--", *rel_paths])
            elif action == "show":
                args = ["show", "--no-color"]
                if stat_only:
                    args.append("--stat")
                else:
                    args.extend(["--stat", "--patch"])
                args.append(safe_ref or "HEAD")
                if rel_paths:
                    args.extend(["--", *rel_paths])
            elif action == "branches":
                args = ["branch", "-a", "-v", "--no-color"]
            else:
                raise ValueError(f"不支持的 git_inspect 操作: {action!r}")

            code, stdout, stderr = _run_git(ws_root, args)
        except Exception as exc:
            _audit("git_inspect", "error", workspace=resolved_ws.workspace, details={"action": action, "error": str(exc)})
            raise

        combined = stdout if not stderr else (f"{stdout}\n{stderr}".strip() if stdout else stderr.strip())
        budget = max(1000, cfg.max_output_chars - 1024)
        clipped, truncated, _orig = truncate_output_with_meta(combined, max_chars=budget)

        if code != 0:
            _audit(
                "git_inspect",
                "error",
                workspace=resolved_ws.workspace,
                details={"action": action, "exit_code": code},
            )
            raise ValueError(f"git {action} 执行失败（退出码 {code}）: {clipped}")

        _audit(
            "git_inspect",
            "ok",
            workspace=resolved_ws.workspace,
            details={"action": action, "truncated": truncated},
        )
        return _dump_json(
            {
                "workspace": resolved_ws.workspace,
                "action": action,
                "exit_code": code,
                "truncated": truncated,
                "output": clipped,
            },
            cfg.max_output_chars,
        )

    @mcp.tool(
        name="git_mutate",
        description=(
            "Controlled local Git mutations inside a registered workspace. "
            "Allowed actions: 'stage' (requires explicit files list; rejects '.'/'-A'/'--all'), 'unstage', 'commit', "
            "'create_branch', 'switch_branch', and 'push' (ONLY when workspace allow_git_push=True, default False). "
            "Hard-blocks reset, restore, checkout --, clean, rebase, and --amend."
        ),
        annotations=_CONTROLLED_WRITE_ANNOTATIONS,
        structured_output=False,
    )
    def git_mutate(
        action: str,
        workspace: str | None = None,
        files: list[str] | None = None,
        message: str | None = None,
        branch: str | None = None,
        remote: str = "origin",
    ) -> str:
        """执行受控 Git 写操作（显式文件暂存、取消暂存、本地提交、建/切分支；硬禁历史改写与默认禁 push）。"""
        cfg = registry.config
        resolved_ws = resolve_workspace_path(registry, workspace, "", allow_missing=False, check_sensitive=False)
        ws_root = resolved_ws.workspace_root
        act = action.strip().lower()

        try:
            # 1. 硬拦截高危/改写历史指令
            if act in _HARD_BLOCKED_GIT_ACTIONS or "--amend" in act or "checkout --" in act:
                raise ValueError(f"出于安全护栏，禁止执行破坏性或改写历史的 Git 操作: {action!r}")

            if act == "push":
                if not registry.allow_git_push_for(resolved_ws.workspace):
                    raise ValueError(
                        f"工作区 {resolved_ws.workspace!r} 默认禁止 git push（allow_git_push=False）"
                    )
                clean_remote = remote.strip()
                if not clean_remote or clean_remote.startswith("-") or not _SAFE_REMOTE_RE.match(clean_remote):
                    raise ValueError(f"非法的 remote 名称: {remote!r}")
                args = ["push", "--", clean_remote]
                if branch and branch.strip():
                    args.append(_validate_ref(branch, "branch"))
                code, stdout, stderr = _run_git(ws_root, args, timeout=60.0)

            elif act == "stage":
                if not files:
                    raise ValueError("git_mutate(action='stage') 必须提供显式 files 列表")
                for raw in files:
                    stripped = raw.strip()
                    if not stripped or stripped in _FORBIDDEN_STAGE_TOKENS or stripped.startswith("-"):
                        raise ValueError(
                            f"禁止在 stage 中使用通配或全量暂存参数 {raw!r}，请显式列出待暂存文件"
                        )
                rel_files = _resolve_git_paths(registry, resolved_ws.workspace, files)
                if not rel_files:
                    raise ValueError("待暂存文件列表不能为空")
                code, stdout, stderr = _run_git(ws_root, ["add", "--", *rel_files])

            elif act == "unstage":
                if not files:
                    raise ValueError("git_mutate(action='unstage') 必须提供显式 files 列表")
                rel_files = _resolve_git_paths(registry, resolved_ws.workspace, files)
                if not rel_files:
                    raise ValueError("待取消暂存文件列表不能为空")
                # 兼容尚未产生首个提交的仓库（无 HEAD 时使用 rm --cached）
                head_rc, _ho, _he = _run_git(ws_root, ["rev-parse", "--verify", "HEAD"])
                if head_rc == 0:
                    code, stdout, stderr = _run_git(ws_root, ["restore", "--staged", "--", *rel_files])
                else:
                    code, stdout, stderr = _run_git(ws_root, ["rm", "--cached", "--", *rel_files])

            elif act == "commit":
                clean_msg = (message or "").strip()
                if not clean_msg:
                    raise ValueError("git_mutate(action='commit') 必须提供非空提交信息 message")
                code, stdout, stderr = _run_git(ws_root, ["commit", "-m", clean_msg])

            elif act == "create_branch":
                if not branch or not branch.strip():
                    raise ValueError("git_mutate(action='create_branch') 必须提供 branch 名称")
                clean_branch = _validate_ref(branch, "branch")
                chk_rc, _co, chk_err = _run_git(ws_root, ["check-ref-format", "--branch", clean_branch])
                if chk_rc != 0:
                    raise ValueError(f"分支名格式不合法 {clean_branch!r}: {chk_err.strip()}")
                code, stdout, stderr = _run_git(ws_root, ["switch", "-c", clean_branch])

            elif act == "switch_branch":
                if not branch or not branch.strip():
                    raise ValueError("git_mutate(action='switch_branch') 必须提供目标 branch 名称")
                clean_branch = _validate_ref(branch, "branch")
                code, stdout, stderr = _run_git(ws_root, ["switch", clean_branch])

            else:
                raise ValueError(
                    f"不支持的 git_mutate 操作 {action!r}；仅允许: "
                    "stage, unstage, commit, create_branch, switch_branch（以及显式开启后的 push）"
                )
        except Exception as exc:
            _audit("git_mutate", "blocked", workspace=resolved_ws.workspace, details={"action": action, "error": str(exc)})
            raise

        combined = stdout if not stderr else (f"{stdout}\n{stderr}".strip() if stdout else stderr.strip())
        budget = max(1000, cfg.max_output_chars - 1024)
        clipped, truncated, _orig = truncate_output_with_meta(combined, max_chars=budget)

        if code != 0:
            _audit(
                "git_mutate",
                "error",
                workspace=resolved_ws.workspace,
                details={"action": act, "exit_code": code},
            )
            raise ValueError(f"git {act} 执行失败（退出码 {code}）: {clipped}")

        _audit(
            "git_mutate",
            "ok",
            workspace=resolved_ws.workspace,
            details={"action": act, "files": files or [], "branch": branch},
        )
        return _dump_json(
            {
                "workspace": resolved_ws.workspace,
                "action": act,
                "exit_code": code,
                "truncated": truncated,
                "output": clipped,
            },
            cfg.max_output_chars,
        )


__all__ = ["register_git_tools"]
