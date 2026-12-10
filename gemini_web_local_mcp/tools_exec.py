"""本地预设任务、任意命令执行、增量轮询与进程树控制 MCP 工具（4 个）。"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from gemini_web_local_mcp.config import WorkspaceRegistry
from gemini_web_local_mcp.jobs import JobManager
from gemini_web_local_mcp.security import (
    AuditLogger,
    WorkspaceNotFoundError,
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
_DESTRUCTIVE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)


def _dump_json(payload: dict[str, Any], max_chars: int) -> str:
    text = json.dumps(payload, ensure_ascii=False)
    if len(text) <= max_chars:
        return text
    return truncate_output(text, max_chars=max_chars)


def _format_snapshot(
    snapshot_dict: dict[str, Any],
    max_chars: int,
    *,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """裁剪输出字段并过滤不必要字段，构造规范 JSON 响应。"""
    result = dict(snapshot_dict)
    raw_output = str(result.get("output", ""))
    budget = max(1000, max_chars - 1024)
    clipped, was_truncated, _orig = truncate_output_with_meta(raw_output, max_chars=budget)
    result["output"] = clipped
    if was_truncated:
        result["truncated"] = True
    if extra:
        result.update(extra)
    return result


def register_exec_tools(
    mcp: FastMCP,
    registry: WorkspaceRegistry,
    job_manager: JobManager,
    audit_logger: AuditLogger | None = None,
) -> None:
    """注册 `run_task`、`run_command`、`poll_job`、`control_job` 四个执行管理工具。"""

    def _audit(tool: str, status: str, workspace: str | None = None, details: dict[str, Any] | None = None) -> None:
        if audit_logger is not None:
            audit_logger.log("tool_call", tool=tool, workspace=workspace, status=status, details=details)

    @mcp.tool(
        name="run_task",
        description=(
            "Run ONLY a whitelisted preset task configured in workspaces.json for the specified registered workspace "
            "(Wait-Then-Background <= 40s). If the task is still running after wait_sec, returns status='running' and "
            "a job_id for zero-popup incremental polling via poll_job."
        ),
        annotations=_CONTROLLED_WRITE_ANNOTATIONS,
        structured_output=False,
    )
    async def run_task(
        task: str,
        workspace: str | None = None,
        wait_sec: float = Field(default=25.0, ge=0.0, le=40.0),
    ) -> str:
        """执行工作区白名单中登记的预设任务（Wait-Then-Background）。"""
        cfg = registry.config
        task_name = task.strip()
        if not task_name:
            raise ValueError("预设任务名 task 不能为空")

        try:
            alias, entry, _ws_root = registry.resolve_workspace_entry(workspace)
        except KeyError as exc:
            _audit("run_task", "error", workspace=workspace, details={"task": task_name, "error": str(exc)})
            raise WorkspaceNotFoundError(str(exc)) from exc

        if task_name not in entry.tasks:
            available = ", ".join(sorted(entry.tasks.keys())) or "<未配置预设任务>"
            msg = f"工作区 {alias!r} 未配置预设任务 {task_name!r}；可用预设任务: {available}"
            _audit("run_task", "blocked", workspace=alias, details={"task": task_name, "error": msg})
            raise ValueError(msg)

        task_cfg = entry.tasks[task_name]
        try:
            resolved_cwd = resolve_workspace_path(
                registry,
                alias,
                task_cfg.cwd or "",
                allow_missing=False,
                check_sensitive=False,
            )
            if not resolved_cwd.path.is_dir():
                raise NotADirectoryError(f"预设任务工作目录不存在或不是目录: {task_cfg.cwd!r}")

            clamped_wait = max(0.0, min(float(wait_sec), 40.0))
            snapshot = await asyncio.to_thread(
                job_manager.start_job,
                workspace=alias,
                cwd=resolved_cwd.path,
                command=task_cfg.command,
                argv=task_cfg.argv,
                wait_sec=clamped_wait,
                max_wait_sec=40.0,
                max_initial_bytes=cfg.max_output_chars,
            )
        except Exception as exc:
            _audit("run_task", "error", workspace=alias, details={"task": task_name, "error": str(exc)})
            raise

        payload = _format_snapshot(
            snapshot.to_dict(),
            cfg.max_output_chars,
            extra={"task": task_name, "cwd": resolved_cwd.relative_path or "."},
        )
        _audit(
            "run_task",
            "ok",
            workspace=alias,
            details={"task": task_name, "job_id": snapshot.job_id, "status": snapshot.status, "exit_code": snapshot.exit_code},
        )
        return _dump_json(payload, cfg.max_output_chars)

    @mcp.tool(
        name="run_command",
        description=(
            "Run an arbitrary shell command inside a registered workspace using Win32 Job Object process-tree "
            "isolation and Wait-Then-Background (wait_sec <= 40s). If still running after wait_sec, returns "
            "status='running', job_id, and next_offset for zero-popup polling via poll_job."
        ),
        annotations=_DESTRUCTIVE_ANNOTATIONS,
        structured_output=False,
    )
    async def run_command(
        command: str,
        workspace: str | None = None,
        cwd: str = "",
        wait_sec: float = Field(default=25.0, ge=0.0, le=40.0),
    ) -> str:
        """在指定工作区根目录（或子目录）执行任意命令，支持 Wait-Then-Background 与进程树托管。"""
        cfg = registry.config
        if not command or not command.strip():
            raise ValueError("执行命令 command 不能为空")

        try:
            resolved_cwd = resolve_workspace_path(
                registry,
                workspace,
                cwd,
                allow_missing=False,
                check_sensitive=False,
            )
            if not resolved_cwd.path.is_dir():
                raise NotADirectoryError(f"目标工作目录不是目录: {cwd or '.'}")

            clamped_wait = max(0.0, min(float(wait_sec), 40.0))
            snapshot = await asyncio.to_thread(
                job_manager.start_job,
                workspace=resolved_cwd.workspace,
                cwd=resolved_cwd.path,
                command=command,
                wait_sec=clamped_wait,
                max_wait_sec=40.0,
                max_initial_bytes=cfg.max_output_chars,
            )
        except Exception as exc:
            _audit("run_command", "error", workspace=workspace, details={"error": str(exc)})
            raise

        payload = _format_snapshot(
            snapshot.to_dict(),
            cfg.max_output_chars,
            extra={"cwd": resolved_cwd.relative_path or "."},
        )
        _audit(
            "run_command",
            "ok",
            workspace=resolved_cwd.workspace,
            details={"job_id": snapshot.job_id, "status": snapshot.status, "exit_code": snapshot.exit_code},
        )
        return _dump_json(payload, cfg.max_output_chars)

    @mcp.tool(
        name="poll_job",
        description=(
            "Poll incremental output from a background job started by run_task or run_command by job_id and byte "
            "offset, blocking up to wait_sec (<= 30s) until new output arrives or the job exits."
        ),
        annotations=_READONLY_ANNOTATIONS,
        structured_output=False,
    )
    async def poll_job(
        job_id: str,
        offset: int = Field(default=0, ge=0),
        wait_sec: float = Field(default=20.0, ge=0.0, le=30.0),
    ) -> str:
        """按 job_id 与字节 offset 阻塞最多 30 秒拉取后台任务增量日志。"""
        cfg = registry.config
        clean_id = job_id.strip()
        if not clean_id:
            raise ValueError("job_id 不能为空")

        clamped_wait = max(0.0, min(float(wait_sec), 30.0))
        clamped_offset = max(0, int(offset))
        try:
            poll_res = await asyncio.to_thread(
                job_manager.poll_job,
                clean_id,
                offset=clamped_offset,
                wait_sec=clamped_wait,
                max_wait_sec=30.0,
                max_bytes=cfg.max_output_chars,
            )
        except Exception as exc:
            _audit("poll_job", "error", details={"job_id": clean_id, "error": str(exc)})
            raise

        data = poll_res.to_dict()
        budget = max(1000, cfg.max_output_chars - 1024)
        clipped, was_truncated, _orig = truncate_output_with_meta(str(data.get("output", "")), max_chars=budget)
        data["output"] = clipped
        data["truncated"] = was_truncated
        _audit(
            "poll_job",
            "ok",
            details={"job_id": clean_id, "status": poll_res.status, "next_offset": poll_res.next_offset},
        )
        return _dump_json(data, cfg.max_output_chars)

    @mcp.tool(
        name="control_job",
        description=(
            "Inspect or terminate a background job managed by JobManager. "
            "action='status' inspects a specific job_id (or lists all jobs when omitted); "
            "action='kill' terminates the entire process tree via Win32 Job Object / process group."
        ),
        annotations=_DESTRUCTIVE_ANNOTATIONS,
        structured_output=False,
    )
    async def control_job(
        action: Literal["kill", "status"],
        job_id: str | None = None,
    ) -> str:
        """查询后台任务状态或一键终止整棵任务进程树。"""
        cfg = registry.config
        try:
            if action == "status":
                if job_id and job_id.strip():
                    snap = await asyncio.to_thread(job_manager.get_status, job_id.strip())
                    payload = _format_snapshot(snap.to_dict(), cfg.max_output_chars)
                else:
                    jobs = await asyncio.to_thread(job_manager.list_jobs)
                    payload = {
                        "action": "status",
                        "count": len(jobs),
                        "jobs": [
                            {
                                "job_id": j.job_id,
                                "workspace": j.workspace,
                                "status": j.status,
                                "pid": j.pid,
                                "exit_code": j.exit_code,
                                "elapsed_sec": j.elapsed_sec,
                            }
                            for j in jobs
                        ],
                    }
            elif action == "kill":
                if not job_id or not job_id.strip():
                    raise ValueError("control_job(action='kill') 必须提供 job_id")
                snap = await asyncio.to_thread(job_manager.kill_job, job_id.strip())
                payload = _format_snapshot(snap.to_dict(), cfg.max_output_chars)
            else:
                raise ValueError(f"不支持的 control_job 操作: {action!r}")
        except Exception as exc:
            _audit("control_job", "error", details={"action": action, "job_id": job_id, "error": str(exc)})
            raise

        _audit("control_job", "ok", details={"action": action, "job_id": job_id})
        return _dump_json(payload, cfg.max_output_chars)


__all__ = ["register_exec_tools"]
