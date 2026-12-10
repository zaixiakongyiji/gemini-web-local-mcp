"""文件系统、工作区浏览、项目级 Skill 加载、代码检索与原子补丁 MCP 工具（8 个）。"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field
from send2trash import send2trash

from gemini_web_local_mcp.config import WorkspaceRegistry
from gemini_web_local_mcp.patcher import (
    PatchHunk,
    ResolvedFilePatch,
    apply_multi_file_patches,
    is_binary_bytes,
    read_file_with_meta,
    write_file_atomic,
)
from gemini_web_local_mcp.project_skills import discover_project_skills, read_project_skill
from gemini_web_local_mcp.security import (
    AuditLogger,
    PathTraversalError,
    SecurityError,
    is_sensitive_path,
    resolve_workspace_path,
    truncate_output,
    truncate_output_with_meta,
)

# 目录树与代码检索默认折叠的大型构建/依赖目录
FOLDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "target",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
        ".next",
        ".nuxt",
    }
)

# 纯 Python 检索兜底的单文件大小上限（2 MB）
_PYTHON_SCAN_MAX_FILE_BYTES = 2 * 1024 * 1024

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


class FileReadTarget(BaseModel):
    """批量文件读取目标项。"""

    path: str = Field(description="工作区内的相对文件路径")
    start_line: int | None = Field(default=None, ge=1, description="起始行号（1-based，可选）")
    end_line: int | None = Field(default=None, ge=1, description="结束行号（1-based，可选）")


class FilePatchHunkInput(BaseModel):
    """单个文件内的一段替换补丁。"""

    target: str = Field(description="待替换的原文片段（支持 LF 归一化匹配）")
    replacement: str = Field(description="替换后的新文本片段")
    expected_count: int = Field(default=1, ge=1, description="预期精确匹配次数（默认 1）")


class FilePatchInput(BaseModel):
    """单个文件的原子补丁请求。"""

    path: str = Field(description="工作区内的相对文件路径")
    expected_sha256: str = Field(description="read_files 返回的文件原始字节 SHA-256 摘要")
    hunks: list[FilePatchHunkInput] = Field(min_length=1, description="按顺序应用的替换片段列表")


def _dump_json(payload: dict[str, Any], max_chars: int) -> str:
    """将工具响应序列化为 UTF-8 JSON 字符串并实施字符上限保护。"""
    text = json.dumps(payload, ensure_ascii=False)
    if len(text) <= max_chars:
        return text
    return truncate_output(text, max_chars=max_chars)


def _get_git_branch_summary(ws_root: Path) -> str | None:
    """快速探测工作区当前 Git 分支名（非 Git 仓库或失败时返回 None）。"""
    if not ws_root.is_dir():
        return None
    if not (ws_root / ".git").exists():
        return None
    git_bin = shutil.which("git")
    if not git_bin:
        return None
    try:
        proc = subprocess.run(
            [git_bin, "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(ws_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            timeout=3.0,
        )
        if proc.returncode == 0:
            branch = proc.stdout.strip()
            return branch or None
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _find_ripgrep(configured_path: str | None) -> str | None:
    """按通用顺序探测 ripgrep（配置路径 -> PATH -> 标准 IDE 安装目录，无硬编码个人路径）。"""
    if configured_path:
        cfg_candidate = Path(configured_path).expanduser()
        if cfg_candidate.is_file():
            return str(cfg_candidate)

    in_path = shutil.which("rg")
    if in_path:
        return in_path

    # 在标准环境变量目录中查找 VS Code / Cursor / Antigravity 内置的 @vscode/ripgrep
    if os.name == "nt":
        base_dirs: list[Path] = []
        for env_key in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"):
            raw = os.environ.get(env_key)
            if raw:
                base_dirs.append(Path(raw))

        ide_subpaths = (
            Path("Programs") / "Microsoft VS Code" / "resources" / "app" / "node_modules" / "@vscode" / "ripgrep" / "bin" / "rg.exe",
            Path("Microsoft VS Code") / "resources" / "app" / "node_modules" / "@vscode" / "ripgrep" / "bin" / "rg.exe",
            Path("Programs") / "cursor" / "resources" / "app" / "node_modules" / "@vscode" / "ripgrep" / "bin" / "rg.exe",
            Path("Programs") / "Antigravity" / "resources" / "app" / "node_modules" / "@vscode" / "ripgrep" / "bin" / "rg.exe",
            Path("Antigravity") / "resources" / "app" / "node_modules" / "@vscode" / "ripgrep" / "bin" / "rg.exe",
        )
        for base in base_dirs:
            for rel in ide_subpaths:
                candidate = base / rel
                if candidate.is_file():
                    return str(candidate)

    return None


def _search_with_rg(
    rg_bin: str,
    ws_root: Path,
    search_root: Path,
    query: str,
    *,
    glob: str | None,
    regex: bool,
    case_sensitive: bool,
    max_matches: int,
    sensitive_globs: list[str],
) -> tuple[list[dict[str, Any]], bool]:
    """使用 ripgrep 执行代码搜索，并过滤敏感文件结果。"""
    cmd: list[str] = [
        rg_bin,
        "--line-number",
        "--no-heading",
        "--color",
        "never",
        "--with-filename",
        "--max-filesize",
        "2M",
    ]
    if not regex:
        cmd.append("--fixed-strings")
    if not case_sensitive:
        cmd.append("--ignore-case")
    for folded in sorted(FOLDED_DIR_NAMES):
        cmd.extend(["--glob", f"!{folded}/**"])
    if glob:
        cmd.extend(["--glob", glob])

    rel_target = search_root.relative_to(ws_root).as_posix()
    cmd.extend(["--", query, "." if rel_target in ("", ".") else rel_target])

    proc = subprocess.run(
        cmd,
        cwd=str(ws_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=25.0,
    )
    # ripgrep 返回码 0=有命中，1=无命中，>=2=错误
    if proc.returncode >= 2:
        raise RuntimeError(proc.stderr.strip() or f"rg 执行失败（退出码 {proc.returncode}）")

    matches: list[dict[str, Any]] = []
    truncated = False
    for raw_line in proc.stdout.splitlines():
        parts = raw_line.split(":", 2)
        if len(parts) < 3:
            continue
        file_rel_raw, line_str, snippet = parts
        file_rel = file_rel_raw.replace("\\", "/").lstrip("./")
        if is_sensitive_path(file_rel, sensitive_globs):
            continue
        try:
            line_no = int(line_str)
        except ValueError:
            continue
        if len(matches) >= max_matches:
            truncated = True
            break
        matches.append({"path": file_rel, "line": line_no, "text": snippet[:500]})
    return matches, truncated


def _search_with_git_grep(
    git_bin: str,
    ws_root: Path,
    search_root: Path,
    query: str,
    *,
    glob: str | None,
    regex: bool,
    case_sensitive: bool,
    max_matches: int,
    sensitive_globs: list[str],
) -> tuple[list[dict[str, Any]], bool]:
    """回退方案 1：使用 `git grep` 检索已跟踪文本文件。"""
    cmd: list[str] = [git_bin, "grep", "-n", "-I", "--no-color"]
    if not regex:
        cmd.append("-F")
    if not case_sensitive:
        cmd.append("-i")
    cmd.extend(["-e", query, "--"])

    rel_target = search_root.relative_to(ws_root).as_posix()
    if glob:
        if rel_target not in ("", "."):
            cmd.append(f"{rel_target}/{glob}")
        else:
            cmd.append(glob)
    elif rel_target not in ("", "."):
        cmd.append(rel_target)
    else:
        cmd.append(".")

    proc = subprocess.run(
        cmd,
        cwd=str(ws_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=25.0,
    )
    if proc.returncode >= 2:
        raise RuntimeError(proc.stderr.strip() or f"git grep 执行失败（退出码 {proc.returncode}）")

    matches: list[dict[str, Any]] = []
    truncated = False
    for raw_line in proc.stdout.splitlines():
        parts = raw_line.split(":", 2)
        if len(parts) < 3:
            continue
        file_rel_raw, line_str, snippet = parts
        file_rel = file_rel_raw.replace("\\", "/").lstrip("./")
        if is_sensitive_path(file_rel, sensitive_globs):
            continue
        try:
            line_no = int(line_str)
        except ValueError:
            continue
        if len(matches) >= max_matches:
            truncated = True
            break
        matches.append({"path": file_rel, "line": line_no, "text": snippet[:500]})
    return matches, truncated


def _search_with_python(
    ws_root: Path,
    search_root: Path,
    query: str,
    *,
    glob: str | None,
    regex: bool,
    case_sensitive: bool,
    max_matches: int,
    sensitive_globs: list[str],
) -> tuple[list[dict[str, Any]], bool]:
    """回退方案 2：纯 Python UTF-8 递归扫描。"""
    import fnmatch

    flags = 0 if case_sensitive else re.IGNORECASE
    pattern = re.compile(query if regex else re.escape(query), flags)
    matches: list[dict[str, Any]] = []
    truncated = False

    def _iter_files() -> list[Path]:
        if search_root.is_file():
            return [search_root]
        collected: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(search_root):
            cur_dir = Path(dirpath)
            # 原地裁剪折叠目录与逃逸符号链接
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname in FOLDED_DIR_NAMES:
                    continue
                sub = cur_dir / dname
                try:
                    sub_resolved = sub.resolve(strict=True)
                except OSError:
                    continue
                if not sub_resolved.is_relative_to(ws_root):
                    continue
                rel_dir = sub_resolved.relative_to(ws_root).as_posix()
                if is_sensitive_path(rel_dir, sensitive_globs):
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = cur_dir / fname
                try:
                    fresolved = fpath.resolve(strict=True)
                except OSError:
                    continue
                if not fresolved.is_relative_to(ws_root):
                    continue
                rel = fresolved.relative_to(ws_root).as_posix()
                if is_sensitive_path(rel, sensitive_globs):
                    continue
                if glob and not (fnmatch.fnmatch(fname, glob) or fnmatch.fnmatch(rel, glob)):
                    continue
                collected.append(fresolved)
        return collected

    for fpath in _iter_files():
        try:
            if fpath.stat().st_size > _PYTHON_SCAN_MAX_FILE_BYTES:
                continue
            raw = fpath.read_bytes()
        except OSError:
            continue
        if is_binary_bytes(raw):
            continue
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue

        rel = fpath.relative_to(ws_root).as_posix()
        for line_no, line_text in enumerate(text.splitlines(), start=1):
            if pattern.search(line_text):
                if len(matches) >= max_matches:
                    truncated = True
                    return matches, truncated
                matches.append({"path": rel, "line": line_no, "text": line_text[:500]})

    return matches, truncated


def register_fs_tools(
    mcp: FastMCP,
    registry: WorkspaceRegistry,
    audit_logger: AuditLogger | None = None,
) -> None:
    """注册全部 8 个工作区感知、项目 Skill 与文件读写删工具。"""

    def _audit(tool: str, status: str, workspace: str | None = None, details: dict[str, Any] | None = None) -> None:
        if audit_logger is not None:
            audit_logger.log("tool_call", tool=tool, workspace=workspace, status=status, details=details)

    @mcp.tool(
        name="list_workspaces",
        description=(
            "List all registered local project workspaces (hot-reloaded without restart), including alias, "
            "description, current Git branch, preset tasks, and discovered project-level skills "
            "(.agents/skills/*/SKILL.md). Call this first when starting work on a local project."
        ),
        annotations=_READONLY_ANNOTATIONS,
        structured_output=False,
    )
    def list_workspaces() -> str:
        """返回已注册工作区列表、当前 Git 分支、预设任务及项目级 Skill 摘要。"""
        cfg = registry.config
        items: list[dict[str, Any]] = []
        for alias in sorted(cfg.workspaces.keys()):
            entry = cfg.workspaces[alias]
            ws_root = entry.resolved_path(registry.base_dir)
            exists = ws_root.is_dir()
            branch = _get_git_branch_summary(ws_root) if exists else None
            skills = discover_project_skills(ws_root) if exists else []
            tasks_summary = {
                task_name: {
                    "description": task_cfg.description,
                    "command": task_cfg.command if task_cfg.command else " ".join(task_cfg.argv or []),
                }
                for task_name, task_cfg in sorted(entry.tasks.items())
            }
            items.append(
                {
                    "alias": alias,
                    "description": entry.description,
                    "exists": exists,
                    "is_default": cfg.default_workspace == alias,
                    "git_branch": branch,
                    "allow_git_push": registry.allow_git_push_for(alias),
                    "tasks": tasks_summary,
                    "project_skills": [
                        {"name": s["name"], "description": s["description"]}
                        for s in skills
                    ],
                }
            )
        _audit("list_workspaces", "ok", details={"count": len(items)})
        return _dump_json(
            {
                "default_workspace": cfg.default_workspace,
                "workspace_count": len(items),
                "workspaces": items,
            },
            cfg.max_output_chars,
        )

    @mcp.tool(
        name="load_skill",
        description=(
            "Load a project-level skill's SKILL.md (or an optional companion relative_file inside that skill directory) "
            "from a registered workspace's .agents/skills/ (or .agent/skills/). Never accesses global user directories."
        ),
        annotations=_READONLY_ANNOTATIONS,
        structured_output=False,
    )
    def load_skill(
        name: str,
        workspace: str | None = None,
        relative_file: str | None = None,
    ) -> str:
        """按需加载指定工作区内项目级 Skill 的 SKILL.md 或同目录附属文档。"""
        cfg = registry.config
        try:
            resolved_ws = resolve_workspace_path(registry, workspace, "", allow_missing=False, check_sensitive=False)
            skill_data = read_project_skill(
                resolved_ws.workspace_root,
                name,
                relative_file=relative_file,
                sensitive_globs=cfg.sensitive_globs,
            )
        except Exception as exc:
            _audit("load_skill", "error", workspace=workspace, details={"name": name, "error": str(exc)})
            raise

        budget = max(1000, cfg.max_output_chars - 2048)
        content_text, was_truncated, _orig = truncate_output_with_meta(skill_data["content"], max_chars=budget)
        _audit(
            "load_skill",
            "ok",
            workspace=resolved_ws.workspace,
            details={"name": skill_data["name"], "file": skill_data["file"]},
        )
        return _dump_json(
            {
                "workspace": resolved_ws.workspace,
                "name": skill_data["name"],
                "description": skill_data["description"],
                "source": skill_data["source"],
                "file": skill_data["file"],
                "content": content_text,
                "truncated": was_truncated,
                "companion_files": skill_data["companion_files"],
            },
            cfg.max_output_chars,
        )

    @mcp.tool(
        name="list_dir",
        description=(
            "Return a depth-limited directory tree for a registered workspace, automatically folding large build "
            "and dependency directories (.git, node_modules, .venv, __pycache__, dist, target, .pytest_cache)."
        ),
        annotations=_READONLY_ANNOTATIONS,
        structured_output=False,
    )
    def list_dir(
        workspace: str | None = None,
        path: str = "",
        max_depth: int = 3,
        max_entries: int = 500,
        include_hidden: bool = False,
    ) -> str:
        """列出工作区内指定目录的限深目录树快照。"""
        cfg = registry.config
        clamped_depth = max(1, min(int(max_depth), 8))
        clamped_entries = max(1, min(int(max_entries), 2000))

        try:
            resolved = resolve_workspace_path(registry, workspace, path, allow_missing=False, check_sensitive=True)
            if not resolved.path.is_dir():
                raise NotADirectoryError(f"目标路径不是目录: {path or '.'}")
        except Exception as exc:
            _audit("list_dir", "error", workspace=workspace, details={"path": path, "error": str(exc)})
            raise

        lines: list[str] = []
        entry_count = 0
        truncated = False
        ws_root = resolved.workspace_root
        sensitive_globs = cfg.sensitive_globs

        def _walk(cur_dir: Path, depth: int) -> None:
            nonlocal entry_count, truncated
            if truncated or depth > clamped_depth:
                return
            try:
                children = sorted(
                    cur_dir.iterdir(),
                    key=lambda p: (not p.is_dir(), p.name.lower()),
                )
            except OSError:
                return

            indent = "  " * (depth - 1)
            for child in children:
                if entry_count >= clamped_entries:
                    truncated = True
                    return

                cname = child.name
                is_dir = child.is_dir()

                # 折叠大型构建与依赖目录（无论是否显示隐藏文件都优先折叠 .git/.venv 等）
                if is_dir and cname in FOLDED_DIR_NAMES:
                    lines.append(f"{indent}{cname}/ [folded]")
                    entry_count += 1
                    continue

                if not include_hidden and cname.startswith(".") and cname not in (".agents", ".agent", ".env.example"):
                    continue

                try:
                    child_resolved = child.resolve(strict=True)
                except OSError:
                    continue
                if not child_resolved.is_relative_to(ws_root):
                    continue

                rel_posix = child_resolved.relative_to(ws_root).as_posix()
                if is_sensitive_path(rel_posix, sensitive_globs):
                    continue

                if is_dir:
                    lines.append(f"{indent}{cname}/")
                    entry_count += 1
                    if depth < clamped_depth:
                        _walk(child_resolved, depth + 1)
                else:
                    lines.append(f"{indent}{cname}")
                    entry_count += 1

        _walk(resolved.path, 1)
        tree_text, text_truncated, _orig = truncate_output_with_meta(
            "\n".join(lines),
            max_chars=max(1000, cfg.max_output_chars - 1024),
        )
        _audit(
            "list_dir",
            "ok",
            workspace=resolved.workspace,
            details={"path": resolved.relative_path or ".", "entries": entry_count},
        )
        return _dump_json(
            {
                "workspace": resolved.workspace,
                "path": resolved.relative_path or ".",
                "max_depth": clamped_depth,
                "entry_count": entry_count,
                "truncated": truncated or text_truncated,
                "tree": tree_text,
            },
            cfg.max_output_chars,
        )

    @mcp.tool(
        name="search_code",
        description=(
            "Search code inside a registered workspace using ripgrep (rg) with automatic fallback to git grep "
            "and pure-Python UTF-8 scanning. Automatically excludes sensitive files and build directories."
        ),
        annotations=_READONLY_ANNOTATIONS,
        structured_output=False,
    )
    def search_code(
        query: str,
        workspace: str | None = None,
        path: str = "",
        glob: str | None = None,
        regex: bool = False,
        case_sensitive: bool = False,
        max_matches: int = 100,
    ) -> str:
        """在指定工作区内检索代码文本或正则匹配。"""
        cfg = registry.config
        if not query or not query.strip():
            raise ValueError("检索关键词 query 不能为空")

        clamped_max = max(1, min(int(max_matches), 500))
        try:
            resolved = resolve_workspace_path(registry, workspace, path, allow_missing=False, check_sensitive=True)
        except Exception as exc:
            _audit("search_code", "error", workspace=workspace, details={"query": query, "error": str(exc)})
            raise

        engine = "python"
        matches: list[dict[str, Any]] = []
        truncated = False

        rg_bin = _find_ripgrep(cfg.ripgrep_path)
        ran = False
        if rg_bin:
            try:
                matches, truncated = _search_with_rg(
                    rg_bin,
                    resolved.workspace_root,
                    resolved.path,
                    query,
                    glob=glob,
                    regex=regex,
                    case_sensitive=case_sensitive,
                    max_matches=clamped_max,
                    sensitive_globs=cfg.sensitive_globs,
                )
                engine = "rg"
                ran = True
            except Exception:
                ran = False

        if not ran and (resolved.workspace_root / ".git").exists():
            git_bin = shutil.which("git")
            if git_bin:
                try:
                    matches, truncated = _search_with_git_grep(
                        git_bin,
                        resolved.workspace_root,
                        resolved.path,
                        query,
                        glob=glob,
                        regex=regex,
                        case_sensitive=case_sensitive,
                        max_matches=clamped_max,
                        sensitive_globs=cfg.sensitive_globs,
                    )
                    engine = "git-grep"
                    ran = True
                except Exception:
                    ran = False

        if not ran:
            matches, truncated = _search_with_python(
                resolved.workspace_root,
                resolved.path,
                query,
                glob=glob,
                regex=regex,
                case_sensitive=case_sensitive,
                max_matches=clamped_max,
                sensitive_globs=cfg.sensitive_globs,
            )
            engine = "python"

        # 控制输出总量在 max_output_chars 之内，优先按条数截断以保持 JSON 合法
        budget = max(1000, cfg.max_output_chars - 1024)
        kept_matches: list[dict[str, Any]] = []
        used_chars = 0
        for item in matches:
            item_len = len(json.dumps(item, ensure_ascii=False)) + 2
            if used_chars + item_len > budget:
                truncated = True
                break
            kept_matches.append(item)
            used_chars += item_len

        _audit(
            "search_code",
            "ok",
            workspace=resolved.workspace,
            details={"engine": engine, "matches": len(kept_matches), "truncated": truncated},
        )
        return _dump_json(
            {
                "workspace": resolved.workspace,
                "path": resolved.relative_path or ".",
                "engine": engine,
                "query": query,
                "match_count": len(kept_matches),
                "truncated": truncated,
                "matches": kept_matches,
            },
            cfg.max_output_chars,
        )

    @mcp.tool(
        name="read_files",
        description=(
            "Batch-read one or more text files (full file or line ranges) in a registered workspace. "
            "Returns 1-based numbered content, raw-bytes sha256 (for apply_patch/write_file locking), "
            "encoding (utf-8/utf-8-sig), and newline style (CRLF/LF). Prefer batching related reads in one call."
        ),
        annotations=_READONLY_ANNOTATIONS,
        structured_output=False,
    )
    def read_files(
        targets: list[FileReadTarget],
        workspace: str | None = None,
    ) -> str:
        """批量读取工作区内多个文本文件或行区间，并返回原始字节 sha256 与编码/换行元数据。"""
        cfg = registry.config
        if not targets:
            raise ValueError("targets 列表不能为空")
        if len(targets) > 50:
            raise ValueError("单次 read_files 最多支持 50 个目标")

        # 提前解析工作区以确认别名合法
        resolved_ws = resolve_workspace_path(registry, workspace, "", allow_missing=False, check_sensitive=False)
        remaining_budget = max(1000, cfg.max_output_chars - 2048)
        results: list[dict[str, Any]] = []
        error_count = 0

        for target in targets:
            try:
                resolved = resolve_workspace_path(
                    registry,
                    resolved_ws.workspace,
                    target.path,
                    allow_missing=False,
                    check_sensitive=True,
                )
            except SecurityError as exc:
                _audit(
                    "read_files",
                    "blocked",
                    workspace=resolved_ws.workspace,
                    details={"path": target.path, "error": str(exc)},
                )
                raise
            except Exception as exc:
                error_count += 1
                if len(targets) == 1:
                    _audit(
                        "read_files",
                        "error",
                        workspace=resolved_ws.workspace,
                        details={"path": target.path, "error": str(exc)},
                    )
                    raise
                results.append({"path": target.path, "error": str(exc)})
                continue

            try:
                meta = read_file_with_meta(
                    resolved.path,
                    start_line=target.start_line,
                    end_line=target.end_line,
                )
            except Exception as exc:
                error_count += 1
                if len(targets) == 1:
                    _audit(
                        "read_files",
                        "error",
                        workspace=resolved_ws.workspace,
                        details={"path": resolved.relative_path, "error": str(exc)},
                    )
                    raise
                results.append({"path": resolved.relative_path, "error": str(exc)})
                continue

            content_text = meta["content"]
            truncated = False
            if len(content_text) > remaining_budget:
                content_text, truncated, _orig = truncate_output_with_meta(
                    content_text,
                    max_chars=max(200, remaining_budget),
                )
            remaining_budget = max(0, remaining_budget - len(content_text))

            results.append(
                {
                    "path": resolved.relative_path,
                    "content": content_text,
                    "sha256": meta["sha256"],
                    "encoding": meta["encoding"],
                    "newline": meta["newline"],
                    "total_lines": meta["total_lines"],
                    "start_line": meta["start_line"],
                    "end_line": meta["end_line"],
                    "size_bytes": meta["size_bytes"],
                    "truncated": truncated,
                }
            )

        if error_count == len(targets):
            raise ValueError(f"批量读取全部失败: {results[0].get('error', '未知错误')}")

        _audit(
            "read_files",
            "ok",
            workspace=resolved_ws.workspace,
            details={"count": len(results), "errors": error_count},
        )
        return _dump_json(
            {
                "workspace": resolved_ws.workspace,
                "files": results,
            },
            cfg.max_output_chars,
        )

    @mcp.tool(
        name="apply_patch",
        description=(
            "Atomically apply one or more exact search-and-replace hunks across one or more files in a registered "
            "workspace. Validates expected_sha256 against raw bytes, matches with LF normalization, preserves original "
            "CRLF/LF line endings and UTF-8 BOM, and rolls back all files if any check or write fails."
        ),
        annotations=_CONTROLLED_WRITE_ANNOTATIONS,
        structured_output=False,
    )
    def apply_patch(
        patches: list[FilePatchInput],
        workspace: str | None = None,
    ) -> str:
        """对工作区内多个文件执行 SHA-256 乐观锁校验与 CRLF 安全原子补丁。"""
        cfg = registry.config
        if not patches:
            raise ValueError("patches 列表不能为空")

        resolved_ws = resolve_workspace_path(registry, workspace, "", allow_missing=False, check_sensitive=False)
        resolved_items: list[ResolvedFilePatch] = []

        try:
            for item in patches:
                resolved = resolve_workspace_path(
                    registry,
                    resolved_ws.workspace,
                    item.path,
                    allow_missing=False,
                    check_sensitive=True,
                )
                resolved_items.append(
                    ResolvedFilePatch(
                        path=resolved.path,
                        expected_sha256=item.expected_sha256,
                        hunks=[
                            PatchHunk(
                                target=h.target,
                                replacement=h.replacement,
                                expected_count=h.expected_count,
                            )
                            for h in item.hunks
                        ],
                        display_path=resolved.relative_path,
                    )
                )
            patched = apply_multi_file_patches(resolved_items)
        except Exception as exc:
            _audit(
                "apply_patch",
                "error",
                workspace=resolved_ws.workspace,
                details={"files": [p.path for p in patches], "error": str(exc)},
            )
            raise

        _audit(
            "apply_patch",
            "ok",
            workspace=resolved_ws.workspace,
            details={"files": [p["path"] for p in patched]},
        )
        return _dump_json(
            {
                "workspace": resolved_ws.workspace,
                "patched_files": patched,
            },
            cfg.max_output_chars,
        )

    @mcp.tool(
        name="write_file",
        description=(
            "Atomically create a new text file inside a registered workspace, or overwrite an existing file when "
            "overwrite=True and expected_sha256 matches the current raw bytes. Never writes sensitive files."
        ),
        annotations=_CONTROLLED_WRITE_ANNOTATIONS,
        structured_output=False,
    )
    def write_file(
        path: str,
        content: str,
        workspace: str | None = None,
        overwrite: bool = False,
        expected_sha256: str | None = None,
        encoding: str | None = None,
        newline: str | None = None,
    ) -> str:
        """原子新建文件，或在提供 overwrite=True 与匹配 expected_sha256 时覆写已有文件。"""
        cfg = registry.config
        try:
            resolved = resolve_workspace_path(
                registry,
                workspace,
                path,
                allow_missing=True,
                check_sensitive=True,
            )
            if not resolved.relative_path:
                raise PathTraversalError("不能将工作区根目录作为文件写入")
            result = write_file_atomic(
                resolved.path,
                content,
                overwrite=overwrite,
                expected_sha256=expected_sha256,
                encoding=encoding,
                newline=newline,
                create_parents=True,
            )
        except Exception as exc:
            _audit("write_file", "error", workspace=workspace, details={"path": path, "error": str(exc)})
            raise

        result["path"] = resolved.relative_path
        _audit(
            "write_file",
            "ok",
            workspace=resolved.workspace,
            details={"path": resolved.relative_path, "created": result["created"], "size_bytes": result["size_bytes"]},
        )
        return _dump_json(
            {
                "workspace": resolved.workspace,
                **result,
            },
            cfg.max_output_chars,
        )

    @mcp.tool(
        name="delete_path",
        description=(
            "Move a file or subdirectory inside a registered workspace to the OS Recycle Bin via send2trash. "
            "Never permanently unlinks or deletes files, and blocks deleting workspace roots or .git directories."
        ),
        annotations=_DESTRUCTIVE_ANNOTATIONS,
        structured_output=False,
    )
    def delete_path(
        path: str,
        workspace: str | None = None,
    ) -> str:
        """通过 send2trash 将工作区内目标路径移入系统回收站（严禁物理删除）。"""
        cfg = registry.config
        try:
            resolved = resolve_workspace_path(
                registry,
                workspace,
                path,
                allow_missing=False,
                check_sensitive=True,
            )
            if not resolved.relative_path or resolved.path == resolved.workspace_root:
                raise PathTraversalError("禁止删除工作区根目录")
            rel_parts = [p.lower() for p in resolved.relative_path.split("/") if p]
            if rel_parts and rel_parts[0] == ".git":
                raise PathTraversalError("禁止删除 .git 仓库元数据目录")

            send2trash(str(resolved.path))
        except Exception as exc:
            _audit("delete_path", "error", workspace=workspace, details={"path": path, "error": str(exc)})
            raise

        _audit(
            "delete_path",
            "ok",
            workspace=resolved.workspace,
            details={"path": resolved.relative_path, "method": "send2trash"},
        )
        return _dump_json(
            {
                "workspace": resolved.workspace,
                "path": resolved.relative_path,
                "trashed": True,
            },
            cfg.max_output_chars,
        )


__all__ = [
    "FOLDED_DIR_NAMES",
    "FilePatchHunkInput",
    "FilePatchInput",
    "FileReadTarget",
    "register_fs_tools",
]
