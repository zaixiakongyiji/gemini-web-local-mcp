"""工作区路径沙箱、敏感文件防护、输出熔断与线程安全脱敏审计日志。"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from gemini_web_local_mcp.config import DEFAULT_SENSITIVE_GLOBS, WorkspaceRegistry

# Windows 保留设备名集合（不区分大小写，含带扩展名形式如 CON.txt）
WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

# 显式放行的模板文件名（不触发 .env.* 敏感拦截）
ALLOWED_ENV_FILENAMES: frozenset[str] = frozenset({".env.example"})

# 审计日志脱敏正则
_MCP_SECRET_URL_RE = re.compile(r"(/mcp/)([A-Za-z0-9_\-~.]{8,})")
_BEARER_RE = re.compile(r"(Bearer\s+)([A-Za-z0-9_\-.~+/=]{8,})", re.IGNORECASE)
_SENSITIVE_FIELD_KEYWORDS = (
    "secret",
    "token",
    "password",
    "passwd",
    "authorization",
    "api_key",
    "apikey",
    "cookie",
    "credential",
    "private_key",
)


class SecurityError(ValueError):
    """安全校验拦截基类异常。"""


class WorkspaceNotFoundError(SecurityError):
    """工作区未注册或无法确定目标工作区。"""


class PathTraversalError(SecurityError):
    """路径越界、非法相对路径、NTFS ADS 或 Windows 保留设备名拦截。"""


class SensitivePathError(SecurityError):
    """命中敏感文件黑名单拦截。"""


@dataclass(frozen=True)
class ResolvedPath:
    """校验通过后的工作区目标路径信息。"""

    workspace: str
    workspace_root: Path
    path: Path
    relative_path: str

    def __fspath__(self) -> str:
        return str(self.path)


def _is_windows() -> bool:
    """判断当前运行平台是否为 Windows（nt）。"""
    return os.name == "nt"


def has_windows_reserved_name(rel_path: str | Path) -> bool:
    """检查路径任一分段是否命中 Windows 保留设备名。"""
    normalized = str(rel_path).replace("\\", "/")
    for segment in normalized.split("/"):
        if not segment or segment in (".", ".."):
            continue
        cleaned = segment.rstrip(" .")
        if not cleaned:
            continue
        base = cleaned.split(".", 1)[0].rstrip(" ").upper()
        if base in WINDOWS_RESERVED_NAMES:
            return True
    return False


def has_ntfs_ads(raw_path: str, *, allow_windows_drive: bool = False) -> bool:
    """检查路径是否包含非法冒号（NTFS 备用数据流 ADS 或未授权盘符）。"""
    check_str = raw_path
    if allow_windows_drive and len(check_str) >= 2 and check_str[0].isalpha() and check_str[1] == ":":
        check_str = check_str[2:]
    return ":" in check_str


def validate_relative_path_syntax(rel_path: str) -> PurePosixPath:
    """校验相对路径语法安全性，拦截绝对路径、`..`、NUL 字节；Windows（nt）下额外拦截盘符/ADS 与保留设备名。"""
    if "\x00" in rel_path:
        raise PathTraversalError("路径包含非法 NUL 字节")

    trimmed = rel_path.strip()
    if trimmed in ("", "."):
        return PurePosixPath(".")

    is_win = _is_windows()

    # 仅在 Windows（nt）下禁止相对路径出现冒号（同时拦截盘符路径 C:\... 与 NTFS ADS file:stream）
    if is_win and has_ntfs_ads(trimmed, allow_windows_drive=False):
        raise PathTraversalError(f"路径包含非法冒号（禁止盘符或 NTFS ADS）: {rel_path!r}")

    normalized = trimmed.replace("\\", "/")
    if normalized.startswith("/"):
        raise PathTraversalError(f"仅允许工作区内相对路径，禁止绝对路径: {rel_path!r}")

    raw_parts = [p for p in normalized.split("/") if p not in ("", ".")]
    for part in raw_parts:
        if part == "..":
            raise PathTraversalError(f"禁止使用 '..' 进行路径穿越: {rel_path!r}")

    # 仅在 Windows（nt）下拦截保留设备名，避免非 Windows 误伤 aux.py 等常规文件
    if is_win and has_windows_reserved_name(normalized):
        raise PathTraversalError(f"路径命中 Windows 保留设备名: {rel_path!r}")

    return PurePosixPath(*raw_parts) if raw_parts else PurePosixPath(".")


def is_sensitive_path(
    rel_path: str | Path,
    sensitive_globs: Sequence[str] | None = None,
) -> bool:
    """判断相对路径是否命中敏感文件黑名单（放行 `.env.example`）。"""
    normalized = str(rel_path).replace("\\", "/").strip("/")
    if not normalized or normalized == ".":
        return False

    parts = [p for p in normalized.split("/") if p and p != "."]
    if not parts:
        return False

    lower_parts = [p.lower() for p in parts]
    lower_rel = "/".join(lower_parts)
    basename = lower_parts[-1]

    # 显式放行 .env.example（无论在根目录还是子目录）
    if basename in ALLOWED_ENV_FILENAMES:
        return False

    # 显式硬拦截 .git/hooks/**、.git/hooks 与 .git/config（含子目录内嵌套 .git）
    for idx, part in enumerate(lower_parts):
        if part == ".git" and idx + 1 < len(lower_parts):
            next_part = lower_parts[idx + 1]
            if next_part == "hooks" or next_part == "config":
                return True

    globs = sensitive_globs if sensitive_globs is not None else DEFAULT_SENSITIVE_GLOBS
    for raw_pattern in globs:
        pattern = raw_pattern.replace("\\", "/").strip("/").lower()
        if not pattern:
            continue

        # 处理目录递归模式（如 .git/hooks/**）
        if pattern.endswith("/**"):
            prefix = pattern[:-3].rstrip("/")
            if lower_rel == prefix or lower_rel.startswith(prefix + "/"):
                return True
            if f"/{prefix}/" in f"/{lower_rel}/":
                return True
            continue

        # 含路径分隔符的模式匹配完整相对路径与任意子路径后缀
        if "/" in pattern:
            if fnmatch.fnmatch(lower_rel, pattern):
                return True
            if fnmatch.fnmatch(lower_rel, f"*/{pattern}"):
                return True
        else:
            # 单段通配符匹配文件名或路径中任意目录段
            if fnmatch.fnmatch(basename, pattern):
                return True
            for segment in lower_parts:
                if fnmatch.fnmatch(segment, pattern):
                    return True

    return False


def _ensure_within_root(candidate: Path, root: Path, display_label: str) -> Path:
    """检查目标路径及其最深已存在祖先的真实解析路径是否严格位于 root 内（防软链接/目录联接逃逸）。"""
    root_resolved = root.resolve()

    # 自底向上定位最深已存在祖先并做 strict 解析，阻断经由符号链接目录创建新文件的逃逸
    probe = candidate
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    if probe.exists():
        probe_resolved = probe.resolve(strict=True)
        if not probe_resolved.is_relative_to(root_resolved):
            raise PathTraversalError(f"路径通过符号链接或目录联接越界: {display_label!r}")

    # 校验目标本身（含悬空符号链接）
    if candidate.is_symlink():
        target_resolved = candidate.resolve(strict=False)
        if not target_resolved.is_relative_to(root_resolved):
            raise PathTraversalError(f"符号链接指向工作区外部: {display_label!r}")

    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(root_resolved):
        raise PathTraversalError(f"解析后的路径越出工作区根目录: {display_label!r}")

    if _is_windows() and has_ntfs_ads(str(resolved), allow_windows_drive=True):
        raise PathTraversalError(f"解析后的路径包含非法 NTFS ADS: {display_label!r}")

    return resolved


def resolve_workspace_path(
    registry: WorkspaceRegistry,
    workspace: str | None,
    rel_path: str = "",
    *,
    allow_missing: bool = False,
    check_sensitive: bool = True,
) -> ResolvedPath:
    """在已注册工作区沙箱内解析并校验目标路径。"""
    try:
        alias, _entry, ws_root = registry.resolve_workspace_entry(workspace)
    except KeyError as exc:
        raise WorkspaceNotFoundError(str(exc)) from exc

    if not ws_root.exists() or not ws_root.is_dir():
        raise WorkspaceNotFoundError(f"工作区 {alias!r} 对应的根目录不存在: {ws_root}")

    ws_root_resolved = ws_root.resolve(strict=True)
    rel_posix = validate_relative_path_syntax(rel_path)
    candidate = ws_root_resolved if rel_posix == PurePosixPath(".") else (ws_root_resolved / Path(*rel_posix.parts))
    resolved = _ensure_within_root(candidate, ws_root_resolved, rel_path)

    # 同时检查用户传入的逻辑相对路径与符号链接展开后的真实相对路径
    actual_rel = resolved.relative_to(ws_root_resolved).as_posix()
    if actual_rel == ".":
        actual_rel = ""

    if check_sensitive:
        globs = registry.config.sensitive_globs
        logical_rel = "" if rel_posix == PurePosixPath(".") else rel_posix.as_posix()
        if is_sensitive_path(logical_rel, globs) or is_sensitive_path(actual_rel, globs):
            raise SensitivePathError(f"禁止访问敏感文件或受保护 Git 配置: {rel_path!r}")

    if not allow_missing and not resolved.exists():
        raise FileNotFoundError(f"工作区 {alias!r} 内不存在路径: {rel_path!r}")

    return ResolvedPath(
        workspace=alias,
        workspace_root=ws_root_resolved,
        path=resolved,
        relative_path=actual_rel,
    )


def truncate_output_with_meta(text: str, max_chars: int = 60000) -> tuple[str, bool, int]:
    """按字符上限截断长文本，返回 `(结果文本, 是否发生截断, 原始字符数)`。"""
    original_len = len(text)
    if max_chars <= 0:
        return "", original_len > 0, original_len
    if original_len <= max_chars:
        return text, False, original_len

    suffix = f"\n... [输出已截断：原始 {original_len} 字符，上限 {max_chars} 字符]"
    if len(suffix) >= max_chars:
        return text[:max_chars], True, original_len
    keep = max_chars - len(suffix)
    return text[:keep] + suffix, True, original_len


def truncate_output(text: str, max_chars: int = 60000) -> str:
    """按字符上限截断输出（默认 60,000 字符），保证返回长度不超过 `max_chars`。"""
    truncated_text, _was_truncated, _orig = truncate_output_with_meta(text, max_chars=max_chars)
    return truncated_text


class AuditLogger:
    """线程安全的脱敏 JSONL 审计日志记录器。"""

    def __init__(
        self,
        log_path: Path | str = "logs/audit.jsonl",
        *,
        secrets_to_mask: Iterable[str] | None = None,
    ) -> None:
        self.log_path: Path = Path(log_path)
        self._lock = threading.Lock()
        self._secrets: list[str] = []
        if secrets_to_mask:
            for item in secrets_to_mask:
                self.add_secret(item)

    def add_secret(self, secret: str) -> None:
        """动态登记需要全局脱敏替换的密钥字符串。"""
        cleaned = secret.strip()
        if not cleaned:
            return
        with self._lock:
            if cleaned not in self._secrets:
                self._secrets.append(cleaned)

    def mask_text(self, text: str) -> str:
        """对字符串中的桥接密钥路径、Bearer 凭证与已登记秘密值执行脱敏。"""
        masked = _MCP_SECRET_URL_RE.sub(r"\1***", text)
        masked = _BEARER_RE.sub(r"\1***", masked)
        with self._lock:
            secrets_snapshot = list(self._secrets)
        for secret in secrets_snapshot:
            if secret and secret in masked:
                masked = masked.replace(secret, "***")
        return masked

    def mask_value(self, value: Any) -> Any:
        """递归脱敏任意 JSON 可序列化数据结构。"""
        if isinstance(value, str):
            return self.mask_text(value)
        if isinstance(value, Path):
            return self.mask_text(str(value))
        if isinstance(value, dict):
            result: dict[str, Any] = {}
            for k, v in value.items():
                key_str = str(k)
                key_lower = key_str.lower()
                if any(word in key_lower for word in _SENSITIVE_FIELD_KEYWORDS):
                    result[key_str] = "***"
                else:
                    result[key_str] = self.mask_value(v)
            return result
        if isinstance(value, (list, tuple)):
            return [self.mask_value(item) for item in value]
        return value

    def log(
        self,
        event: str,
        *,
        workspace: str | None = None,
        tool: str | None = None,
        status: str = "ok",
        details: dict[str, Any] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """写入一条脱敏 JSONL 审计记录并返回实际落盘的字典对象。"""
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": self.mask_text(event),
            "status": self.mask_text(status),
        }
        if workspace is not None:
            record["workspace"] = self.mask_text(workspace)
        if tool is not None:
            record["tool"] = self.mask_text(tool)
        if details:
            record["details"] = self.mask_value(details)
        for k, v in extra.items():
            if any(word in k.lower() for word in _SENSITIVE_FIELD_KEYWORDS):
                record[k] = "***"
            else:
                record[k] = self.mask_value(v)

        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line)
        return record


__all__ = [
    "ALLOWED_ENV_FILENAMES",
    "AuditLogger",
    "PathTraversalError",
    "ResolvedPath",
    "SecurityError",
    "SensitivePathError",
    "WINDOWS_RESERVED_NAMES",
    "WorkspaceNotFoundError",
    "has_ntfs_ads",
    "has_windows_reserved_name",
    "is_sensitive_path",
    "resolve_workspace_path",
    "truncate_output",
    "truncate_output_with_meta",
    "validate_relative_path_syntax",
]
