"""配置模型、工作区热重载注册表与 256-bit 桥接密钥管理。"""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator, model_validator

# 默认敏感路径过滤规则（读写双向拦截；.env.example 在 security.py 中显式放行）
DEFAULT_SENSITIVE_GLOBS: list[str] = [
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    ".git/hooks/**",
    ".git/config",
]

DEFAULT_CONFIG_FILENAME = "workspaces.json"
DEFAULT_SECRET_FILENAME = ".bridge_secret"
_ALIAS_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class TaskConfig(BaseModel):
    """工作区预设任务配置。"""

    argv: list[str] | None = None
    command: str | None = None
    description: str = ""
    cwd: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _coerce_shorthand(cls, data: Any) -> Any:
        # 兼容字符串命令或参数列表简写形式
        if isinstance(data, str):
            return {"command": data}
        if isinstance(data, list):
            return {"argv": data}
        return data

    @model_validator(mode="after")
    def _validate_command_or_argv(self) -> TaskConfig:
        has_argv = bool(self.argv)
        has_cmd = bool(self.command and self.command.strip())
        if not has_argv and not has_cmd:
            raise ValueError("预设任务必须提供非空的 argv 或 command")
        if has_argv and has_cmd:
            raise ValueError("预设任务不能同时提供 argv 和 command")
        return self


class WorkspaceEntry(BaseModel):
    """单个已注册工作区条目。"""

    path: str
    description: str = ""
    allow_git_push: bool | None = None
    tasks: dict[str, TaskConfig] = Field(default_factory=dict)

    def resolved_path(self, base_dir: Path | None = None) -> Path:
        """解析工作区根目录为规范绝对路径。"""
        raw = Path(self.path).expanduser()
        if not raw.is_absolute() and base_dir is not None:
            raw = base_dir / raw
        return raw.resolve()


class BridgeConfig(BaseModel):
    """桥接服务全局配置（对应 workspaces.json）。"""

    default_workspace: str | None = None
    reports_dir: str = "reports"
    audit_log_path: str = "logs/audit.jsonl"
    max_output_chars: int = Field(default=60000, ge=1000)
    allow_git_push: bool = False
    ripgrep_path: str | None = None
    public_hostname: str | None = None
    allowed_hosts: list[str] = Field(default_factory=list)
    sensitive_globs: list[str] = Field(default_factory=lambda: list(DEFAULT_SENSITIVE_GLOBS))
    workspaces: dict[str, WorkspaceEntry] = Field(default_factory=dict)

    @field_validator("public_hostname", mode="before")
    @classmethod
    def _normalize_public_hostname(cls, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("public_hostname 必须为字符串或 null")
        return normalize_public_hostname(value)


def normalize_public_hostname(value: str | None) -> str | None:
    """规范化自定义公网域名：剥离 http(s)://、路径与尾部斜杠，保留小写 host 或 host:port。"""
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None

    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"非法 public_hostname 协议头 {value!r}：仅支持域名或 http(s):// URL")

    netloc = parsed.netloc.strip().rstrip(".")
    if not netloc or "@" in netloc or any(ch.isspace() for ch in netloc):
        raise ValueError(f"非法 public_hostname {value!r}：请提供干净的域名（如 mcp.example.com）")
    if not parsed.hostname:
        raise ValueError(f"非法 public_hostname {value!r}：缺少有效主机名")

    # 显式访问 port 以触发非法端口校验（非数字或越界时抛出 ValueError）
    _ = parsed.port
    return netloc.lower()


def _atomic_write_text(path: Path, text: str) -> None:
    """同目录临时文件 + os.replace 原子写入文本。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(text)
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


def validate_workspace_alias(alias: str) -> str:
    """校验工作区别名合法性。"""
    cleaned = alias.strip()
    if not cleaned or not _ALIAS_PATTERN.match(cleaned):
        raise ValueError(
            f"非法工作区别名 {alias!r}：仅允许以字母或数字开头，包含字母/数字/._-，长度不超过 64"
        )
    return cleaned


def generate_bridge_secret() -> str:
    """生成 256-bit URL 安全高熵密钥。"""
    return secrets.token_urlsafe(32)


def load_or_create_secret(secret_path: Path | str, *, rotate: bool = False) -> str:
    """读取或生成持久化 `.bridge_secret` 密钥；`rotate=True` 时轮换新密钥。"""
    target = Path(secret_path).resolve()
    if not rotate and target.is_file():
        existing = target.read_text(encoding="utf-8-sig").strip()
        if len(existing) >= 32:
            return existing

    new_secret = generate_bridge_secret()
    _atomic_write_text(target, new_secret + "\n")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return new_secret


def init_config_file(config_path: Path | str = DEFAULT_CONFIG_FILENAME, *, force: bool = False) -> Path:
    """初始化空白 `workspaces.json` 配置文件（不覆盖已有文件，除非 `force=True`）。"""
    target = Path(config_path).resolve()
    if target.exists() and not force:
        return target
    cfg = BridgeConfig()
    _atomic_write_text(target, json.dumps(cfg.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n")
    return target


class WorkspaceRegistry:
    """支持按文件 mtime 自动热重载的工作区注册表。"""

    def __init__(
        self,
        config_path: Path | str = DEFAULT_CONFIG_FILENAME,
        secret_path: Path | str | None = None,
    ) -> None:
        self.config_path: Path = Path(config_path).resolve()
        self.base_dir: Path = self.config_path.parent
        self.secret_path: Path = (
            Path(secret_path).resolve()
            if secret_path is not None
            else (self.base_dir / DEFAULT_SECRET_FILENAME)
        )
        self._lock = threading.RLock()
        self._config: BridgeConfig = BridgeConfig()
        self._mtime_ns: int | None = None
        self._size: int | None = None
        self.reload_if_changed(force=True)

    def reload_if_changed(self, *, force: bool = False) -> bool:
        """检查 `workspaces.json` 的 mtime/size，变更时原子重载内存配置。"""
        with self._lock:
            if not self.config_path.is_file():
                changed = self._mtime_ns is not None
                if changed or force:
                    self._config = BridgeConfig()
                    self._mtime_ns = None
                    self._size = None
                return changed

            stat = self.config_path.stat()
            if not force and stat.st_mtime_ns == self._mtime_ns and stat.st_size == self._size:
                return False

            raw_text = self.config_path.read_text(encoding="utf-8-sig")
            data = json.loads(raw_text) if raw_text.strip() else {}
            parsed = BridgeConfig.model_validate(data)
            self._config = parsed
            self._mtime_ns = stat.st_mtime_ns
            self._size = stat.st_size
            return True

    @property
    def config(self) -> BridgeConfig:
        """返回最新热重载后的全局配置。"""
        self.reload_if_changed()
        return self._config

    def get_config(self) -> BridgeConfig:
        """返回最新热重载后的全局配置。"""
        return self.config

    def get_secret(self, *, rotate: bool = False) -> str:
        """获取或轮换 256-bit `.bridge_secret` 密钥。"""
        with self._lock:
            return load_or_create_secret(self.secret_path, rotate=rotate)

    def list_workspaces(self) -> dict[str, WorkspaceEntry]:
        """返回当前所有已注册工作区副本。"""
        return dict(self.config.workspaces)

    def resolve_workspace_entry(
        self, workspace: str | None = None
    ) -> tuple[str, WorkspaceEntry, Path]:
        """解析工作区别名（空值时自动回退 default_workspace 或唯一已注册工作区）。"""
        cfg = self.config
        ws_map = cfg.workspaces
        requested = (workspace or "").strip()

        if requested:
            if requested not in ws_map:
                available = ", ".join(sorted(ws_map.keys())) or "<无已注册工作区>"
                raise KeyError(f"未注册的工作区别名 {requested!r}；可用工作区: {available}")
            alias = requested
        else:
            if cfg.default_workspace and cfg.default_workspace in ws_map:
                alias = cfg.default_workspace
            elif len(ws_map) == 1:
                alias = next(iter(ws_map.keys()))
            elif not ws_map:
                raise KeyError("当前未注册任何工作区，请先使用 workspace add 注册本地项目")
            else:
                available = ", ".join(sorted(ws_map.keys()))
                raise KeyError(
                    f"已注册多个工作区且未配置 default_workspace，请显式指定 workspace 参数；可用工作区: {available}"
                )

        entry = ws_map[alias]
        return alias, entry, entry.resolved_path(self.base_dir)

    def allow_git_push_for(self, alias: str) -> bool:
        """判断指定工作区是否显式允许 git push（默认 False）。"""
        cfg = self.config
        entry = cfg.workspaces.get(alias)
        if entry is not None and entry.allow_git_push is not None:
            return entry.allow_git_push
        return cfg.allow_git_push

    def resolve_reports_dir(self) -> Path:
        """解析 Deep Research 报告默认输出目录。"""
        raw = Path(self.config.reports_dir).expanduser()
        if not raw.is_absolute():
            raw = self.base_dir / raw
        return raw.resolve()

    def resolve_audit_log_path(self) -> Path:
        """解析脱敏审计日志文件路径。"""
        raw = Path(self.config.audit_log_path).expanduser()
        if not raw.is_absolute():
            raw = self.base_dir / raw
        return raw.resolve()

    def save_config(self, config: BridgeConfig) -> None:
        """将配置原子写回 `workspaces.json` 并同步刷新内存状态。"""
        with self._lock:
            payload = json.dumps(config.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"
            _atomic_write_text(self.config_path, payload)
            stat = self.config_path.stat()
            self._config = config
            self._mtime_ns = stat.st_mtime_ns
            self._size = stat.st_size

    def add_workspace(
        self,
        alias: str,
        path: str | Path,
        *,
        description: str = "",
        set_default: bool = False,
        allow_git_push: bool | None = None,
        tasks: dict[str, TaskConfig | dict[str, Any] | list[str] | str] | None = None,
    ) -> WorkspaceEntry:
        """注册或更新本地工作区并原子写盘（服务端免重启热生效）。"""
        clean_alias = validate_workspace_alias(alias)
        resolved = Path(path).expanduser().resolve()
        with self._lock:
            cfg = self.config.model_copy(deep=True)
            parsed_tasks: dict[str, TaskConfig] = {}
            if tasks:
                for task_name, task_spec in tasks.items():
                    parsed_tasks[task_name] = (
                        task_spec
                        if isinstance(task_spec, TaskConfig)
                        else TaskConfig.model_validate(task_spec)
                    )
            entry = WorkspaceEntry(
                path=str(resolved),
                description=description,
                allow_git_push=allow_git_push,
                tasks=parsed_tasks,
            )
            cfg.workspaces[clean_alias] = entry
            if set_default:
                cfg.default_workspace = clean_alias
            self.save_config(cfg)
            return entry

    def remove_workspace(self, alias: str) -> bool:
        """移除已注册工作区并原子写盘；若不存在返回 False。"""
        clean_alias = alias.strip()
        with self._lock:
            cfg = self.config.model_copy(deep=True)
            if clean_alias not in cfg.workspaces:
                return False
            del cfg.workspaces[clean_alias]
            if cfg.default_workspace == clean_alias:
                cfg.default_workspace = None
            self.save_config(cfg)
            return True


def add_workspace(
    config_path: Path | str,
    alias: str,
    path: str | Path,
    *,
    description: str = "",
    set_default: bool = False,
    allow_git_push: bool | None = None,
    tasks: dict[str, TaskConfig | dict[str, Any] | list[str] | str] | None = None,
) -> WorkspaceEntry:
    """独立快捷函数：向指定配置文件新增或更新工作区。"""
    registry = WorkspaceRegistry(config_path)
    return registry.add_workspace(
        alias,
        path,
        description=description,
        set_default=set_default,
        allow_git_push=allow_git_push,
        tasks=tasks,
    )


def remove_workspace(config_path: Path | str, alias: str) -> bool:
    """独立快捷函数：从指定配置文件移除工作区。"""
    registry = WorkspaceRegistry(config_path)
    return registry.remove_workspace(alias)


__all__ = [
    "BridgeConfig",
    "DEFAULT_CONFIG_FILENAME",
    "DEFAULT_SECRET_FILENAME",
    "DEFAULT_SENSITIVE_GLOBS",
    "TaskConfig",
    "WorkspaceEntry",
    "WorkspaceRegistry",
    "add_workspace",
    "generate_bridge_secret",
    "init_config_file",
    "load_or_create_secret",
    "normalize_public_hostname",
    "remove_workspace",
    "validate_workspace_alias",
]
