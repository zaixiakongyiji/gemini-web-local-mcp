"""工作区沙箱、路径安全、敏感文件过滤、输出截断与脱敏审计日志测试。"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path, PurePosixPath

import pytest

from gemini_web_local_mcp import security
from gemini_web_local_mcp.config import BridgeConfig, WorkspaceRegistry, init_config_file
from gemini_web_local_mcp.security import (
    AuditLogger,
    PathTraversalError,
    SensitivePathError,
    WorkspaceNotFoundError,
    is_sensitive_path,
    resolve_workspace_path,
    truncate_output,
    truncate_output_with_meta,
    validate_relative_path_syntax,
)


def _create_registry(tmp_path: Path, workspaces: dict[str, Path], default: str | None = None) -> WorkspaceRegistry:
    """辅助函数：在临时目录创建包含指定工作区的注册表。"""
    cfg_path = tmp_path / "workspaces.json"
    registry = WorkspaceRegistry(cfg_path)
    for alias, ws_dir in workspaces.items():
        ws_dir.mkdir(parents=True, exist_ok=True)
        registry.add_workspace(alias, ws_dir, set_default=(alias == default))
    return registry


class TestWorkspaceResolution:
    """工作区别名解析与默认回退测试。"""

    def test_explicit_alias_resolution(self, tmp_path: Path) -> None:
        ws_a = tmp_path / "ws_a"
        ws_b = tmp_path / "ws_b"
        registry = _create_registry(tmp_path, {"alpha": ws_a, "beta": ws_b})
        target = ws_a / "src" / "main.py"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("print('ok')\n", encoding="utf-8")

        resolved = resolve_workspace_path(registry, "alpha", "src/main.py")
        assert resolved.workspace == "alpha"
        assert resolved.path == target.resolve()
        assert resolved.relative_path == "src/main.py"

    def test_single_workspace_auto_fallback(self, tmp_path: Path) -> None:
        ws_only = tmp_path / "only"
        registry = _create_registry(tmp_path, {"only": ws_only})
        (ws_only / "readme.txt").write_text("hi\n", encoding="utf-8")

        resolved = resolve_workspace_path(registry, None, "readme.txt")
        assert resolved.workspace == "only"
        assert resolved.relative_path == "readme.txt"

        resolved_empty = resolve_workspace_path(registry, "   ", "readme.txt")
        assert resolved_empty.workspace == "only"

    def test_default_workspace_fallback_with_multiple_workspaces(self, tmp_path: Path) -> None:
        ws_a = tmp_path / "ws_a"
        ws_b = tmp_path / "ws_b"
        registry = _create_registry(tmp_path, {"alpha": ws_a, "beta": ws_b}, default="beta")
        (ws_b / "hello.txt").write_text("beta\n", encoding="utf-8")

        resolved = resolve_workspace_path(registry, None, "hello.txt")
        assert resolved.workspace == "beta"
        assert resolved.path == (ws_b / "hello.txt").resolve()

    def test_multiple_workspaces_without_default_raises(self, tmp_path: Path) -> None:
        ws_a = tmp_path / "ws_a"
        ws_b = tmp_path / "ws_b"
        registry = _create_registry(tmp_path, {"alpha": ws_a, "beta": ws_b})

        with pytest.raises(WorkspaceNotFoundError, match="default_workspace"):
            resolve_workspace_path(registry, None, "")

    def test_unregistered_alias_rejected(self, tmp_path: Path) -> None:
        ws_a = tmp_path / "ws_a"
        registry = _create_registry(tmp_path, {"alpha": ws_a})

        with pytest.raises(WorkspaceNotFoundError, match="ghost"):
            resolve_workspace_path(registry, "ghost", "app.py", allow_missing=True)

    def test_reports_dir_active_and_resolved_relative_to_config(self, tmp_path: Path) -> None:
        """reports_dir 应为 BridgeConfig 活跃字段，且相对路径按配置文件所在目录解析。"""
        init_path = tmp_path / "fresh_workspaces.json"
        init_config_file(init_path)
        init_data = json.loads(init_path.read_text(encoding="utf-8"))
        assert init_data["reports_dir"] == "reports"
        assert "reports_dir" in BridgeConfig.model_fields

        cfg_dir = tmp_path / "nested_cfg"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = cfg_dir / "workspaces.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "reports_dir": "custom_reports/inbox",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        registry = WorkspaceRegistry(cfg_path)
        assert registry.config.reports_dir == "custom_reports/inbox"
        assert registry.resolve_reports_dir() == (cfg_dir / "custom_reports" / "inbox").resolve()


class TestPathTraversalAndWindowsGuards:
    """路径穿越、符号链接/目录联接逃逸、Windows 保留名与 NTFS ADS 拦截测试。"""

    @pytest.mark.parametrize(
        "bad_path",
        [
            "../outside.txt",
            "a/../../outside.txt",
            r"..\outside.txt",
            r"a\b\..\..\..\outside.txt",
            "/etc/passwd",
            r"\Windows\System32\drivers\etc\hosts",
            "foo\x00bar.txt",
        ],
    )
    def test_dotdot_and_absolute_paths_blocked(self, tmp_path: Path, bad_path: str) -> None:
        ws = tmp_path / "ws"
        registry = _create_registry(tmp_path, {"demo": ws})
        with pytest.raises(PathTraversalError):
            resolve_workspace_path(registry, "demo", bad_path, allow_missing=True)

    @pytest.mark.parametrize(
        "reserved_path",
        [
            "CON",
            "con.txt",
            "NUL",
            "sub/NUL.log",
            "PRN",
            "AUX.py",
            "COM1",
            "sub/com9.txt",
            "LPT1",
            "LPT9.dat",
            "sub/CON .txt",
        ],
    )
    def test_windows_reserved_names_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reserved_path: str
    ) -> None:
        if os.name != "nt":
            monkeypatch.setattr(security, "_is_windows", lambda: True)
        ws = tmp_path / "ws"
        registry = _create_registry(tmp_path, {"demo": ws})
        with pytest.raises(PathTraversalError):
            resolve_workspace_path(registry, "demo", reserved_path, allow_missing=True)

    @pytest.mark.parametrize(
        "ads_path",
        [
            r"C:\Windows\win.ini",
            "notes.txt:hidden",
            "sub/file.txt:Zone.Identifier:$DATA",
            "dir:stream/file.txt",
        ],
    )
    def test_ntfs_ads_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ads_path: str
    ) -> None:
        if os.name != "nt":
            monkeypatch.setattr(security, "_is_windows", lambda: True)
        ws = tmp_path / "ws"
        registry = _create_registry(tmp_path, {"demo": ws})
        with pytest.raises(PathTraversalError):
            resolve_workspace_path(registry, "demo", ads_path, allow_missing=True)

    @pytest.mark.parametrize(
        ("posix_path", "expected_posix"),
        [
            ("aux.py", "aux.py"),
            ("sub/AUX.py", "sub/AUX.py"),
            ("CON.txt", "CON.txt"),
            ("sub/NUL.log", "sub/NUL.log"),
            ("notes.txt:hidden", "notes.txt:hidden"),
            ("logs/2026:12:10.log", "logs/2026:12:10.log"),
            ("dir:v1/file.txt", "dir:v1/file.txt"),
        ],
    )
    def test_non_windows_allows_reserved_names_and_colon_paths(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        posix_path: str,
        expected_posix: str,
    ) -> None:
        """非 Windows 平台不应误拦 aux.py 等保留设备名或含冒号的合法路径。"""
        if os.name == "nt":
            monkeypatch.setattr(security, "_is_windows", lambda: False)

        assert validate_relative_path_syntax(posix_path) == PurePosixPath(expected_posix)

        ws = tmp_path / "ws"
        registry = _create_registry(tmp_path, {"demo": ws})
        resolved = resolve_workspace_path(registry, "demo", posix_path, allow_missing=True)
        assert resolved.relative_path == expected_posix

    @pytest.mark.skipif(os.name == "nt", reason="非 Windows 真实文件系统创建 aux.py 与含冒号路径测试")
    @pytest.mark.parametrize("rel_path", ["aux.py", "sub/NUL.log", "logs/run:01.txt"])
    def test_posix_real_disk_access_for_aux_and_colon_paths(
        self, tmp_path: Path, rel_path: str
    ) -> None:
        """在真实 POSIX 文件系统上验证含冒号目录、aux.py 与含冒号文件名均可正常解析读取。"""
        ws = tmp_path / "ws:colon"
        registry = _create_registry(tmp_path, {"demo": ws})
        target = ws / Path(*rel_path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("posix-ok\n", encoding="utf-8")

        resolved = resolve_workspace_path(registry, "demo", rel_path, allow_missing=False)
        assert resolved.path == target.resolve()
        assert resolved.relative_path == rel_path
        assert resolved.path.read_text(encoding="utf-8") == "posix-ok\n"

    def test_junction_escape_blocked(self, tmp_path: Path) -> None:
        """在 Windows 上利用无需管理员权限的目录联接（mklink /J）验证越界读写全部被拦。"""
        ws = tmp_path / "ws"
        outside = tmp_path / "outside_secret"
        outside.mkdir(parents=True, exist_ok=True)
        (outside / "secret.txt").write_text("top-secret\n", encoding="utf-8")
        registry = _create_registry(tmp_path, {"demo": ws})

        junction = ws / "escape_link"
        if os.name == "nt":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"创建目录联接失败: {proc.stderr}"
        else:
            junction.symlink_to(outside, target_is_directory=True)

        # 读取外部已存在文件必须被拦截
        with pytest.raises(PathTraversalError):
            resolve_workspace_path(registry, "demo", "escape_link/secret.txt", allow_missing=False)

        # 经由目录联接创建新文件（allow_missing=True）也必须被拦截
        with pytest.raises(PathTraversalError):
            resolve_workspace_path(registry, "demo", "escape_link/new_file.txt", allow_missing=True)

    def test_file_symlink_escape_blocked(self, tmp_path: Path) -> None:
        """若当前环境允许创建文件软链接，验证指向工作区外部的文件软链接被拦截。"""
        ws = tmp_path / "ws"
        outside = tmp_path / "outside.txt"
        outside.write_text("outside\n", encoding="utf-8")
        registry = _create_registry(tmp_path, {"demo": ws})

        link_file = ws / "link_out.txt"
        try:
            link_file.symlink_to(outside)
        except OSError:
            pytest.skip("当前环境无创建符号链接权限（已由目录联接用例覆盖越界拦截）")

        with pytest.raises(PathTraversalError):
            resolve_workspace_path(registry, "demo", "link_out.txt", allow_missing=False)


class TestSensitivePaths:
    """敏感文件双向读写拦截与 `.env.example` 放行测试。"""

    @pytest.mark.parametrize(
        "sensitive_rel",
        [
            ".env",
            ".env.local",
            ".env.production",
            "backend/.env",
            "backend/.env.secret",
            "tls/server.key",
            "certs/ca.pem",
            "certs/client.pfx",
            "keys/id_rsa",
            "keys/id_ed25519.pub",
            ".git/config",
            ".git/hooks/pre-commit",
            "subrepo/.git/hooks/post-checkout",
        ],
    )
    def test_sensitive_paths_blocked_for_read_and_write(self, tmp_path: Path, sensitive_rel: str) -> None:
        ws = tmp_path / "ws"
        registry = _create_registry(tmp_path, {"demo": ws})
        target = ws / Path(*sensitive_rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("SENSITIVE=1\n", encoding="utf-8")

        assert is_sensitive_path(sensitive_rel) is True
        # 读拦截（allow_missing=False）
        with pytest.raises(SensitivePathError):
            resolve_workspace_path(registry, "demo", sensitive_rel, allow_missing=False)
        # 写拦截（allow_missing=True）
        with pytest.raises(SensitivePathError):
            resolve_workspace_path(registry, "demo", sensitive_rel, allow_missing=True)

    @pytest.mark.parametrize("allowed_rel", [".env.example", "config/.env.example"])
    def test_env_example_allowed(self, tmp_path: Path, allowed_rel: str) -> None:
        ws = tmp_path / "ws"
        registry = _create_registry(tmp_path, {"demo": ws})
        target = ws / Path(*allowed_rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("API_KEY=replace_me\n", encoding="utf-8")

        assert is_sensitive_path(allowed_rel) is False
        resolved = resolve_workspace_path(registry, "demo", allowed_rel, allow_missing=False)
        assert resolved.path == target.resolve()


class TestTruncationAndAudit:
    """60K 输出截断与脱敏审计日志测试。"""

    def test_truncate_output_60k_limit(self) -> None:
        exact_60k = "a" * 60000
        out, truncated, orig = truncate_output_with_meta(exact_60k, max_chars=60000)
        assert truncated is False
        assert orig == 60000
        assert out == exact_60k

        over_60k = "x" * 75000
        out2, truncated2, orig2 = truncate_output_with_meta(over_60k, max_chars=60000)
        assert truncated2 is True
        assert orig2 == 75000
        assert len(out2) <= 60000
        assert "75000" in out2
        assert truncate_output(over_60k) == out2

    def test_audit_logger_masks_secrets(self, tmp_path: Path) -> None:
        log_file = tmp_path / "logs" / "audit.jsonl"
        secret_val = "SuperSecretToken_1234567890abcdef"
        logger = AuditLogger(log_file, secrets_to_mask=[secret_val])

        rec = logger.log(
            "http_request",
            workspace="demo",
            tool="read_files",
            details={
                "url": f"https://example.trycloudflare.com/mcp/{secret_val}",
                "auth": "Bearer AbCdEfGh12345678",
                "api_key": "raw-api-key-value",
                "note": f"contains {secret_val}",
            },
        )
        raw_line = log_file.read_text(encoding="utf-8").strip()
        parsed = json.loads(raw_line)
        assert parsed == rec
        assert secret_val not in raw_line
        assert "AbCdEfGh12345678" not in raw_line
        assert "raw-api-key-value" not in raw_line
        assert parsed["details"]["api_key"] == "***"
        assert "/mcp/***" in parsed["details"]["url"]
