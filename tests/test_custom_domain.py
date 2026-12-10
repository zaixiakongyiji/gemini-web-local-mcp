"""自定义域名、DNS Rebinding 自动锁定与 Cloudflare Named/Token 隧道 CLI 单元测试。"""

from __future__ import annotations

import io
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from gemini_web_local_mcp import cli
from gemini_web_local_mcp.config import (
    BridgeConfig,
    WorkspaceRegistry,
    normalize_public_hostname,
)
from gemini_web_local_mcp.server import create_asgi_app, create_mcp_server


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _RunningUvicorn:
    """后台线程运行真实 uvicorn ASGI 服务的测试辅助类。"""

    def __init__(self, app: Any, port: int) -> None:
        self.config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
        )
        self.server = uvicorn.Server(self.config)
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if self.server.started:
                return
            if not self.thread.is_alive():
                raise RuntimeError("uvicorn 测试服务提前退出")
            time.sleep(0.05)
        raise TimeoutError("等待 uvicorn 测试服务启动超时")

    def stop(self) -> None:
        self.server.should_exit = True
        if self.thread is not None:
            self.thread.join(timeout=10.0)


class _FakePopen:
    """用于拦截 cloudflared 启动参数与环境变量的假子进程对象。"""

    def __init__(
        self,
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        lines: list[str] | None = None,
    ) -> None:
        self.cmd = list(cmd)
        self.env = dict(env) if env is not None else None
        self.stdout = io.StringIO("\n".join(lines or []) + ("\n" if lines else ""))
        self.terminated = False
        self._returncode: int | None = None

    def poll(self) -> int | None:
        return self._returncode

    def terminate(self) -> None:
        self.terminated = True
        self._returncode = 0

    def kill(self) -> None:
        self.terminated = True
        self._returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        self._returncode = 0 if self._returncode is None else self._returncode
        return self._returncode


# ---------------------------------------------------------------------------
# 1. public_hostname 规范化与配置解析
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("mcp.example.com", "mcp.example.com"),
        ("https://mcp.example.com/", "mcp.example.com"),
        ("HTTPS://MCP.Example.COM///", "mcp.example.com"),
        ("http://mcp.example.com:8443/mcp/ignored", "mcp.example.com:8443"),
        ("mcp.example.com:8443/", "mcp.example.com:8443"),
    ],
)
def test_normalize_public_hostname_valid(raw: str | None, expected: str | None) -> None:
    assert normalize_public_hostname(raw) == expected
    cfg = BridgeConfig(public_hostname=raw)
    assert cfg.public_hostname == expected


@pytest.mark.parametrize(
    "invalid",
    [
        "ftp://mcp.example.com",
        "user:pass@mcp.example.com",
        "mcp example.com",
        ":8443",
        "https://mcp.example.com:99999",
    ],
)
def test_normalize_public_hostname_rejects_invalid(invalid: str) -> None:
    with pytest.raises(ValueError):
        normalize_public_hostname(invalid)
    with pytest.raises(ValueError):
        BridgeConfig(public_hostname=invalid)


# ---------------------------------------------------------------------------
# 2. allowed_hosts 自动填充与真实 HTTP DNS Rebinding 防护
# ---------------------------------------------------------------------------


def test_server_auto_populates_allowed_hosts_from_public_hostname(tmp_path: Path) -> None:
    cfg_path = tmp_path / "workspaces.json"
    cfg_path.write_text(
        json.dumps({"public_hostname": "https://mcp.example.com/"}, indent=2),
        encoding="utf-8",
    )
    registry = WorkspaceRegistry(cfg_path)
    mcp = create_mcp_server(registry, secret="s" * 43)

    ts = mcp.settings.transport_security
    assert ts is not None
    assert ts.enable_dns_rebinding_protection is True
    assert "mcp.example.com" in ts.allowed_hosts
    assert "127.0.0.1" in ts.allowed_hosts
    assert "127.0.0.1:*" in ts.allowed_hosts
    assert "localhost" in ts.allowed_hosts
    assert "localhost:*" in ts.allowed_hosts


def test_server_explicit_allowed_hosts_override_is_respected(tmp_path: Path) -> None:
    cfg_path = tmp_path / "workspaces.json"
    cfg_path.write_text(
        json.dumps({"public_hostname": "mcp.example.com"}, indent=2),
        encoding="utf-8",
    )
    registry = WorkspaceRegistry(cfg_path)
    mcp = create_mcp_server(registry, secret="s" * 43, allowed_hosts=["only.example.org"])

    ts = mcp.settings.transport_security
    assert ts is not None
    assert ts.enable_dns_rebinding_protection is True
    assert ts.allowed_hosts == ["only.example.org"]


@pytest.mark.asyncio
async def test_custom_domain_dns_rebinding_http_enforcement(tmp_path: Path) -> None:
    """真实 Uvicorn 验证：伪造 Host 返回 421，合法自定义域名与本机回环均正常放行。"""
    cfg_path = tmp_path / "workspaces.json"
    cfg_path.write_text(
        json.dumps({"public_hostname": "https://mcp.example.com/"}, indent=2),
        encoding="utf-8",
    )
    registry = WorkspaceRegistry(cfg_path)
    secret = registry.get_secret()
    asgi_app = create_asgi_app(registry, secret=secret)

    port = _find_free_port()
    runner = _RunningUvicorn(asgi_app, port)
    runner.start()

    init_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "1.0.0"},
        },
    }
    mcp_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    try:
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{port}", timeout=10.0, trust_env=False
        ) as client:
            # 1. 本机回环 /health 正常返回 200
            health_resp = await client.get("/health")
            assert health_resp.status_code == 200
            assert health_resp.json()["status"] == "ok"

            # 2. 伪造 Host 头访问 /mcp/<secret> 被 DNS Rebinding 保护拦截（421）
            spoofed_resp = await client.post(
                f"/mcp/{secret}",
                json=init_body,
                headers={**mcp_headers, "Host": "evil.attacker.example"},
            )
            assert spoofed_resp.status_code == 421

            # 3. 合法自定义域名 Host: mcp.example.com 正常通过并返回 initialize 响应
            domain_resp = await client.post(
                f"/mcp/{secret}",
                json=init_body,
                headers={**mcp_headers, "Host": "mcp.example.com"},
            )
            assert domain_resp.status_code == 200
            assert "Gemini Web Local MCP" in domain_resp.text

            # 4. 本机回环 Host: 127.0.0.1:<port> 同样放行（便于本机自测）
            loopback_resp = await client.post(
                f"/mcp/{secret}",
                json=init_body,
                headers=mcp_headers,
            )
            assert loopback_resp.status_code == 200
            assert "Gemini Web Local MCP" in loopback_resp.text
    finally:
        runner.stop()


# ---------------------------------------------------------------------------
# 3. CLI 参数互斥与错误处理
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--quick-tunnel", "--named-tunnel", "my-tunnel"],
        ["--quick-tunnel", "--tunnel-token", "dummy-token-value"],
        ["--quick-tunnel", "--tunnel-token-env"],
        ["--named-tunnel", "my-tunnel", "--tunnel-token", "dummy-token-value"],
        ["--named-tunnel", "my-tunnel", "--tunnel-token-env", "CLOUDFLARE_TUNNEL_TOKEN"],
        ["--tunnel-token", "dummy-token-value", "--tunnel-token-env"],
    ],
)
def test_cli_tunnel_mode_mutual_exclusion(
    extra_args: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = tmp_path / "workspaces.json"
    code = cli.main(["serve", "--config", str(cfg_path), *extra_args])
    captured = capsys.readouterr()
    assert code == 1
    assert "互斥" in captured.err


def test_cli_tunnel_token_env_missing_returns_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CLOUDFLARE_TUNNEL_TOKEN", raising=False)
    cfg_path = tmp_path / "workspaces.json"
    code = cli.main(["serve", "--config", str(cfg_path), "--tunnel-token-env"])
    captured = capsys.readouterr()
    assert code == 1
    assert "CLOUDFLARE_TUNNEL_TOKEN" in captured.err


def test_cli_invalid_public_hostname_returns_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = tmp_path / "workspaces.json"
    code = cli.main(["serve", "--config", str(cfg_path), "--public-hostname", "ftp://mcp.example.com"])
    captured = capsys.readouterr()
    assert code == 1
    assert "非法 public_hostname" in captured.err


# ---------------------------------------------------------------------------
# 4. Mock Popen 验证 TUNNEL_TOKEN 仅通过 env 传递（绝不泄漏到 argv 与日志）
# ---------------------------------------------------------------------------


def test_cli_tunnel_token_uses_env_never_argv_and_masks_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = tmp_path / "workspaces.json"
    fake_cf = tmp_path / "cloudflared"
    fake_cf.write_text("#!/bin/sh\n", encoding="utf-8")

    secret_token = "eyJhIjoiZmFrZS10dW5uZWwtdG9rZW4tMTIzNDU2Nzg5MCJ9"
    spawned: list[_FakePopen] = []
    captured_apps: list[Any] = []

    def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        proc = _FakePopen(
            cmd,
            env=kwargs.get("env"),
            lines=[
                "INF Registered tunnel connection connIndex=0",
                f"ERR simulated error containing token {secret_token}",
            ],
        )
        spawned.append(proc)
        return proc

    def _fake_uvicorn_run(app: Any, **_kwargs: Any) -> None:
        captured_apps.append(app)
        # 等待 watcher 线程消费完模拟日志行
        time.sleep(0.05)

    monkeypatch.setattr(cli.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(cli.uvicorn, "run", _fake_uvicorn_run)

    port = _find_free_port()
    code = cli.main(
        [
            "serve",
            "--config",
            str(cfg_path),
            "--port",
            str(port),
            "--cloudflared",
            str(fake_cf),
            "--tunnel-token",
            secret_token,
            "--public-hostname",
            "https://mcp.example.com/",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert len(spawned) == 1

    proc = spawned[0]
    # 严禁原始 token 出现在子进程命令行参数 argv 中
    assert proc.cmd == [str(fake_cf.resolve()), "tunnel", "--protocol", "http2", "--no-autoupdate", "run"]
    assert all(secret_token not in arg for arg in proc.cmd)
    # 必须通过环境变量 TUNNEL_TOKEN 注入
    assert proc.env is not None
    assert proc.env.get("TUNNEL_TOKEN") == secret_token

    # 日志与终端输出绝不泄露原始 token，且高亮打印自定义域名连接串
    assert secret_token not in captured.out
    assert secret_token not in captured.err
    assert "[REDACTED]" in captured.err
    assert "https://mcp.example.com/mcp/" in captured.out

    # ASGI 服务已自动锁定 DNS Rebinding Host 到 mcp.example.com
    assert len(captured_apps) == 1
    ts = captured_apps[0].mcp.settings.transport_security
    assert ts.enable_dns_rebinding_protection is True
    assert "mcp.example.com" in ts.allowed_hosts


def test_cli_tunnel_token_env_default_and_custom_var(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = tmp_path / "workspaces.json"
    fake_cf = tmp_path / "cloudflared"
    fake_cf.write_text("#!/bin/sh\n", encoding="utf-8")

    env_token = "cf-env-secret-token-9876543210"
    monkeypatch.setenv("CLOUDFLARE_TUNNEL_TOKEN", env_token)

    spawned: list[_FakePopen] = []

    def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        proc = _FakePopen(cmd, env=kwargs.get("env"))
        spawned.append(proc)
        return proc

    monkeypatch.setattr(cli.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(cli.uvicorn, "run", lambda _app, **_kw: None)

    code = cli.main(
        [
            "serve",
            "--config",
            str(cfg_path),
            "--port",
            str(_find_free_port()),
            "--cloudflared",
            str(fake_cf),
            "--tunnel-token-env",
            "--public-hostname",
            "mcp.example.com",
        ]
    )
    assert code == 0
    assert len(spawned) == 1
    assert spawned[0].env is not None
    assert spawned[0].env.get("TUNNEL_TOKEN") == env_token
    assert all(env_token not in arg for arg in spawned[0].cmd)

    # 自定义环境变量名同样支持且不泄露到 argv
    custom_token = "cf-custom-var-secret-555555"
    monkeypatch.setenv("CUSTOM_CF_TOKEN", custom_token)
    spawned.clear()
    code_custom = cli.main(
        [
            "serve",
            "--config",
            str(cfg_path),
            "--port",
            str(_find_free_port()),
            "--cloudflared",
            str(fake_cf),
            "--tunnel-token-env",
            "CUSTOM_CF_TOKEN",
            "--public-hostname",
            "mcp.example.com",
        ]
    )
    assert code_custom == 0
    assert len(spawned) == 1
    assert spawned[0].env is not None
    assert spawned[0].env.get("TUNNEL_TOKEN") == custom_token
    assert all(custom_token not in arg for arg in spawned[0].cmd)


def test_cli_reverse_proxy_public_hostname_without_tunnel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """自有反代模式（仅传 --public-hostname）：不拉起 cloudflared，自动锁定 Host 并打印连接串。"""
    cfg_path = tmp_path / "workspaces.json"
    captured_apps: list[Any] = []

    def _fail_popen(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("自有反代模式不应启动 cloudflared 子进程")

    monkeypatch.setattr(cli.subprocess, "Popen", _fail_popen)
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **_kw: captured_apps.append(app))

    code = cli.main(
        [
            "serve",
            "--config",
            str(cfg_path),
            "--port",
            str(_find_free_port()),
            "--public-hostname",
            "https://mcp.example.com/",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "https://mcp.example.com/mcp/" in captured.out
    assert len(captured_apps) == 1
    ts = captured_apps[0].mcp.settings.transport_security
    assert ts.enable_dns_rebinding_protection is True
    assert "mcp.example.com" in ts.allowed_hosts


def test_cli_named_tunnel_invokes_expected_argv_and_prints_banner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = tmp_path / "workspaces.json"
    fake_cf = tmp_path / "cloudflared"
    fake_cf.write_text("#!/bin/sh\n", encoding="utf-8")

    spawned: list[_FakePopen] = []

    def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        proc = _FakePopen(cmd, env=kwargs.get("env"))
        spawned.append(proc)
        return proc

    monkeypatch.setattr(cli.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(cli.uvicorn, "run", lambda _app, **_kw: None)

    code = cli.main(
        [
            "serve",
            "--config",
            str(cfg_path),
            "--port",
            str(_find_free_port()),
            "--cloudflared",
            str(fake_cf),
            "--named-tunnel",
            "gemini-local-mcp",
            "--public-hostname",
            "mcp.example.com",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert len(spawned) == 1
    assert spawned[0].cmd == [
        str(fake_cf.resolve()),
        "tunnel",
        "--protocol",
        "http2",
        "--no-autoupdate",
        "run",
        "gemini-local-mcp",
    ]
    assert "https://mcp.example.com/mcp/" in captured.out
