"""真实 Uvicorn ASGI + 官方 `streamablehttp_client` 端到端协议、鉴权与工具集成测试。"""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from gemini_web_local_mcp import tools_fs
from gemini_web_local_mcp.config import WorkspaceRegistry
from gemini_web_local_mcp.server import create_asgi_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _init_git_repo(repo_dir: Path) -> None:
    """在临时目录初始化可提交的本地 Git 仓库。"""
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test Bot"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "bot@example.com"], cwd=str(repo_dir), check=True, capture_output=True)


def _extract_json_text(call_result: Any) -> dict[str, Any]:
    assert call_result.isError is not True, f"工具调用返回错误: {call_result.content}"
    assert call_result.content, "工具调用返回空内容"
    text_block = call_result.content[0]
    assert text_block.type == "text"
    return json.loads(text_block.text)


class _RunningUvicorn:
    """在后台线程托管真实 uvicorn ASGI 服务的上下文管理器。"""

    def __init__(self, app: Any, port: int) -> None:
        self.app = app
        self.port = port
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


@pytest.mark.asyncio
async def test_full_server_security_and_tool_roundtrips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """基于真实 Uvicorn 与官方 streamablehttp_client 端到端验证鉴权、健康检查、会话 TTL 与核心工具闭环。"""
    repo_dir = tmp_path / "demo_repo"
    _init_git_repo(repo_dir)

    # 构造 CRLF Python 文件与项目级 Skill
    app_py = repo_dir / "app.py"
    app_py.write_bytes(b"def greet(name: str) -> str:\r\n    return f'Hello, {name}!'\r\n")
    (repo_dir / "scratch.txt").write_text("temp to trash\n", encoding="utf-8")

    skill_dir = repo_dir / ".agents" / "skills" / "demo-guide"
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo-guide\ndescription: Demo repo workflow guide\n---\n# Demo\nTOKEN: SKILL-E2E-99\n",
        encoding="utf-8",
    )
    (skill_dir / "extra.md").write_text("Companion doc body.\n", encoding="utf-8")

    subprocess.run(["git", "add", "app.py", "scratch.txt"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "chore: initial commit"], cwd=str(repo_dir), check=True, capture_output=True)

    # 配置 workspaces.json 与预设任务
    cfg_path = tmp_path / "workspaces.json"
    registry = WorkspaceRegistry(cfg_path)
    registry.add_workspace(
        "demo",
        repo_dir,
        description="E2E demo repository",
        set_default=True,
        tasks={"echo": {"argv": [sys.executable, "-c", "print('TASK-OK-123')"], "description": "Print marker"}},
    )
    secret = registry.get_secret()

    # Mock delete_path 内部的 send2trash，避免向真实操作系统回收站写入测试垃圾
    trashed_paths: list[str] = []

    def _fake_send2trash(target_str: str) -> None:
        trashed_paths.append(target_str)
        Path(target_str).unlink()

    monkeypatch.setattr(tools_fs, "send2trash", _fake_send2trash)

    asgi_app = create_asgi_app(registry, secret=secret)
    assert asgi_app.session_manager.session_idle_timeout == 4200.0

    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    runner = _RunningUvicorn(asgi_app, port)
    runner.start()

    try:
        # 1. HTTP 安全边界验证：错密钥 404、伪造代理头访问 /health 404、直连回环 /health 200
        async with httpx.AsyncClient(base_url=base_url, timeout=10.0) as client:
            resp_wrong = await client.post("/mcp/wrong-secret-token", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert resp_wrong.status_code == 404
            assert resp_wrong.content == b""
            assert "www-authenticate" not in {k.lower() for k in resp_wrong.headers.keys()}

            resp_root = await client.get("/")
            assert resp_root.status_code == 404
            assert resp_root.content == b""
            assert "www-authenticate" not in {k.lower() for k in resp_root.headers.keys()}

            resp_xff = await client.get("/health", headers={"X-Forwarded-For": "203.0.113.10"})
            assert resp_xff.status_code == 404
            assert resp_xff.content == b""

            resp_cf = await client.get("/health", headers={"CF-Connecting-Ip": "203.0.113.11"})
            assert resp_cf.status_code == 404
            assert resp_cf.content == b""

            resp_health = await client.get("/health")
            assert resp_health.status_code == 200
            health_data = resp_health.json()
            assert health_data["status"] == "ok"
            assert health_data["workspaces"] == 1

        # 2. 官方 Streamable HTTP Client 端到端 MCP 会话与工具往返
        mcp_url = f"{base_url}/mcp/{secret}"
        async with streamablehttp_client(mcp_url) as (read_stream, write_stream, get_session_id):
            async with ClientSession(read_stream, write_stream) as session:
                init_res = await session.initialize()
                assert init_res.serverInfo.name == "Gemini Web Local MCP"
                assert get_session_id() is not None

                tools_res = await session.list_tools()
                assert len(tools_res.tools) == 15

                # 2a. list_workspaces
                ws_payload = _extract_json_text(await session.call_tool("list_workspaces", {}))
                assert ws_payload["workspace_count"] == 1
                ws_item = ws_payload["workspaces"][0]
                assert ws_item["alias"] == "demo"
                assert ws_item["git_branch"] == "main"
                assert any(s["name"] == "demo-guide" for s in ws_item["project_skills"])

                # 2b. load_skill (SKILL.md + companion + traversal block)
                skill_payload = _extract_json_text(
                    await session.call_tool("load_skill", {"workspace": "demo", "name": "demo-guide"})
                )
                assert "SKILL-E2E-99" in skill_payload["content"]
                assert "extra.md" in skill_payload["companion_files"]

                comp_payload = _extract_json_text(
                    await session.call_tool(
                        "load_skill",
                        {"workspace": "demo", "name": "demo-guide", "relative_file": "extra.md"},
                    )
                )
                assert "Companion doc body." in comp_payload["content"]

                bad_skill_res = await session.call_tool(
                    "load_skill",
                    {"workspace": "demo", "name": "demo-guide", "relative_file": "../../app.py"},
                )
                assert bad_skill_res.isError is True

                # 2c. read_files -> apply_patch (保留 CRLF)
                read_payload = _extract_json_text(
                    await session.call_tool(
                        "read_files",
                        {"workspace": "demo", "targets": [{"path": "app.py"}]},
                    )
                )
                file_info = read_payload["files"][0]
                assert file_info["newline"] == "CRLF"
                old_sha = file_info["sha256"]

                patch_payload = _extract_json_text(
                    await session.call_tool(
                        "apply_patch",
                        {
                            "workspace": "demo",
                            "patches": [
                                {
                                    "path": "app.py",
                                    "expected_sha256": old_sha,
                                    "hunks": [
                                        {
                                            "target": "return f'Hello, {name}!'",
                                            "replacement": "return f'Hi, {name}!'",
                                            "expected_count": 1,
                                        }
                                    ],
                                }
                            ],
                        },
                    )
                )
                assert patch_payload["patched_files"][0]["newline"] == "CRLF"
                disk_bytes = app_py.read_bytes()
                assert disk_bytes == b"def greet(name: str) -> str:\r\n    return f'Hi, {name}!'\r\n"

                # 2d. git_inspect (status & diff)
                diff_payload = _extract_json_text(
                    await session.call_tool("git_inspect", {"workspace": "demo", "action": "diff"})
                )
                assert "-    return f'Hello, {name}!'" in diff_payload["output"]
                assert "+    return f'Hi, {name}!'" in diff_payload["output"]

                # 2e. git_mutate 安全护栏：拦截 `git add .`、`-A`、`push`、`reset`，放行显式 stage + commit
                bad_stage_dot = await session.call_tool(
                    "git_mutate", {"workspace": "demo", "action": "stage", "files": ["."]}
                )
                assert bad_stage_dot.isError is True

                bad_stage_all = await session.call_tool(
                    "git_mutate", {"workspace": "demo", "action": "stage", "files": ["-A"]}
                )
                assert bad_stage_all.isError is True

                bad_push = await session.call_tool(
                    "git_mutate", {"workspace": "demo", "action": "push"}
                )
                assert bad_push.isError is True

                bad_reset = await session.call_tool(
                    "git_mutate", {"workspace": "demo", "action": "reset"}
                )
                assert bad_reset.isError is True

                stage_ok = _extract_json_text(
                    await session.call_tool(
                        "git_mutate", {"workspace": "demo", "action": "stage", "files": ["app.py"]}
                    )
                )
                assert stage_ok["exit_code"] == 0

                commit_ok = _extract_json_text(
                    await session.call_tool(
                        "git_mutate",
                        {"workspace": "demo", "action": "commit", "message": "feat: update greeting"},
                    )
                )
                assert commit_ok["exit_code"] == 0

                # 2f. delete_path（经由 send2trash 移入回收站，禁止删 .git）
                bad_del_git = await session.call_tool(
                    "delete_path", {"workspace": "demo", "path": ".git"}
                )
                assert bad_del_git.isError is True

                del_ok = _extract_json_text(
                    await session.call_tool(
                        "delete_path", {"workspace": "demo", "path": "scratch.txt"}
                    )
                )
                assert del_ok["trashed"] is True
                assert len(trashed_paths) == 1
                assert Path(trashed_paths[0]).resolve() == (repo_dir / "scratch.txt").resolve()
                assert not (repo_dir / "scratch.txt").exists()

                # 2g. submit_research_report（落盘到 reports_dir 并清洗恶意 job_id）
                rep_payload = _extract_json_text(
                    await session.call_tool(
                        "submit_research_report",
                        {
                            "title": "Architecture Review",
                            "markdown_content": "# Report\n\nAll checks passed.\n",
                            "job_id": "../../evil_report_01",
                            "summary": "Short summary",
                            "sources": ["https://example.com/spec"],
                            "tags": ["e2e", "mcp"],
                        },
                    )
                )
                assert rep_payload["ok"] is True
                assert ".." not in rep_payload["job_id"]
                saved_md = registry.resolve_reports_dir() / rep_payload["markdown_file"]
                saved_meta = registry.resolve_reports_dir() / rep_payload["metadata_file"]
                assert saved_md.is_file()
                assert saved_meta.is_file()
                assert "All checks passed." in saved_md.read_text(encoding="utf-8")
                meta_obj = json.loads(saved_meta.read_text(encoding="utf-8"))
                assert meta_obj["title"] == "Architecture Review"
                assert meta_obj["sources"] == ["https://example.com/spec"]

                # 2h. run_task 预设任务执行
                task_payload = _extract_json_text(
                    await session.call_tool("run_task", {"workspace": "demo", "task": "echo", "wait_sec": 10})
                )
                assert task_payload["status"] == "completed"
                assert task_payload["exit_code"] == 0
                assert "TASK-OK-123" in task_payload["output"]
    finally:
        runner.stop()
        # 给事件循环一点时间完成连接收尾
        await asyncio.sleep(0.05)
