"""项目级 Skill 发现、优先级、附属文件沙箱读取与 workspaces.json 热重载测试。"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from gemini_web_local_mcp.config import WorkspaceRegistry
from gemini_web_local_mcp.project_skills import (
    discover_project_skills,
    parse_skill_frontmatter,
    read_project_skill,
)
from gemini_web_local_mcp.security import PathTraversalError, SensitivePathError


def _write_skill(skill_dir: Path, content: str) -> None:
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(content, encoding="utf-8")


class TestProjectSkillDiscoveryAndPrecedence:
    """`.agents/skills` 与 `.agent/skills` 发现与覆盖优先级测试。"""

    def test_discover_and_precedence(self, tmp_path: Path) -> None:
        ws = tmp_path / "repo"
        ws.mkdir()

        # .agents 与 .agent 同时定义同名 skill `shared-guide`，.agents 必须胜出
        _write_skill(
            ws / ".agents" / "skills" / "shared-guide",
            "---\nname: shared-guide\ndescription: From dot-agents (preferred)\n---\n# Preferred\n",
        )
        _write_skill(
            ws / ".agent" / "skills" / "shared-guide",
            "---\nname: shared-guide\ndescription: From legacy dot-agent\n---\n# Legacy\n",
        )
        # 仅存在于 .agent 的 skill 也应被发现
        _write_skill(
            ws / ".agent" / "skills" / "legacy-only",
            "---\nname: legacy-only\ndescription: >\n  Multi-line folded\n  description text\n---\n# Legacy Only\n",
        )
        # 缺少 frontmatter name 时回退到目录名
        _write_skill(
            ws / ".agents" / "skills" / "fallback-dir",
            "# No frontmatter here\nBody content.\n",
        )

        skills = discover_project_skills(ws)
        by_name = {item["name"]: item for item in skills}

        assert set(by_name.keys()) == {"fallback-dir", "legacy-only", "shared-guide"}
        assert by_name["shared-guide"]["description"] == "From dot-agents (preferred)"
        assert by_name["shared-guide"]["source"] == ".agents/skills/shared-guide"
        assert by_name["legacy-only"]["description"] == "Multi-line folded description text"
        assert by_name["legacy-only"]["source"] == ".agent/skills/legacy-only"
        assert by_name["fallback-dir"]["source"] == ".agents/skills/fallback-dir"

    def test_parse_frontmatter_quotes_and_blocks(self) -> None:
        text = (
            "---\n"
            'name: "quoted-skill"\n'
            "description: |\n"
            "  line one\n"
            "  line two\n"
            "---\n"
            "# Title\n"
        )
        fm = parse_skill_frontmatter(text)
        assert fm["name"] == "quoted-skill"
        assert fm["description"] == "line one\nline two"


class TestReadProjectSkillSandbox:
    """`read_project_skill` 附属文件读取、越界路径与敏感文件拦截测试。"""

    def test_read_skill_and_companion_file(self, tmp_path: Path) -> None:
        ws = tmp_path / "repo"
        skill_dir = ws / ".agents" / "skills" / "build-guide"
        _write_skill(
            skill_dir,
            "---\nname: build-guide\ndescription: Build instructions\n---\n# Build\nTOKEN-XYZ\n",
        )
        ref_file = skill_dir / "references" / "tips.md"
        ref_file.parent.mkdir(parents=True, exist_ok=True)
        ref_file.write_text("# Tips\nUse uv.\n", encoding="utf-8")
        # 放入敏感文件，验证不会出现在 companion_files 中且禁止读取
        (skill_dir / ".env").write_text("SECRET=1\n", encoding="utf-8")

        main_res = read_project_skill(ws, "build-guide")
        assert main_res["name"] == "build-guide"
        assert main_res["file"] == "SKILL.md"
        assert "TOKEN-XYZ" in main_res["content"]
        assert main_res["companion_files"] == ["references/tips.md"]

        comp_res = read_project_skill(ws, "build-guide", relative_file="references/tips.md")
        assert comp_res["file"] == "references/tips.md"
        assert "Use uv." in comp_res["content"]

        with pytest.raises(SensitivePathError):
            read_project_skill(ws, "build-guide", relative_file=".env")

    @pytest.mark.parametrize(
        "escape_rel",
        [
            "../../secret.txt",
            "../../../outside.txt",
            r"..\..\secret.txt",
            "references/../../../secret.txt",
            "/etc/passwd",
        ],
    )
    def test_read_skill_rejects_dotdot_escape(self, tmp_path: Path, escape_rel: str) -> None:
        ws = tmp_path / "repo"
        skill_dir = ws / ".agents" / "skills" / "demo-skill"
        _write_skill(skill_dir, "---\nname: demo-skill\ndescription: Demo\n---\nBody\n")
        (ws / "secret.txt").write_text("do-not-leak\n", encoding="utf-8")

        with pytest.raises(PathTraversalError):
            read_project_skill(ws, "demo-skill", relative_file=escape_rel)

    def test_read_skill_rejects_junction_escape(self, tmp_path: Path) -> None:
        ws = tmp_path / "repo"
        skill_dir = ws / ".agents" / "skills" / "demo-skill"
        _write_skill(skill_dir, "---\nname: demo-skill\ndescription: Demo\n---\nBody\n")
        other_dir = ws / "private_notes"
        other_dir.mkdir(parents=True, exist_ok=True)
        (other_dir / "leak.md").write_text("secret\n", encoding="utf-8")

        escape_link = skill_dir / "linked_out"
        if os.name == "nt":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(escape_link), str(other_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0
        else:
            escape_link.symlink_to(other_dir, target_is_directory=True)

        with pytest.raises(PathTraversalError):
            read_project_skill(ws, "demo-skill", relative_file="linked_out/leak.md")


class TestWorkspacesHotReload:
    """`workspaces.json` 基于 mtime/size 自动热重载测试（无需重启注册表实例）。"""

    def test_mtime_hot_reload_without_restarting_registry(self, tmp_path: Path) -> None:
        cfg_path = tmp_path / "workspaces.json"
        ws1 = tmp_path / "proj1"
        ws2 = tmp_path / "proj2"
        ws1.mkdir()
        ws2.mkdir()

        initial_payload = {
            "default_workspace": "proj1",
            "workspaces": {
                "proj1": {"path": str(ws1), "description": "First repo"},
            },
        }
        cfg_path.write_text(json.dumps(initial_payload, indent=2), encoding="utf-8")

        # 仅实例化一次 WorkspaceRegistry，模拟长驻 MCP 服务不重启
        registry = WorkspaceRegistry(cfg_path)
        assert list(registry.list_workspaces().keys()) == ["proj1"]
        alias, entry, root = registry.resolve_workspace_entry(None)
        assert alias == "proj1"
        assert entry.description == "First repo"
        assert root == ws1.resolve()

        # 外部直接修改 workspaces.json（新增 proj2 并切换默认工作区）
        updated_payload = {
            "default_workspace": "proj2",
            "workspaces": {
                "proj1": {"path": str(ws1), "description": "First repo updated"},
                "proj2": {"path": str(ws2), "description": "Hot-reloaded second repo"},
            },
        }
        cfg_path.write_text(json.dumps(updated_payload, indent=2), encoding="utf-8")
        # 显式推进 mtime 避免极快写入落在同一文件系统时间戳粒度内
        stat = cfg_path.stat()
        os.utime(cfg_path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))

        ws_map = registry.list_workspaces()
        assert set(ws_map.keys()) == {"proj1", "proj2"}
        assert ws_map["proj1"].description == "First repo updated"
        assert ws_map["proj2"].description == "Hot-reloaded second repo"

        alias2, _entry2, root2 = registry.resolve_workspace_entry(None)
        assert alias2 == "proj2"
        assert root2 == ws2.resolve()

        # 再通过外部删除 proj1 验证热移除
        shrunk_payload = {
            "default_workspace": "proj2",
            "workspaces": {
                "proj2": {"path": str(ws2), "description": "Only proj2"},
            },
        }
        time.sleep(0.01)
        cfg_path.write_text(json.dumps(shrunk_payload, indent=2), encoding="utf-8")
        stat2 = cfg_path.stat()
        os.utime(cfg_path, ns=(stat2.st_atime_ns, stat2.st_mtime_ns + 4_000_000_000))

        assert list(registry.list_workspaces().keys()) == ["proj2"]
        with pytest.raises(KeyError):
            registry.resolve_workspace_entry("proj1")
