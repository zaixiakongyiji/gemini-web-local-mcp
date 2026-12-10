"""全部 16 个工具 Schema 扁平化、outputSchema 禁用与三档 ToolAnnotations 校验测试。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from gemini_web_local_mcp.config import WorkspaceRegistry
from gemini_web_local_mcp.schema_utils import inline_json_schema_defs
from gemini_web_local_mcp.server import create_mcp_server

EXPECTED_READONLY_TOOLS: frozenset[str] = frozenset(
    {
        "list_workspaces",
        "load_skill",
        "list_dir",
        "search_code",
        "read_files",
        "git_inspect",
        "poll_job",
        "window_screenshot",
    }
)
EXPECTED_CONTROLLED_TOOLS: frozenset[str] = frozenset(
    {
        "apply_patch",
        "write_file",
        "run_task",
        "git_mutate",
        "submit_research_report",
    }
)
EXPECTED_DESTRUCTIVE_TOOLS: frozenset[str] = frozenset(
    {
        "run_command",
        "control_job",
        "delete_path",
    }
)
EXPECTED_ALL_TOOLS: frozenset[str] = (
    EXPECTED_READONLY_TOOLS | EXPECTED_CONTROLLED_TOOLS | EXPECTED_DESTRUCTIVE_TOOLS
)


def _find_forbidden_schema_keys(node: Any, path: str = "$") -> list[str]:
    """递归扫描任意 JSON Schema 树，报告所有残留的 `$defs`、`definitions` 或 `$ref`。"""
    hits: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("$defs", "definitions", "$ref"):
                hits.append(f"{path}.{k}")
            hits.extend(_find_forbidden_schema_keys(v, f"{path}.{k}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            hits.extend(_find_forbidden_schema_keys(item, f"{path}[{idx}]"))
    return hits


class TestInlineJsonSchemaDefs:
    """`inline_json_schema_defs` 单元测试（嵌套引用、同级合并与循环引用安全退化）。"""

    def test_nested_refs_and_sibling_keywords(self) -> None:
        raw = {
            "type": "object",
            "$defs": {
                "Leaf": {"type": "string", "minLength": 1},
                "Item": {
                    "type": "object",
                    "properties": {
                        "name": {"$ref": "#/$defs/Leaf", "description": "item name"},
                    },
                    "required": ["name"],
                },
            },
            "properties": {
                "items": {
                    "type": "array",
                    "items": {"$ref": "#/$defs/Item"},
                }
            },
        }
        flat = inline_json_schema_defs(raw)
        assert _find_forbidden_schema_keys(flat) == []
        name_schema = flat["properties"]["items"]["items"]["properties"]["name"]
        assert name_schema["type"] == "string"
        assert name_schema["minLength"] == 1
        assert name_schema["description"] == "item name"

    def test_cyclic_ref_degrades_safely_without_ref_leak(self) -> None:
        cyclic = {
            "type": "object",
            "$defs": {
                "Node": {
                    "type": "object",
                    "properties": {
                        "next": {"$ref": "#/$defs/Node", "description": "next node"},
                    },
                }
            },
            "properties": {"root": {"$ref": "#/$defs/Node"}},
        }
        flat = inline_json_schema_defs(cyclic)
        assert _find_forbidden_schema_keys(flat) == []
        next_schema = flat["properties"]["root"]["properties"]["next"]
        assert next_schema["type"] == "object"
        assert next_schema["description"] == "next node"


class TestAllRegisteredToolSchemasAndAnnotations:
    """检查 `create_mcp_server(...)` 注册的全部 16 个工具 Schema 与三档权限注解。"""

    @pytest.mark.asyncio
    async def test_all_16_tools_flattened_and_three_tier_annotations(self, tmp_path: Path) -> None:
        registry = WorkspaceRegistry(tmp_path / "workspaces.json")
        mcp = create_mcp_server(registry)
        try:
            tools = await mcp.list_tools()
            assert len(tools) == 16

            names = {t.name for t in tools}
            assert names == EXPECTED_ALL_TOOLS

            readonly_names: set[str] = set()
            controlled_names: set[str] = set()
            destructive_names: set[str] = set()

            for tool in tools:
                # 1. inputSchema 绝不允许存在任何 $defs / definitions / $ref
                leaks = _find_forbidden_schema_keys(tool.inputSchema)
                assert leaks == [], f"工具 {tool.name} 的 inputSchema 存在未展开引用: {leaks}"

                # 2. outputSchema 必须严格为 None
                assert tool.outputSchema is None, f"工具 {tool.name} 的 outputSchema 不为 None: {tool.outputSchema}"

                # 3. 验证三档 ToolAnnotations
                ann = tool.annotations
                assert ann is not None, f"工具 {tool.name} 缺少 ToolAnnotations"
                assert ann.readOnlyHint is not None
                assert ann.destructiveHint is not None

                if ann.readOnlyHint is True and ann.destructiveHint is False:
                    readonly_names.add(tool.name)
                elif ann.readOnlyHint is False and ann.destructiveHint is False:
                    controlled_names.add(tool.name)
                elif ann.readOnlyHint is False and ann.destructiveHint is True:
                    destructive_names.add(tool.name)
                else:
                    pytest.fail(
                        f"工具 {tool.name} 出现非法注解组合: "
                        f"readOnlyHint={ann.readOnlyHint}, destructiveHint={ann.destructiveHint}"
                    )

            assert len(readonly_names) == 8
            assert len(controlled_names) == 5
            assert len(destructive_names) == 3
            assert readonly_names == EXPECTED_READONLY_TOOLS
            assert controlled_names == EXPECTED_CONTROLLED_TOOLS
            assert destructive_names == EXPECTED_DESTRUCTIVE_TOOLS
        finally:
            mcp._bridge_job_manager.shutdown()
