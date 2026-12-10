"""JSON Schema `$defs`/`$ref` 递归内联展开与 FastMCP 工具 Schema 扁平化。"""

from __future__ import annotations

import copy
from typing import Any


def _unescape_json_pointer(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def _resolve_local_ref(ref: str, root: dict[str, Any]) -> Any | None:
    """按 JSON Pointer 解析本地 `#/...` 引用目标。"""
    if not ref.startswith("#/"):
        return None
    parts = [_unescape_json_pointer(part) for part in ref[2:].split("/")]
    current: Any = root
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def inline_json_schema_defs(schema: dict[str, Any]) -> dict[str, Any]:
    """递归内联所有本地 `#/$defs/...`（及 `#/definitions/...`）引用并移除定义表。"""
    root_copy = copy.deepcopy(schema)

    def _walk(node: Any, visiting: frozenset[str]) -> Any:
        if isinstance(node, list):
            return [_walk(item, visiting) for item in node]

        if not isinstance(node, dict):
            return node

        # 处理 $ref 内联，同时保留并合并同级关键字（如 description、default）
        if "$ref" in node and isinstance(node["$ref"], str):
            ref_str = node["$ref"]
            siblings = {
                k: _walk(v, visiting)
                for k, v in node.items()
                if k not in ("$ref", "$defs", "definitions")
            }

            if ref_str in visiting:
                # 遇到循环引用时安全退化为通用对象，避免无限递归与残留 $ref
                fallback: dict[str, Any] = {"type": "object"}
                fallback.update(siblings)
                return fallback

            target = _resolve_local_ref(ref_str, root_copy)
            if isinstance(target, dict):
                resolved = _walk(copy.deepcopy(target), visiting | {ref_str})
                if isinstance(resolved, dict):
                    merged = dict(resolved)
                    merged.update(siblings)
                    return merged
                return resolved

            # 无法解析的非本地或悬空引用同样剥离 $ref 防止前端校验报错
            fallback_unresolved: dict[str, Any] = {"type": "object"}
            fallback_unresolved.update(siblings)
            return fallback_unresolved

        out: dict[str, Any] = {}
        for key, value in node.items():
            if key in ("$defs", "definitions"):
                continue
            out[key] = _walk(value, visiting)
        return out

    flattened = _walk(root_copy, frozenset())
    return flattened if isinstance(flattened, dict) else {}


def flatten_fastmcp_tool_schemas(mcp: Any) -> int:
    """遍历 FastMCP 已注册工具，展开 `parameters` 中的 `$defs` 并关闭 `output_schema`。"""
    tool_manager = getattr(mcp, "_tool_manager", None)
    if tool_manager is None or not hasattr(tool_manager, "list_tools"):
        raise TypeError("传入对象不是有效的 FastMCP 实例（缺少 _tool_manager.list_tools）")

    tools = tool_manager.list_tools()
    count = 0
    for tool in tools:
        params = getattr(tool, "parameters", None)
        if isinstance(params, dict):
            tool.parameters = inline_json_schema_defs(params)
        # 同时兼容 FastMCP 1.x (fn_metadata.output_schema) 与自定义/新版属性
        fn_meta = getattr(tool, "fn_metadata", None)
        if fn_meta is not None:
            if hasattr(fn_meta, "output_schema"):
                fn_meta.output_schema = None
            if hasattr(fn_meta, "output_model"):
                fn_meta.output_model = None
            if hasattr(fn_meta, "wrap_output"):
                fn_meta.wrap_output = False
        if hasattr(tool, "output_schema"):
            try:
                tool.output_schema = None
            except AttributeError:
                pass
        if hasattr(tool, "structured_output"):
            try:
                tool.structured_output = False
            except AttributeError:
                pass
        count += 1
    return count


# 与设计文档命名保持兼容的别名
inline_tool_schemas = flatten_fastmcp_tool_schemas

__all__ = [
    "flatten_fastmcp_tool_schemas",
    "inline_json_schema_defs",
    "inline_tool_schemas",
]
