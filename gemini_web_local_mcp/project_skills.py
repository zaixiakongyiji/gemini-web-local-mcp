"""纯项目级 Skill 发现与按需读取模块（仅扫描工作区内部，绝不访问全局目录）。"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from gemini_web_local_mcp.security import (
    PathTraversalError,
    SensitivePathError,
    is_sensitive_path,
    validate_relative_path_syntax,
)

# 项目级 Skill 扫描根目录优先级：.agents/skills 高于 .agent/skills
SKILL_SEARCH_ROOTS: tuple[tuple[str, str], ...] = (
    (".agents", "skills"),
    (".agent", "skills"),
)


def parse_skill_frontmatter(text: str) -> dict[str, str]:
    """无第三方依赖解析 SKILL.md 顶部 YAML frontmatter 中的标量与多行块字段。"""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if not lines or lines[0].strip() != "---":
        return {}

    end_idx: int | None = None
    for i in range(1, len(lines)):
        marker = lines[i].strip()
        if marker in ("---", "..."):
            end_idx = i
            break
    if end_idx is None:
        return {}

    fm_lines = lines[1:end_idx]
    result: dict[str, str] = {}
    i = 0
    while i < len(fm_lines):
        raw_line = fm_lines[i]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or ":" not in raw_line:
            i += 1
            continue

        # 跳过非顶层缩进行
        if raw_line[0] in (" ", "\t"):
            i += 1
            continue

        key_part, val_part = raw_line.split(":", 1)
        key = key_part.strip()
        val = val_part.strip()

        # 支持 YAML 多行块标量（|、|-、>、>-）
        if val in ("|", "|-", "|+", ">", ">-", ">+"):
            is_folded = val.startswith(">")
            block_lines: list[str] = []
            i += 1
            block_indent: int | None = None
            while i < len(fm_lines):
                sub = fm_lines[i]
                if not sub.strip():
                    block_lines.append("")
                    i += 1
                    continue
                indent = len(sub) - len(sub.lstrip(" "))
                if indent == 0:
                    break
                if block_indent is None:
                    block_indent = indent
                block_lines.append(sub[min(indent, block_indent) :])
                i += 1
            joined = " ".join(part.strip() for part in block_lines if part.strip()) if is_folded else "\n".join(block_lines)
            result[key] = joined.strip()
            continue

        # 剥离对称单引号或双引号
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            quote = val[0]
            inner = val[1:-1]
            if quote == '"':
                inner = inner.replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
            else:
                inner = inner.replace("''", "'")
            val = inner

        result[key] = val.strip()
        i += 1

    return result


def _scan_skill_entries(ws_root: Path) -> list[dict[str, Any]]:
    """扫描工作区下的全部项目级 Skill 元数据与真实目录路径（`.agents` 优先于 `.agent`）。"""
    root_resolved = ws_root.resolve()
    if not root_resolved.is_dir():
        return []

    seen_names: set[str] = set()
    entries: list[dict[str, Any]] = []

    for parent_dir, skills_sub in SKILL_SEARCH_ROOTS:
        skills_base = root_resolved / parent_dir / skills_sub
        if not skills_base.is_dir():
            continue
        skills_base_resolved = skills_base.resolve()
        if not skills_base_resolved.is_relative_to(root_resolved):
            continue

        try:
            children = sorted(skills_base_resolved.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue

        for child in children:
            if not child.is_dir():
                continue
            try:
                skill_dir_resolved = child.resolve(strict=True)
            except OSError:
                continue
            if not skill_dir_resolved.is_relative_to(root_resolved):
                continue

            skill_md = skill_dir_resolved / "SKILL.md"
            if not skill_md.is_file():
                continue
            try:
                skill_md_resolved = skill_md.resolve(strict=True)
            except OSError:
                continue
            if not skill_md_resolved.is_relative_to(skill_dir_resolved):
                continue

            try:
                raw_bytes = skill_md_resolved.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw_bytes:
                continue
            try:
                text = raw_bytes.decode("utf-8-sig")
            except UnicodeDecodeError:
                continue

            fm = parse_skill_frontmatter(text)
            skill_name = fm.get("name", "").strip() or child.name
            description = fm.get("description", "").strip()
            dedup_key = skill_name.lower()
            if dedup_key in seen_names:
                continue
            seen_names.add(dedup_key)

            entries.append(
                {
                    "name": skill_name,
                    "dir_name": child.name,
                    "description": description,
                    "source": f"{parent_dir}/{skills_sub}/{child.name}",
                    "skill_dir": skill_dir_resolved,
                }
            )

    entries.sort(key=lambda item: item["name"].lower())
    return entries


def discover_project_skills(ws_root: Path | str) -> list[dict[str, str]]:
    """发现指定工作区内的项目级 Skill 摘要清单（供 `list_workspaces` 内联返回）。"""
    entries = _scan_skill_entries(Path(ws_root))
    return [
        {
            "name": item["name"],
            "description": item["description"],
            "source": item["source"],
        }
        for item in entries
    ]


def _collect_companion_files(
    skill_dir: Path,
    ws_root: Path,
    sensitive_globs: Sequence[str] | None,
) -> list[str]:
    """枚举 Skill 目录内所有合法、非敏感的附属文件相对路径（不含 SKILL.md 自身）。"""
    companions: list[str] = []
    for path in sorted(skill_dir.rglob("*")):
        if not path.is_file():
            continue
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_relative_to(skill_dir) or not resolved.is_relative_to(ws_root):
            continue
        rel_in_skill = resolved.relative_to(skill_dir).as_posix()
        if rel_in_skill.lower() == "skill.md":
            continue
        rel_in_ws = resolved.relative_to(ws_root).as_posix()
        if is_sensitive_path(rel_in_skill, sensitive_globs) or is_sensitive_path(rel_in_ws, sensitive_globs):
            continue
        companions.append(rel_in_skill)
    return companions


def read_project_skill(
    ws_root: Path | str,
    name: str,
    relative_file: str | None = None,
    *,
    sensitive_globs: Sequence[str] | None = None,
) -> dict[str, Any]:
    """受控读取指定项目 Skill 的 `SKILL.md` 或同目录附属文档，并返回附属文件相对路径清单。"""
    root_resolved = Path(ws_root).resolve()
    entries = _scan_skill_entries(root_resolved)
    lookup = name.strip().lower()
    if not lookup:
        raise ValueError("Skill 名称不能为空")

    matched: dict[str, Any] | None = None
    for item in entries:
        if item["name"].lower() == lookup or item["dir_name"].lower() == lookup:
            matched = item
            break

    if matched is None:
        available = ", ".join(item["name"] for item in entries) or "<无项目级 Skill>"
        raise FileNotFoundError(f"工作区内未找到项目级 Skill {name!r}；可用 Skill: {available}")

    skill_dir: Path = matched["skill_dir"]
    target_rel_raw = (relative_file or "").strip() or "SKILL.md"
    rel_posix = validate_relative_path_syntax(target_rel_raw)
    if rel_posix == PurePosixPath("."):
        rel_posix = PurePosixPath("SKILL.md")

    candidate = skill_dir / Path(*rel_posix.parts)
    try:
        resolved_target = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"Skill {matched['name']!r} 内不存在文件: {target_rel_raw!r}"
        ) from exc

    if not resolved_target.is_relative_to(skill_dir) or not resolved_target.is_relative_to(root_resolved):
        raise PathTraversalError(f"目标文件越出 Skill 目录边界: {target_rel_raw!r}")
    if not resolved_target.is_file():
        raise FileNotFoundError(f"目标路径不是普通文件: {target_rel_raw!r}")

    rel_in_skill = resolved_target.relative_to(skill_dir).as_posix()
    rel_in_ws = resolved_target.relative_to(root_resolved).as_posix()
    if is_sensitive_path(rel_in_skill, sensitive_globs) or is_sensitive_path(rel_in_ws, sensitive_globs):
        raise SensitivePathError(f"禁止通过 Skill 读取敏感文件: {target_rel_raw!r}")

    raw_bytes = resolved_target.read_bytes()
    if b"\x00" in raw_bytes:
        raise ValueError(f"拒绝读取二进制 Skill 文件: {rel_in_skill!r}")
    try:
        content = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Skill 文件不是有效 UTF-8 文本: {rel_in_skill!r}") from exc

    companions = _collect_companion_files(skill_dir, root_resolved, sensitive_globs)
    return {
        "name": matched["name"],
        "description": matched["description"],
        "source": matched["source"],
        "file": rel_in_skill,
        "content": content,
        "companion_files": companions,
    }


__all__ = [
    "SKILL_SEARCH_ROOTS",
    "discover_project_skills",
    "parse_skill_frontmatter",
    "read_project_skill",
]
