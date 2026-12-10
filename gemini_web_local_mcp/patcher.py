"""原始字节 SHA-256 校验、CRLF/BOM 保持与多文件原子补丁引擎。"""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class PatchError(ValueError):
    """补丁或原子写入基类异常。"""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.details: dict[str, Any] = details or {}


class BinaryFileError(PatchError):
    """检测到 NUL 字节或非 UTF-8 二进制文件时抛出。"""


class Sha256MismatchError(PatchError):
    """文件原始字节 SHA-256 乐观锁校验失败时抛出。"""


class PatchMatchError(PatchError):
    """补丁片段命中次数与 `expected_count` 不符时抛出。"""

    def __init__(
        self,
        message: str,
        *,
        match_count: int,
        expected_count: int,
        match_lines: list[int],
        path: str = "",
        hunk_index: int = 0,
    ) -> None:
        super().__init__(
            message,
            details={
                "path": path,
                "hunk_index": hunk_index,
                "match_count": match_count,
                "expected_count": expected_count,
                "match_lines": match_lines,
            },
        )
        self.match_count = match_count
        self.expected_count = expected_count
        self.match_lines = match_lines
        self.path = path
        self.hunk_index = hunk_index


class PatchHunk(BaseModel):
    """单段文本替换指令。"""

    target: str
    replacement: str
    expected_count: int = Field(default=1, ge=1)


class ResolvedFilePatch(BaseModel):
    """已完成工作区沙箱解析的单文件补丁任务。"""

    path: Path
    expected_sha256: str
    hunks: list[PatchHunk] = Field(min_length=1)
    display_path: str | None = None


@dataclass
class _PreparedWrite:
    path: Path
    display_path: str
    original_bytes: bytes
    new_bytes: bytes
    old_sha256: str
    new_sha256: str
    encoding: str
    newline: str
    hunks_applied: int


def compute_sha256_bytes(data: bytes) -> str:
    """计算原始字节序列的十六进制 SHA-256 摘要。"""
    return hashlib.sha256(data).hexdigest()


def compute_file_sha256(path: Path | str) -> str:
    """计算文件原始字节的 SHA-256 摘要。"""
    return compute_sha256_bytes(Path(path).read_bytes())


def is_binary_bytes(data: bytes) -> bool:
    """基于 NUL 字节判断数据是否为二进制文件。"""
    return b"\x00" in data


def detect_encoding_and_newline(raw: bytes, *, display_path: str = "") -> tuple[str, str, str]:
    """校验非二进制文本并检测编码（`utf-8`/`utf-8-sig`）与换行风格（`CRLF`/`LF`）。"""
    if is_binary_bytes(raw):
        raise BinaryFileError(f"检测到 NUL 字节，拒绝按文本读写二进制文件: {display_path or '<bytes>'}")

    if raw.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
        try:
            decoded = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise BinaryFileError(f"文件包含无效 UTF-8 字节序列: {display_path or '<bytes>'}") from exc
    else:
        encoding = "utf-8"
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BinaryFileError(f"文件包含无效 UTF-8 字节序列: {display_path or '<bytes>'}") from exc

    crlf_count = decoded.count("\r\n")
    lf_only_count = decoded.count("\n") - crlf_count
    newline = "CRLF" if (crlf_count > 0 and crlf_count >= lf_only_count) else "LF"
    lf_text = decoded.replace("\r\n", "\n").replace("\r", "\n")
    return lf_text, encoding, newline


def encode_with_format(lf_text: str, encoding: str, newline: str) -> bytes:
    """将 LF 归一化文本按目标换行风格与编码（保留 BOM）还原为原始字节。"""
    normalized = lf_text.replace("\r\n", "\n").replace("\r", "\n")
    if newline.upper() == "CRLF":
        rendered = normalized.replace("\n", "\r\n")
    elif newline.upper() == "LF":
        rendered = normalized
    else:
        raise ValueError(f"不支持的换行风格: {newline!r}（仅支持 'CRLF' 或 'LF'）")

    enc_lower = encoding.lower()
    if enc_lower not in ("utf-8", "utf-8-sig"):
        raise ValueError(f"不支持的文本编码: {encoding!r}（仅支持 'utf-8' 或 'utf-8-sig'）")
    return rendered.encode(enc_lower)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """同目录临时文件 + fsync + os.replace 原子写入字节。"""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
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


def _find_match_lines(lf_text: str, target_lf: str) -> list[int]:
    """查找所有非重叠命中位置并返回 1-based 起始行号列表。"""
    lines: list[int] = []
    start = 0
    step = max(len(target_lf), 1)
    while True:
        pos = lf_text.find(target_lf, start)
        if pos == -1:
            break
        line_no = lf_text.count("\n", 0, pos) + 1
        lines.append(line_no)
        start = pos + step
    return lines


def read_file_with_meta(
    path: Path | str,
    start_line: int | None = None,
    end_line: int | None = None,
) -> dict[str, Any]:
    """读取文本文件（拒绝 NUL 二进制），返回带行号文本、原始字节 sha256、编码与换行风格。"""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"目标文件不存在: {file_path}")

    raw = file_path.read_bytes()
    sha256 = compute_sha256_bytes(raw)
    lf_text, encoding, newline = detect_encoding_and_newline(raw, display_path=str(file_path))

    lines = lf_text.splitlines()
    total_lines = len(lines)

    if start_line is not None and start_line < 1:
        raise ValueError(f"start_line 必须 >= 1，当前为 {start_line}")
    if end_line is not None and end_line < 1:
        raise ValueError(f"end_line 必须 >= 1，当前为 {end_line}")
    if start_line is not None and end_line is not None and end_line < start_line:
        raise ValueError(f"end_line ({end_line}) 不能小于 start_line ({start_line})")

    if total_lines == 0:
        actual_start = 0
        actual_end = 0
        numbered = ""
    else:
        actual_start = start_line if start_line is not None else 1
        actual_end = min(end_line if end_line is not None else total_lines, total_lines)
        if actual_start > total_lines:
            numbered = ""
            actual_end = actual_start - 1
        else:
            sliced = lines[actual_start - 1 : actual_end]
            numbered = "\n".join(
                f"{line_no}: {line_text}"
                for line_no, line_text in enumerate(sliced, start=actual_start)
            )

    return {
        "content": numbered,
        "sha256": sha256,
        "encoding": encoding,
        "newline": newline,
        "total_lines": total_lines,
        "start_line": actual_start,
        "end_line": actual_end,
        "size_bytes": len(raw),
    }


def apply_multi_file_patches(
    resolved_patches: Sequence[ResolvedFilePatch | dict[str, Any]],
) -> list[dict[str, Any]]:
    """执行多文件多 hunk 原子补丁：全量校验通过后落盘，中途写盘失败自动回滚已写文件。"""
    if not resolved_patches:
        raise PatchError("补丁列表不能为空")

    parsed_patches: list[ResolvedFilePatch] = [
        item if isinstance(item, ResolvedFilePatch) else ResolvedFilePatch.model_validate(item)
        for item in resolved_patches
    ]

    # 第一阶段：全量内存预检与补丁演练（任一文件校验失败即中止整笔事务）
    seen_paths: set[Path] = set()
    prepared: list[_PreparedWrite] = []

    for file_patch in parsed_patches:
        target_path = Path(file_patch.path).resolve()
        label = file_patch.display_path or str(target_path)
        if target_path in seen_paths:
            raise PatchError(f"单次补丁事务中出现重复文件，请合并其 hunks: {label}")
        seen_paths.add(target_path)

        if not target_path.is_file():
            raise FileNotFoundError(f"待打补丁文件不存在: {label}")

        raw_bytes = target_path.read_bytes()
        actual_sha = compute_sha256_bytes(raw_bytes)
        expected_sha = file_patch.expected_sha256.strip().lower()
        if actual_sha != expected_sha:
            raise Sha256MismatchError(
                f"文件 {label} 的 SHA-256 校验不匹配（预期 {expected_sha}，实际 {actual_sha}），请重新读取后重试",
                details={"path": label, "expected_sha256": expected_sha, "actual_sha256": actual_sha},
            )

        lf_text, encoding, newline = detect_encoding_and_newline(raw_bytes, display_path=label)
        working = lf_text

        for hunk_idx, hunk in enumerate(file_patch.hunks):
            target_lf = hunk.target.replace("\r\n", "\n").replace("\r", "\n")
            replacement_lf = hunk.replacement.replace("\r\n", "\n").replace("\r", "\n")
            if not target_lf:
                raise PatchError(f"文件 {label} 第 {hunk_idx} 个 hunk 的 target 不能为空")

            match_lines = _find_match_lines(working, target_lf)
            if len(match_lines) != hunk.expected_count:
                lines_desc = ", ".join(str(n) for n in match_lines) if match_lines else "无"
                raise PatchMatchError(
                    f"文件 {label} 第 {hunk_idx} 个 hunk 匹配次数不符："
                    f"预期 {hunk.expected_count} 次，实际命中 {len(match_lines)} 次（命中行号: {lines_desc}）",
                    match_count=len(match_lines),
                    expected_count=hunk.expected_count,
                    match_lines=match_lines,
                    path=label,
                    hunk_index=hunk_idx,
                )
            working = working.replace(target_lf, replacement_lf)

        new_bytes = encode_with_format(working, encoding, newline)
        new_sha = compute_sha256_bytes(new_bytes)
        prepared.append(
            _PreparedWrite(
                path=target_path,
                display_path=label,
                original_bytes=raw_bytes,
                new_bytes=new_bytes,
                old_sha256=actual_sha,
                new_sha256=new_sha,
                encoding=encoding,
                newline=newline,
                hunks_applied=len(file_patch.hunks),
            )
        )

    # 第二阶段：逐文件原子替换，若中途异常立即逆序回滚全部已写文件
    committed: list[_PreparedWrite] = []
    try:
        for item in prepared:
            _atomic_write_bytes(item.path, item.new_bytes)
            committed.append(item)
    except Exception as exc:
        rollback_errors: list[str] = []
        for prev in reversed(committed):
            try:
                _atomic_write_bytes(prev.path, prev.original_bytes)
            except Exception as rb_exc:
                rollback_errors.append(f"{prev.display_path}: {rb_exc}")
        if rollback_errors:
            raise PatchError(
                f"多文件原子写入失败（{exc}），且部分文件回滚失败: {'; '.join(rollback_errors)}",
                details={"rollback_errors": rollback_errors},
            ) from exc
        raise PatchError(f"多文件原子写入失败，已自动回滚 {len(committed)} 个已写入文件: {exc}") from exc

    return [
        {
            "path": item.display_path,
            "old_sha256": item.old_sha256,
            "new_sha256": item.new_sha256,
            "encoding": item.encoding,
            "newline": item.newline,
            "hunks_applied": item.hunks_applied,
            "size_bytes": len(item.new_bytes),
        }
        for item in prepared
    ]


def write_file_atomic(
    path: Path | str,
    content: str,
    *,
    overwrite: bool = False,
    expected_sha256: str | None = None,
    encoding: str | None = None,
    newline: str | None = None,
    create_parents: bool = True,
) -> dict[str, Any]:
    """原子创建新文件，或在 `overwrite=True` 且提供匹配 `expected_sha256` 时覆写已有文件。"""
    if "\x00" in content:
        raise BinaryFileError("拒绝向文本文件写入 NUL 字节")

    target = Path(path)
    existed = target.exists()

    if existed:
        if not target.is_file():
            raise PatchError(f"目标路径已存在且不是普通文件: {target}")
        if not overwrite:
            raise FileExistsError(f"文件已存在，若需覆写请设置 overwrite=True 并提供 expected_sha256: {target}")
        if not expected_sha256 or not expected_sha256.strip():
            raise Sha256MismatchError(f"覆写已有文件必须提供 expected_sha256: {target}")

        existing_raw = target.read_bytes()
        actual_sha = compute_sha256_bytes(existing_raw)
        expected_clean = expected_sha256.strip().lower()
        if actual_sha != expected_clean:
            raise Sha256MismatchError(
                f"覆写校验失败（预期 {expected_clean}，实际 {actual_sha}）: {target}",
                details={"path": str(target), "expected_sha256": expected_clean, "actual_sha256": actual_sha},
            )

        _lf, detected_enc, detected_nl = detect_encoding_and_newline(existing_raw, display_path=str(target))
        final_encoding = encoding or detected_enc
        final_newline = newline or detected_nl
    else:
        if expected_sha256 and expected_sha256.strip():
            raise FileNotFoundError(f"已提供 expected_sha256，但目标文件不存在: {target}")
        final_encoding = encoding or "utf-8"
        final_newline = newline or "LF"
        if create_parents:
            target.parent.mkdir(parents=True, exist_ok=True)

    lf_content = content.replace("\r\n", "\n").replace("\r", "\n")
    new_bytes = encode_with_format(lf_content, final_encoding, final_newline)
    _atomic_write_bytes(target, new_bytes)

    return {
        "path": str(target),
        "created": not existed,
        "sha256": compute_sha256_bytes(new_bytes),
        "encoding": final_encoding,
        "newline": final_newline,
        "size_bytes": len(new_bytes),
        "total_lines": len(lf_content.splitlines()),
    }


__all__ = [
    "BinaryFileError",
    "PatchError",
    "PatchHunk",
    "PatchMatchError",
    "ResolvedFilePatch",
    "Sha256MismatchError",
    "apply_multi_file_patches",
    "compute_file_sha256",
    "compute_sha256_bytes",
    "detect_encoding_and_newline",
    "encode_with_format",
    "is_binary_bytes",
    "read_file_with_meta",
    "write_file_atomic",
]
