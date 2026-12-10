"""原始字节 SHA-256 锁、二进制拦截、CRLF/BOM 保持与多文件原子补丁回滚测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from gemini_web_local_mcp import patcher
from gemini_web_local_mcp.patcher import (
    BinaryFileError,
    PatchError,
    PatchHunk,
    PatchMatchError,
    ResolvedFilePatch,
    Sha256MismatchError,
    apply_multi_file_patches,
    compute_file_sha256,
    read_file_with_meta,
    write_file_atomic,
)


class TestReadAndBinaryRejection:
    """文件读取元数据与二进制 NUL 拦截测试。"""

    def test_binary_nul_file_rejected(self, tmp_path: Path) -> None:
        bin_file = tmp_path / "payload.bin"
        bin_file.write_bytes(b"hello\x00world\x01\x02")
        sha = compute_file_sha256(bin_file)

        with pytest.raises(BinaryFileError):
            read_file_with_meta(bin_file)

        with pytest.raises(BinaryFileError):
            apply_multi_file_patches(
                [
                    ResolvedFilePatch(
                        path=bin_file,
                        expected_sha256=sha,
                        hunks=[PatchHunk(target="hello", replacement="bye")],
                    )
                ]
            )

        with pytest.raises(BinaryFileError):
            write_file_atomic(tmp_path / "new.txt", "abc\x00def")

    def test_read_file_with_meta_crlf_and_bom(self, tmp_path: Path) -> None:
        f = tmp_path / "win.py"
        raw = "\ufeffline1\r\nline2\r\nline3\r\n".encode("utf-8")
        f.write_bytes(raw)

        meta = read_file_with_meta(f, start_line=2, end_line=3)
        assert meta["encoding"] == "utf-8-sig"
        assert meta["newline"] == "CRLF"
        assert meta["total_lines"] == 3
        assert meta["sha256"] == compute_file_sha256(f)
        assert meta["content"] == "2: line2\n3: line3"


class TestPatcherLockAndFormatPreservation:
    """SHA-256 乐观锁、CRLF/BOM 保持与精确计数匹配测试。"""

    def test_sha256_mismatch_rejected(self, tmp_path: Path) -> None:
        f = tmp_path / "sample.py"
        f.write_bytes(b"value = 1\n")

        with pytest.raises(Sha256MismatchError):
            apply_multi_file_patches(
                [
                    ResolvedFilePatch(
                        path=f,
                        expected_sha256="0" * 64,
                        hunks=[PatchHunk(target="value = 1", replacement="value = 2")],
                    )
                ]
            )
        assert f.read_bytes() == b"value = 1\n"

    def test_crlf_and_utf8_sig_bom_preserved_with_lf_patch(self, tmp_path: Path) -> None:
        f = tmp_path / "bom_crlf.py"
        original_bytes = b"\xef\xbb\xbfdef greet():\r\n    return 'old'\r\n\r\nprint(greet())\r\n"
        f.write_bytes(original_bytes)
        old_sha = compute_file_sha256(f)

        # 刻意传入纯 LF 的 target 与 replacement
        results = apply_multi_file_patches(
            [
                ResolvedFilePatch(
                    path=f,
                    expected_sha256=old_sha,
                    hunks=[
                        PatchHunk(
                            target="def greet():\n    return 'old'",
                            replacement="def greet():\n    return 'new'\n    # updated",
                            expected_count=1,
                        )
                    ],
                )
            ]
        )

        assert len(results) == 1
        assert results[0]["encoding"] == "utf-8-sig"
        assert results[0]["newline"] == "CRLF"

        updated_raw = f.read_bytes()
        assert updated_raw.startswith(b"\xef\xbb\xbf"), "必须完整保留 UTF-8 BOM"
        assert b"\r\n" in updated_raw
        # 去掉全部 \r\n 后不应残留孤立的 \n
        assert b"\n" not in updated_raw.replace(b"\r\n", b"")
        assert updated_raw == (
            b"\xef\xbb\xbfdef greet():\r\n    return 'new'\r\n    # updated\r\n\r\nprint(greet())\r\n"
        )
        assert results[0]["new_sha256"] == compute_file_sha256(f)

    def test_expected_count_rejects_zero_and_multiple_matches_with_line_numbers(self, tmp_path: Path) -> None:
        f = tmp_path / "dup.py"
        f.write_bytes(b"alpha = 1\ntarget = 0\nbeta = 2\ntarget = 0\ngamma = 3\n")
        sha = compute_file_sha256(f)

        # 0 次命中
        with pytest.raises(PatchMatchError) as exc_zero:
            apply_multi_file_patches(
                [
                    ResolvedFilePatch(
                        path=f,
                        expected_sha256=sha,
                        hunks=[PatchHunk(target="nonexistent", replacement="x", expected_count=1)],
                    )
                ]
            )
        assert exc_zero.value.match_count == 0
        assert exc_zero.value.match_lines == []

        # >1 次命中应带精确行号 [2, 4]
        with pytest.raises(PatchMatchError) as exc_multi:
            apply_multi_file_patches(
                [
                    ResolvedFilePatch(
                        path=f,
                        expected_sha256=sha,
                        hunks=[PatchHunk(target="target = 0", replacement="target = 1", expected_count=1)],
                    )
                ]
            )
        assert exc_multi.value.match_count == 2
        assert exc_multi.value.expected_count == 1
        assert exc_multi.value.match_lines == [2, 4]
        assert "2, 4" in str(exc_multi.value)
        # 原文件保持不变
        assert compute_file_sha256(f) == sha


class TestMultiFileAtomicRollback:
    """多文件补丁校验失败与落盘中途异常自动回滚测试。"""

    def test_phase1_validation_failure_leaves_first_file_untouched(self, tmp_path: Path) -> None:
        f1 = tmp_path / "a.py"
        f2 = tmp_path / "b.py"
        f1.write_bytes(b"a = 1\n")
        f2.write_bytes(b"b = 2\n")
        sha1 = compute_file_sha256(f1)

        with pytest.raises(Sha256MismatchError):
            apply_multi_file_patches(
                [
                    ResolvedFilePatch(
                        path=f1,
                        expected_sha256=sha1,
                        hunks=[PatchHunk(target="a = 1", replacement="a = 10")],
                    ),
                    ResolvedFilePatch(
                        path=f2,
                        expected_sha256="bad" * 16,
                        hunks=[PatchHunk(target="b = 2", replacement="b = 20")],
                    ),
                ]
            )

        assert f1.read_bytes() == b"a = 1\n"
        assert f2.read_bytes() == b"b = 2\n"

    def test_phase2_mid_write_failure_rolls_back_committed_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        f1 = tmp_path / "first.py"
        f2 = tmp_path / "second.py"
        orig1 = b"first = 'v1'\r\n"
        orig2 = b"second = 'v1'\n"
        f1.write_bytes(orig1)
        f2.write_bytes(orig2)
        sha1 = compute_file_sha256(f1)
        sha2 = compute_file_sha256(f2)

        real_atomic_write = patcher._atomic_write_bytes
        write_calls: list[Path] = []

        def flaky_atomic_write(path: Path, data: bytes) -> None:
            write_calls.append(path)
            # 第一次写入 f1 成功；第二次写入 f2 模拟磁盘异常，随后回滚写入 f1 应放行
            if path.resolve() == f2.resolve() and len(write_calls) == 2:
                raise OSError("simulated disk write failure on second file")
            real_atomic_write(path, data)

        monkeypatch.setattr(patcher, "_atomic_write_bytes", flaky_atomic_write)

        with pytest.raises(PatchError, match="回滚"):
            apply_multi_file_patches(
                [
                    ResolvedFilePatch(
                        path=f1,
                        expected_sha256=sha1,
                        hunks=[PatchHunk(target="first = 'v1'", replacement="first = 'v2'")],
                    ),
                    ResolvedFilePatch(
                        path=f2,
                        expected_sha256=sha2,
                        hunks=[PatchHunk(target="second = 'v1'", replacement="second = 'v2'")],
                    ),
                ]
            )

        # f1 必须被完整回滚回原始字节（包括 CRLF）
        assert f1.read_bytes() == orig1
        assert f2.read_bytes() == orig2


class TestWriteFileAtomic:
    """write_file_atomic 创建与乐观锁覆写测试。"""

    def test_create_and_optimistic_overwrite(self, tmp_path: Path) -> None:
        target = tmp_path / "nested" / "note.txt"
        created = write_file_atomic(target, "line1\nline2\n", newline="CRLF")
        assert created["created"] is True
        assert target.read_bytes() == b"line1\r\nline2\r\n"

        # 未显式 overwrite=True 必须拒写
        with pytest.raises(FileExistsError):
            write_file_atomic(target, "changed\n", overwrite=False)

        # overwrite=True 但缺少或错传 expected_sha256 必须拒写
        with pytest.raises(Sha256MismatchError):
            write_file_atomic(target, "changed\n", overwrite=True)
        with pytest.raises(Sha256MismatchError):
            write_file_atomic(target, "changed\n", overwrite=True, expected_sha256="f" * 64)

        # 携带正确 sha256 覆写且保留原有 CRLF
        updated = write_file_atomic(
            target,
            "new1\nnew2\n",
            overwrite=True,
            expected_sha256=created["sha256"],
        )
        assert updated["created"] is False
        assert updated["newline"] == "CRLF"
        assert target.read_bytes() == b"new1\r\nnew2\r\n"
