"""jobs.py 单元测试：验证 Win32 Job Object 进程树级联终止、增量轮询与资源清理。"""

from __future__ import annotations

import ctypes
import os
import sys
import time
from pathlib import Path

import pytest

from gemini_web_local_mcp.jobs import (
    JobManager,
    JobNotFoundError,
    _decode_utf8_chunk,
)


def _is_pid_alive_windows(pid: int) -> bool:
    """在 Windows 上检查指定 PID 是否仍存活。"""
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    process_query_limited_information = 0x1000
    still_active = 259

    handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
    if not handle:
        return False
    try:
        exit_code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return False
        return exit_code.value == still_active
    finally:
        kernel32.CloseHandle(handle)


def test_start_job_sync_completion_utf8_and_cleanup(tmp_path: Path) -> None:
    """快速完成的命令应在等待窗口内返回结果、保留 UTF-8 中文并清理临时文件。"""
    log_dir = tmp_path / "job_logs"
    mgr = JobManager(log_dir=log_dir, reap_interval_sec=60.0)
    try:
        if sys.platform == "win32":
            snap = mgr.start_job(
                workspace="demo",
                cwd=tmp_path,
                command="Write-Output '你好，世界-UTF8'",
                wait_sec=10.0,
            )
        else:
            snap = mgr.start_job(
                workspace="demo",
                cwd=tmp_path,
                command="printf '你好，世界-UTF8\\n'",
                wait_sec=10.0,
            )

        assert snap.status == "completed"
        assert snap.exit_code == 0
        assert "你好，世界-UTF8" in snap.output
        assert mgr.list_jobs() == []
        # 同步完成的任务应已清理临时日志文件
        assert list(log_dir.glob("job_*.log")) == []
    finally:
        mgr.shutdown()


def test_start_job_argv_failure_exit_code(tmp_path: Path) -> None:
    """使用 argv (shell=False) 执行失败命令应返回 failed 及准确退出码。"""
    mgr = JobManager(log_dir=tmp_path / "logs", reap_interval_sec=60.0)
    try:
        snap = mgr.start_job(
            workspace="demo",
            cwd=tmp_path,
            argv=[sys.executable, "-c", "import sys; print('boom'); sys.exit(7)"],
            wait_sec=10.0,
        )
        assert snap.status == "failed"
        assert snap.exit_code == 7
        assert "boom" in snap.output
    finally:
        mgr.shutdown()


def test_start_job_validates_command_and_argv(tmp_path: Path) -> None:
    """command 与 argv 必须互斥且不可同时为空。"""
    mgr = JobManager(log_dir=tmp_path / "logs", reap_interval_sec=60.0)
    try:
        with pytest.raises(ValueError):
            mgr.start_job(workspace="demo", cwd=tmp_path)
        with pytest.raises(ValueError):
            mgr.start_job(
                workspace="demo",
                cwd=tmp_path,
                command="echo hi",
                argv=[sys.executable, "-V"],
            )
        with pytest.raises(JobNotFoundError):
            mgr.get_status("nonexistent")
    finally:
        mgr.shutdown()


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 Job Object 真实进程树测试仅运行在 Windows")
def test_windows_job_object_kills_grandchild_and_unlocks_file(tmp_path: Path) -> None:
    """PowerShell 派生孙进程 python 持锁 30s：验证后台轮询与 kill_job 瞬时释放文件锁。"""
    lock_file = tmp_path / "grandchild_lock.tmp"
    child_script = tmp_path / "hold_lock.py"
    child_script.write_text(
        "\n".join(
            [
                "import os, sys, time",
                "lock_path = sys.argv[1]",
                "fh = open(lock_path, 'wb')",
                "fh.write(b'locked')",
                "fh.flush()",
                "print(f'GRANDCHILD_PID={os.getpid()}', flush=True)",
                "print('STAGE_1', flush=True)",
                "time.sleep(0.4)",
                "print('STAGE_2', flush=True)",
                "time.sleep(30)",
            ]
        ),
        encoding="utf-8",
    )

    # 通过 PowerShell 派生孙进程 python，确保至少存在两层子进程树
    ps_cmd = (
        f"& '{sys.executable}' '{child_script}' '{lock_file}'"
    )

    mgr = JobManager(log_dir=tmp_path / "job_logs", reap_interval_sec=60.0)
    try:
        snap = mgr.start_job(
            workspace="demo",
            cwd=tmp_path,
            command=ps_cmd,
            wait_sec=0.25,
            max_wait_sec=5.0,
        )
        assert snap.status == "running"
        assert snap.job_id
        assert snap.pid is not None
        parent_pid = snap.pid

        # 增量轮询读取输出，直到同时捕获 GRANDCHILD_PID、STAGE_1 与 STAGE_2
        collected = snap.output
        offset = snap.next_offset
        deadline = time.monotonic() + 12.0
        while ("STAGE_2" not in collected or "GRANDCHILD_PID=" not in collected) and time.monotonic() < deadline:
            res = mgr.poll_job(snap.job_id, offset=offset, wait_sec=2.0)
            assert res.offset == offset
            assert res.next_offset >= offset
            collected += res.output
            offset = res.next_offset

        assert "GRANDCHILD_PID=" in collected
        assert "STAGE_1" in collected
        assert "STAGE_2" in collected

        grandchild_pid: int | None = None
        for line in collected.splitlines():
            if line.strip().startswith("GRANDCHILD_PID="):
                grandchild_pid = int(line.strip().split("=", 1)[1])
                break
        assert grandchild_pid is not None
        assert grandchild_pid != parent_pid

        # 终止前确认父进程、孙进程均存活，且临时文件被孙进程锁住无法删除
        assert _is_pid_alive_windows(parent_pid)
        assert _is_pid_alive_windows(grandchild_pid)
        assert lock_file.exists()
        with pytest.raises(PermissionError):
            lock_file.unlink()

        # 调用 kill_job 应通过 TerminateJobObject 同时杀灭父进程与孙进程
        killed = mgr.kill_job(snap.job_id)
        assert killed.status == "killed"
        assert not _is_pid_alive_windows(parent_pid)
        assert not _is_pid_alive_windows(grandchild_pid)

        # 孙进程已被彻底终止，文件锁应立即可删
        lock_file.unlink()
        assert not lock_file.exists()
    finally:
        mgr.shutdown()


def _is_pid_alive_posix(pid: int) -> bool:
    """在 POSIX 平台上检查指定 PID 是否仍存活。"""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX 进程组真实进程树测试仅运行在 macOS / Linux")
def test_posix_process_group_kills_grandchild(tmp_path: Path) -> None:
    """POSIX 下 /bin/sh 派生孙进程 python：验证后台轮询与 kill_job 级联终止整棵进程组。"""
    child_script = tmp_path / "hold_posix.py"
    child_script.write_text(
        "\n".join(
            [
                "import os, time",
                "print(f'GRANDCHILD_PID={os.getpid()}', flush=True)",
                "print('STAGE_1', flush=True)",
                "time.sleep(0.2)",
                "print('STAGE_2', flush=True)",
                "time.sleep(30)",
            ]
        ),
        encoding="utf-8",
    )

    # 追加 `; true` 防止 sh 对单条命令执行 exec 优化，确保存在两层父子进程树
    sh_cmd = f'"{sys.executable}" "{child_script}"; true'

    mgr = JobManager(log_dir=tmp_path / "job_logs_posix", reap_interval_sec=60.0)
    try:
        snap = mgr.start_job(
            workspace="demo",
            cwd=tmp_path,
            command=sh_cmd,
            wait_sec=0.15,
            max_wait_sec=5.0,
        )
        assert snap.status == "running"
        assert snap.pid is not None
        parent_pid = snap.pid

        collected = snap.output
        offset = snap.next_offset
        deadline = time.monotonic() + 12.0
        while ("STAGE_2" not in collected or "GRANDCHILD_PID=" not in collected) and time.monotonic() < deadline:
            res = mgr.poll_job(snap.job_id, offset=offset, wait_sec=2.0)
            collected += res.output
            offset = res.next_offset

        assert "GRANDCHILD_PID=" in collected
        assert "STAGE_1" in collected
        assert "STAGE_2" in collected

        grandchild_pid: int | None = None
        for line in collected.splitlines():
            if line.strip().startswith("GRANDCHILD_PID="):
                grandchild_pid = int(line.strip().split("=", 1)[1])
                break
        assert grandchild_pid is not None
        assert grandchild_pid != parent_pid
        assert _is_pid_alive_posix(parent_pid)
        assert _is_pid_alive_posix(grandchild_pid)

        killed = mgr.kill_job(snap.job_id)
        assert killed.status == "killed"

        reap_deadline = time.monotonic() + 3.0
        while (
            _is_pid_alive_posix(parent_pid) or _is_pid_alive_posix(grandchild_pid)
        ) and time.monotonic() < reap_deadline:
            time.sleep(0.05)

        assert not _is_pid_alive_posix(parent_pid)
        assert not _is_pid_alive_posix(grandchild_pid)
    finally:
        mgr.shutdown()


def test_poll_job_incremental_multibyte_utf8_and_log_cap(tmp_path: Path) -> None:
    """验证多字节 UTF-8 增量切片不出现乱码，且超过日志上限会被自动终止。"""
    # 1. 验证 UTF-8 切片边界辅助函数不会截断 3 字节中文字符
    raw = "中文测试ABC".encode("utf-8")
    # 前 4 个字节包含 1 个完整中文字符 (3B) + 第 2 个中文字符的首字节 (1B)
    text, consumed = _decode_utf8_chunk(raw[:4], at_eof=False)
    assert text == "中"
    assert consumed == 3

    # 2. 验证超过 max_log_bytes 自动终止失控输出任务
    spam_script = tmp_path / "spam.py"
    spam_script.write_text(
        "import sys, time\n"
        "chunk = 'A' * 1024\n"
        "for _ in range(30):\n"
        "    sys.stdout.write(chunk)\n"
        "    sys.stdout.flush()\n"
        "time.sleep(10)\n",
        encoding="utf-8",
    )
    mgr = JobManager(
        log_dir=tmp_path / "cap_logs",
        max_log_bytes=4096,
        reap_interval_sec=60.0,
    )
    try:
        snap = mgr.start_job(
            workspace="demo",
            cwd=tmp_path,
            argv=[sys.executable, str(spam_script)],
            wait_sec=5.0,
        )
        assert snap.status == "killed"
        assert snap.output_limit_exceeded is True
    finally:
        mgr.shutdown()


def test_ttl_reaper_terminates_expired_job(tmp_path: Path) -> None:
    """后台 TTL 清理线程应自动终止并移除超期后台任务。"""
    mgr = JobManager(log_dir=tmp_path / "ttl_logs", reap_interval_sec=0.1)
    try:
        snap = mgr.start_job(
            workspace="demo",
            cwd=tmp_path,
            argv=[sys.executable, "-c", "import time; time.sleep(30)"],
            wait_sec=0.1,
            ttl_sec=1.0,
        )
        assert snap.status == "running"

        deadline = time.monotonic() + 5.0
        while mgr.list_jobs() and time.monotonic() < deadline:
            time.sleep(0.1)

        assert mgr.list_jobs() == []
        with pytest.raises(JobNotFoundError):
            mgr.get_status(snap.job_id)
    finally:
        mgr.shutdown()
