"""操作系统进程树任务托管与增量日志轮询引擎。

在 Windows 上通过纯标准库 ctypes 调用原生 Win32 Job Object（设置
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE），确保父进程、子进程与孙进程树可被
原子级联终止；在非 Windows 平台上降级为 POSIX 进程组管理。
stdout/stderr 统一重定向到独立临时日志文件，避免孙进程继承管道句柄导致死锁。
"""

from __future__ import annotations

import ctypes
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

JobStatus = Literal["running", "completed", "failed", "killed"]

DEFAULT_MAX_LOG_BYTES = 8 * 1024 * 1024  # 8 MB 日志上限
DEFAULT_TTL_SEC = 1800.0  # 30 分钟自动清场 TTL
POWERSHELL_UTF8_PREFIX = (
    "[Console]::OutputEncoding = [Text.Encoding]::UTF8; "
    "$OutputEncoding = [Text.Encoding]::UTF8; "
)


class JobError(RuntimeError):
    """任务管理器基础异常。"""


class JobNotFoundError(JobError, KeyError):
    """指定的 job_id 不存在或已被清理。"""


@dataclass(slots=True)
class JobSnapshot:
    """单个任务的当前状态快照（用于 start_job / get_status / kill_job / list_jobs）。"""

    job_id: str
    workspace: str
    cwd: str
    command: str
    status: JobStatus
    pid: int | None
    exit_code: int | None
    started_at: float
    finished_at: float | None
    elapsed_sec: float
    output: str = ""
    next_offset: int = 0
    total_bytes: int = 0
    truncated: bool = False
    output_limit_exceeded: bool = False
    message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """转换为可 JSON 序列化的字典。"""
        return asdict(self)


@dataclass(slots=True)
class JobPollResult:
    """poll_job 返回的增量日志与状态结果。"""

    job_id: str
    status: JobStatus
    exit_code: int | None
    output: str
    offset: int
    next_offset: int
    total_bytes: int
    has_more: bool
    elapsed_sec: float
    output_limit_exceeded: bool = False
    message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """转换为可 JSON 序列化的字典。"""
        return asdict(self)


# ---------------------------------------------------------------------------
# Win32 Job Object 原生绑定（仅在 Windows 上启用）
# ---------------------------------------------------------------------------

if sys.platform == "win32":
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS = 1
    JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS = 3
    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
    PROCESS_SET_QUOTA = 0x0100
    PROCESS_TERMINATE = 0x0001
    SYNCHRONIZE = 0x00100000
    CREATE_NO_WINDOW = 0x08000000
    CREATE_NEW_PROCESS_GROUP = 0x00000200

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_int64),
            ("TotalKernelTime", ctypes.c_int64),
            ("ThisPeriodTotalUserTime", ctypes.c_int64),
            ("ThisPeriodTotalKernelTime", ctypes.c_int64),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    _kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    _kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL

    _kernel32.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _kernel32.QueryInformationJobObject.restype = wintypes.BOOL

    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL

    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE

    _kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL


class _Win32JobObject:
    """封装单个 Win32 Job Object 生命周期与进程树级联终止。"""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise JobError("Win32 Job Object 仅支持 Windows 平台。")

        handle = _kernel32.CreateJobObjectW(None, None)
        if not handle:
            err = ctypes.get_last_error()
            raise OSError(err, f"CreateJobObjectW 失败 (error={err})")

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = _kernel32.SetInformationJobObject(
            handle,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            err = ctypes.get_last_error()
            _kernel32.CloseHandle(handle)
            raise OSError(err, f"SetInformationJobObject 失败 (error={err})")

        self._handle: int | None = int(handle)

    def assign_process(self, proc: subprocess.Popen[Any]) -> bool:
        """将已启动的子进程绑定到当前 Job Object。"""
        if self._handle is None:
            return False

        proc_handle = _kernel32.OpenProcess(
            PROCESS_SET_QUOTA | PROCESS_TERMINATE,
            False,
            proc.pid,
        )
        if proc_handle:
            try:
                ok = _kernel32.AssignProcessToJobObject(self._handle, proc_handle)
                if ok:
                    return True
            finally:
                _kernel32.CloseHandle(proc_handle)

        # 回退使用 Popen 内置句柄（例如进程刚退出或权限受限）
        raw_handle = getattr(proc, "_handle", None)
        if raw_handle:
            ok = _kernel32.AssignProcessToJobObject(self._handle, int(raw_handle))
            return bool(ok)
        return False

    def active_process_count(self) -> int | None:
        """查询当前 Job Object 中仍在运行的进程数。"""
        if self._handle is None:
            return 0
        info = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        ret_len = wintypes.DWORD(0)
        ok = _kernel32.QueryInformationJobObject(
            self._handle,
            JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
            ctypes.byref(ret_len),
        )
        if not ok:
            return None
        return int(info.ActiveProcesses)

    def list_process_ids(self) -> list[int]:
        """查询当前 Job Object 中全部成员进程的 PID 列表。"""
        if self._handle is None:
            return []

        capacity = 64
        for _ in range(4):
            class _PIDList(ctypes.Structure):
                _fields_ = [
                    ("NumberOfAssignedProcesses", wintypes.DWORD),
                    ("NumberOfProcessIdsInList", wintypes.DWORD),
                    ("ProcessIdList", ctypes.c_size_t * capacity),
                ]

            buf = _PIDList()
            ret_len = wintypes.DWORD(0)
            ok = _kernel32.QueryInformationJobObject(
                self._handle,
                JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS,
                ctypes.byref(buf),
                ctypes.sizeof(buf),
                ctypes.byref(ret_len),
            )
            if ok:
                count = int(buf.NumberOfProcessIdsInList)
                return [int(buf.ProcessIdList[i]) for i in range(count)]
            if buf.NumberOfAssignedProcesses > capacity:
                capacity = int(buf.NumberOfAssignedProcesses) + 16
                continue
            return []
        return []

    def terminate(self, exit_code: int = 1, wait_timeout_sec: float = 5.0) -> None:
        """终止 Job Object 中的整棵进程树并等待全部进程句柄完全释放。"""
        if self._handle is None:
            return

        # 在 TerminateJobObject 前先获取所有成员 PID 的 SYNCHRONIZE 句柄，
        # 这样可以通过 WaitForSingleObject 确保内核已完成每个进程的文件句柄表清理。
        sync_handles: list[int] = []
        for pid in self.list_process_ids():
            h = _kernel32.OpenProcess(SYNCHRONIZE, False, pid)
            if h:
                sync_handles.append(int(h))

        try:
            _kernel32.TerminateJobObject(self._handle, exit_code)
            deadline = time.monotonic() + max(0.2, wait_timeout_sec)

            for h in sync_handles:
                rem_ms = max(0, int((deadline - time.monotonic()) * 1000))
                if rem_ms <= 0:
                    break
                _kernel32.WaitForSingleObject(h, rem_ms)

            while time.monotonic() < deadline:
                active = self.active_process_count()
                if active is None or active == 0:
                    break
                time.sleep(0.02)
        finally:
            for h in sync_handles:
                _kernel32.CloseHandle(h)

    def close(self) -> None:
        """关闭 Job Object 句柄（触发 KILL_ON_JOB_CLOSE 兜底清理）。"""
        if self._handle is not None:
            handle = self._handle
            self._handle = None
            _kernel32.CloseHandle(handle)


@dataclass
class _ManagedJob:
    """内部受管任务状态对象。"""

    job_id: str
    workspace: str
    cwd: str
    command: str
    proc: subprocess.Popen[Any]
    log_path: Path
    started_at: float
    ttl_sec: float
    status: JobStatus = "running"
    exit_code: int | None = None
    finished_at: float | None = None
    output_limit_exceeded: bool = False
    message: str | None = None
    win_job: _Win32JobObject | None = None


def _decode_utf8_chunk(data: bytes, *, at_eof: bool) -> tuple[str, int]:
    """安全解码 UTF-8 字节块，避免在多字节字符中间截断。

    返回 (解码后的文本, 实际消费的字节数)。
    """
    if not data:
        return "", 0
    if at_eof:
        return data.decode("utf-8", errors="replace"), len(data)

    # 检查末尾最多 3 个字节是否属于未完结的 UTF-8 多字节序列
    trim = 0
    max_check = min(3, len(data))
    for back in range(1, max_check + 1):
        b = data[-back]
        if (b & 0x80) == 0:
            # ASCII 单字节，完整结束
            break
        if (b & 0xC0) == 0xC0:
            # 找到了 UTF-8 首字节，判断期望总字节数
            if (b & 0xE0) == 0xC0:
                expected = 2
            elif (b & 0xF0) == 0xE0:
                expected = 3
            elif (b & 0xF8) == 0xF0:
                expected = 4
            else:
                # 非法首字节，不做回退
                break
            if back < expected:
                trim = back
            break

    usable = data[:-trim] if trim else data
    if not usable:
        # 极端情况（如 max_bytes < 4 且恰为多字节首字节），直接按 replace 解码
        return data.decode("utf-8", errors="replace"), len(data)
    return usable.decode("utf-8", errors="replace"), len(usable)


def _read_log_slice(
    log_path: Path,
    offset: int,
    max_bytes: int,
    *,
    process_finished: bool,
) -> tuple[str, int, int, bool]:
    """从临时日志文件按字节偏移读取增量输出。

    返回 (text, next_offset, total_bytes, has_more)。
    """
    if not log_path.exists():
        return "", offset, offset, False

    try:
        total_bytes = log_path.stat().st_size
    except OSError:
        return "", offset, offset, False

    safe_offset = max(0, min(offset, total_bytes))
    if safe_offset >= total_bytes:
        return "", safe_offset, total_bytes, False

    read_len = min(max_bytes, total_bytes - safe_offset)
    try:
        with log_path.open("rb") as fh:
            fh.seek(safe_offset)
            raw = fh.read(read_len)
    except OSError:
        return "", safe_offset, total_bytes, False

    reached_file_end = (safe_offset + len(raw)) >= total_bytes
    text, consumed = _decode_utf8_chunk(raw, at_eof=(process_finished and reached_file_end))
    next_offset = safe_offset + consumed
    has_more = next_offset < total_bytes
    return text, next_offset, total_bytes, has_more


def _safe_unlink(path: Path) -> None:
    """尽力删除临时日志文件，忽略已删除或短暂占用错误。"""
    for _ in range(5):
        try:
            path.unlink(missing_ok=True)
            return
        except OSError:
            time.sleep(0.03)


class JobManager:
    """跨平台进程树任务托管器（支持 Wait-Then-Background、增量轮询与 TTL 清理）。"""

    def __init__(
        self,
        *,
        log_dir: str | Path | None = None,
        max_log_bytes: int = DEFAULT_MAX_LOG_BYTES,
        default_ttl_sec: float = DEFAULT_TTL_SEC,
        reap_interval_sec: float = 15.0,
    ) -> None:
        self._max_log_bytes = max(1024, int(max_log_bytes))
        self._default_ttl_sec = max(1.0, float(default_ttl_sec))
        self._reap_interval_sec = max(0.1, float(reap_interval_sec))

        if log_dir is None:
            self._owns_log_dir = True
            self._log_dir = Path(tempfile.mkdtemp(prefix="gemini_web_mcp_jobs_"))
        else:
            self._owns_log_dir = False
            self._log_dir = Path(log_dir)
            self._log_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._jobs: dict[str, _ManagedJob] = {}
        self._stop_event = threading.Event()
        self._reaper = threading.Thread(
            target=self._reaper_loop,
            name="gemini-web-mcp-job-reaper",
            daemon=True,
        )
        self._reaper.start()

    @property
    def max_log_bytes(self) -> int:
        """返回单任务允许的最大临时日志文件字节数。"""
        return self._max_log_bytes

    def _build_launch_args(
        self,
        command: str | None,
        argv: list[str] | None,
    ) -> tuple[list[str], str]:
        """构造实际执行参数列表及可读命令文本。"""
        has_command = command is not None and command.strip() != ""
        has_argv = argv is not None and len(argv) > 0
        if has_command == has_argv:
            raise ValueError("必须且只能提供 command 或 argv 之一。")

        if has_argv:
            assert argv is not None
            launch_args = [str(part) for part in argv]
            display_cmd = subprocess.list2cmdline(launch_args)
            return launch_args, display_cmd

        assert command is not None
        if sys.platform == "win32":
            ps_exe = shutil.which("powershell.exe") or "powershell.exe"
            wrapped = f"{POWERSHELL_UTF8_PREFIX}{command}"
            return [ps_exe, "-NoProfile", "-NonInteractive", "-Command", wrapped], command

        sh_exe = shutil.which("sh") or "/bin/sh"
        return [sh_exe, "-c", command], command

    def _terminate_managed_job_locked(
        self,
        job: _ManagedJob,
        *,
        reason: str | None = None,
        output_limit_exceeded: bool = False,
    ) -> None:
        """终止受管任务的整棵进程树（调用前需持有 _lock）。"""
        if sys.platform == "win32":
            if job.win_job is not None:
                job.win_job.terminate(exit_code=1, wait_timeout_sec=5.0)
                job.win_job.close()
                job.win_job = None
            if job.proc.poll() is None:
                try:
                    job.proc.kill()
                except OSError:
                    pass
            try:
                job.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass
        else:
            if job.proc.poll() is None:
                try:
                    pgid = os.getpgid(job.proc.pid)
                    os.killpg(pgid, signal.SIGTERM)
                except OSError:
                    try:
                        job.proc.terminate()
                    except OSError:
                        pass
                try:
                    job.proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    try:
                        pgid = os.getpgid(job.proc.pid)
                        os.killpg(pgid, signal.SIGKILL)
                    except OSError:
                        try:
                            job.proc.kill()
                        except OSError:
                            pass
                    try:
                        job.proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        pass

        job.status = "killed"
        job.exit_code = job.proc.poll()
        if job.finished_at is None:
            job.finished_at = time.time()
        if output_limit_exceeded:
            job.output_limit_exceeded = True
        if reason:
            job.message = reason

    def _refresh_job_locked(self, job: _ManagedJob) -> None:
        """刷新任务退出状态，并检查日志文件是否超过 8 MB 上限。"""
        if job.status != "running":
            return

        # 优先检查日志文件大小上限，防止失控输出占满磁盘
        try:
            log_size = job.log_path.stat().st_size if job.log_path.exists() else 0
        except OSError:
            log_size = 0

        if log_size > self._max_log_bytes:
            self._terminate_managed_job_locked(
                job,
                reason=f"任务日志超过上限 ({self._max_log_bytes} bytes)，已终止整棵进程树。",
                output_limit_exceeded=True,
            )
            return

        rc = job.proc.poll()
        if rc is None:
            return

        # 主进程已退出；在 Windows 上检查是否仍有脱离的孙进程留在 Job 中
        if sys.platform == "win32" and job.win_job is not None:
            active = job.win_job.active_process_count()
            if active is not None and active > 0:
                # 孙进程仍在运行，任务尚未真正结束
                return
            job.win_job.close()
            job.win_job = None

        job.exit_code = rc
        job.finished_at = time.time()
        job.status = "completed" if rc == 0 else "failed"

    def _make_snapshot(
        self,
        job: _ManagedJob,
        *,
        output: str = "",
        next_offset: int = 0,
        total_bytes: int | None = None,
        truncated: bool = False,
    ) -> JobSnapshot:
        """构建对外返回的 JobSnapshot。"""
        if total_bytes is None:
            try:
                total_bytes = job.log_path.stat().st_size if job.log_path.exists() else 0
            except OSError:
                total_bytes = 0
        end_ts = job.finished_at if job.finished_at is not None else time.time()
        return JobSnapshot(
            job_id=job.job_id,
            workspace=job.workspace,
            cwd=job.cwd,
            command=job.command,
            status=job.status,
            pid=job.proc.pid,
            exit_code=job.exit_code,
            started_at=job.started_at,
            finished_at=job.finished_at,
            elapsed_sec=round(max(0.0, end_ts - job.started_at), 3),
            output=output,
            next_offset=next_offset,
            total_bytes=total_bytes,
            truncated=truncated,
            output_limit_exceeded=job.output_limit_exceeded,
            message=job.message,
        )

    def start_job(
        self,
        workspace: str,
        cwd: str | Path,
        command: str | None = None,
        argv: list[str] | None = None,
        wait_sec: float = 25.0,
        max_wait_sec: float = 40.0,
        ttl_sec: float = DEFAULT_TTL_SEC,
        max_initial_bytes: int = 60000,
    ) -> JobSnapshot:
        """启动任务并执行 Wait-Then-Background 策略。

        在 min(wait_sec, max_wait_sec) 内等待任务结束：
        - 若在等待窗口内完成，读取初始输出并立即清理临时文件与任务记录；
        - 若仍在运行，转入后台托管并返回 status='running'、job_id、初始输出与 next_offset。
        """
        cwd_path = Path(cwd)
        if not cwd_path.is_dir():
            raise ValueError(f"工作目录不存在: {cwd_path}")

        launch_args, display_cmd = self._build_launch_args(command, argv)
        effective_wait = max(0.0, min(float(wait_sec), float(max_wait_sec)))
        effective_ttl = max(1.0, float(ttl_sec))
        initial_limit = max(1, int(max_initial_bytes))

        job_id = uuid.uuid4().hex[:12]
        log_path = self._log_dir / f"job_{job_id}.log"

        env = os.environ.copy()
        env.setdefault("PYTHONIOENCODING", "utf-8")
        env.setdefault("PYTHONUTF8", "1")

        win_job: _Win32JobObject | None = None
        if sys.platform == "win32":
            win_job = _Win32JobObject()

        popen_kwargs: dict[str, Any] = {
            "cwd": str(cwd_path),
            "stdin": subprocess.DEVNULL,
            "env": env,
            "shell": False,
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True

        try:
            with log_path.open("wb") as log_fh:
                proc = subprocess.Popen(
                    launch_args,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    **popen_kwargs,
                )
        except Exception:
            if win_job is not None:
                win_job.close()
            _safe_unlink(log_path)
            raise

        if win_job is not None:
            assigned = win_job.assign_process(proc)
            if not assigned and proc.poll() is None:
                # 极端情况下绑定失败，回退清理句柄以免泄漏
                win_job.close()
                win_job = None

        job = _ManagedJob(
            job_id=job_id,
            workspace=workspace,
            cwd=str(cwd_path),
            command=display_cmd,
            proc=proc,
            log_path=log_path,
            started_at=time.time(),
            ttl_sec=effective_ttl,
            win_job=win_job,
        )

        with self._lock:
            self._jobs[job_id] = job

        # Wait-Then-Background 等待窗口
        deadline = time.monotonic() + effective_wait
        while True:
            with self._lock:
                self._refresh_job_locked(job)
                if job.status != "running":
                    break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.05, remaining))

        with self._lock:
            self._refresh_job_locked(job)
            finished = job.status != "running"
            output, next_offset, total_bytes, has_more = _read_log_slice(
                job.log_path,
                0,
                initial_limit,
                process_finished=finished,
            )
            snapshot = self._make_snapshot(
                job,
                output=output,
                next_offset=next_offset,
                total_bytes=total_bytes,
                truncated=has_more,
            )

            # 若已在等待窗口内结束，立即清理临时日志与句柄
            if finished:
                if job.win_job is not None:
                    job.win_job.close()
                    job.win_job = None
                self._jobs.pop(job_id, None)
                _safe_unlink(job.log_path)

            return snapshot

    def poll_job(
        self,
        job_id: str,
        offset: int = 0,
        wait_sec: float = 20.0,
        max_wait_sec: float = 30.0,
        max_bytes: int = 60000,
    ) -> JobPollResult:
        """按字节偏移阻塞轮询后台任务增量输出，直到有新字节、任务结束或超时。"""
        effective_wait = max(0.0, min(float(wait_sec), float(max_wait_sec)))
        safe_offset = max(0, int(offset))
        limit = max(1, int(max_bytes))
        deadline = time.monotonic() + effective_wait

        while True:
            with self._lock:
                job = self._jobs.get(job_id)
                if job is None:
                    raise JobNotFoundError(f"未找到任务: {job_id}")
                self._refresh_job_locked(job)

                try:
                    current_size = job.log_path.stat().st_size if job.log_path.exists() else 0
                except OSError:
                    current_size = 0

                finished = job.status != "running"
                if current_size > safe_offset or finished:
                    output, next_offset, total_bytes, has_more = _read_log_slice(
                        job.log_path,
                        safe_offset,
                        limit,
                        process_finished=finished,
                    )
                    end_ts = job.finished_at if job.finished_at is not None else time.time()
                    return JobPollResult(
                        job_id=job.job_id,
                        status=job.status,
                        exit_code=job.exit_code,
                        output=output,
                        offset=safe_offset,
                        next_offset=next_offset,
                        total_bytes=total_bytes,
                        has_more=has_more,
                        elapsed_sec=round(max(0.0, end_ts - job.started_at), 3),
                        output_limit_exceeded=job.output_limit_exceeded,
                        message=job.message,
                    )

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                with self._lock:
                    job = self._jobs.get(job_id)
                    if job is None:
                        raise JobNotFoundError(f"未找到任务: {job_id}")
                    self._refresh_job_locked(job)
                    finished = job.status != "running"
                    output, next_offset, total_bytes, has_more = _read_log_slice(
                        job.log_path,
                        safe_offset,
                        limit,
                        process_finished=finished,
                    )
                    end_ts = job.finished_at if job.finished_at is not None else time.time()
                    return JobPollResult(
                        job_id=job.job_id,
                        status=job.status,
                        exit_code=job.exit_code,
                        output=output,
                        offset=safe_offset,
                        next_offset=next_offset,
                        total_bytes=total_bytes,
                        has_more=has_more,
                        elapsed_sec=round(max(0.0, end_ts - job.started_at), 3),
                        output_limit_exceeded=job.output_limit_exceeded,
                        message=job.message,
                    )

            time.sleep(min(0.05, remaining))

    def kill_job(self, job_id: str) -> JobSnapshot:
        """强制终止指定任务的整棵进程树并返回最新快照。"""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise JobNotFoundError(f"未找到任务: {job_id}")
            self._refresh_job_locked(job)
            if job.status == "running":
                self._terminate_managed_job_locked(job, reason="任务已被人工终止。")
            elif job.win_job is not None:
                job.win_job.close()
                job.win_job = None
            return self._make_snapshot(job)

    def get_status(self, job_id: str) -> JobSnapshot:
        """获取指定任务的当前状态快照。"""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise JobNotFoundError(f"未找到任务: {job_id}")
            self._refresh_job_locked(job)
            return self._make_snapshot(job)

    def list_jobs(self) -> list[JobSnapshot]:
        """列出当前管理器中所有受管任务的状态快照。"""
        with self._lock:
            snapshots: list[JobSnapshot] = []
            for job in self._jobs.values():
                self._refresh_job_locked(job)
                snapshots.append(self._make_snapshot(job))
            snapshots.sort(key=lambda item: item.started_at, reverse=True)
            return snapshots

    def _reap_expired(self) -> None:
        """清理超期任务与过期临时日志文件。"""
        now = time.time()
        to_remove: list[tuple[str, Path]] = []
        with self._lock:
            for job_id, job in list(self._jobs.items()):
                self._refresh_job_locked(job)
                ref_time = job.finished_at if job.finished_at is not None else job.started_at
                if (now - ref_time) >= job.ttl_sec:
                    if job.status == "running":
                        self._terminate_managed_job_locked(
                            job,
                            reason=f"任务超过 TTL ({job.ttl_sec}s)，已自动终止并清理。",
                        )
                    elif job.win_job is not None:
                        job.win_job.close()
                        job.win_job = None
                    self._jobs.pop(job_id, None)
                    to_remove.append((job_id, job.log_path))

        for _, log_path in to_remove:
            _safe_unlink(log_path)

    def _reaper_loop(self) -> None:
        """后台定时巡检线程。"""
        while not self._stop_event.wait(self._reap_interval_sec):
            try:
                self._reap_expired()
            except Exception:
                # 守护线程不因单次异常退出
                continue

    def shutdown(self) -> None:
        """停止后台清场线程，终止全部存活进程树并清理临时日志。"""
        self._stop_event.set()
        if self._reaper.is_alive():
            self._reaper.join(timeout=2.0)

        log_paths: list[Path] = []
        with self._lock:
            for job in list(self._jobs.values()):
                if job.status == "running":
                    self._terminate_managed_job_locked(job, reason="服务关闭，自动终止任务。")
                elif job.win_job is not None:
                    job.win_job.close()
                    job.win_job = None
                log_paths.append(job.log_path)
            self._jobs.clear()

        for path in log_paths:
            _safe_unlink(path)

        if self._owns_log_dir:
            try:
                self._log_dir.rmdir()
            except OSError:
                pass


__all__ = [
    "DEFAULT_MAX_LOG_BYTES",
    "DEFAULT_TTL_SEC",
    "POWERSHELL_UTF8_PREFIX",
    "JobError",
    "JobNotFoundError",
    "JobSnapshot",
    "JobPollResult",
    "JobManager",
]
