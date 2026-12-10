"""自包含 Windows 离屏窗口客户区截图引擎。

严格使用纯标准库 ctypes 调用 Win32 GDI PrintWindow + Pillow 编码 JPEG：
- 零外部截图依赖（不依赖 win-cua-mcp，不使用也绝不回退到 mss 或桌面全屏抓取）；
- 模块加载时在 Windows 上安全启用 PER_MONITOR_AWARE_V2 DPI 感知；
- 内置敏感进程与敏感窗口标题黑名单，拦截密码管理器、即时通讯与无痕窗口；
- 拒绝最小化窗口与全黑帧，杜绝跨窗口隐私泄露。
"""

from __future__ import annotations

import ctypes
import io
import os
import sys
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any

from PIL import Image

DEFAULT_BLOCKED_PROCESSES: tuple[str, ...] = (
    "bitwarden",
    "1password",
    "keepass",
    "keepassxc",
    "enpass",
    "wechat",
    "weixin",
    "telegram",
    "qq",
    "tim",
    "discord",
    "signal",
)

DEFAULT_BLOCKED_TITLES: tuple[str, ...] = (
    "incognito",
    "inprivate",
    "无痕",
    "隐私",
    "密码",
    "password",
    "vault",
    "authenticator",
)

PW_CLIENTONLY = 0x00000001
PW_RENDERFULLCONTENT = 0x00000002
DWMWA_CLOAKED = 14
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
BI_RGB = 0
DIB_RGB_COLORS = 0


class CaptureError(RuntimeError):
    """窗口截图结构化错误，便于工具层直接转译为可读反馈。"""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        """转换为结构化错误字典。"""
        payload: dict[str, Any] = {
            "error": self.code,
            "message": self.message,
        }
        if self.details:
            payload["details"] = self.details
        return payload


@dataclass(slots=True)
class WindowInfo:
    """顶层可见窗口元数据。"""

    hwnd: int
    title: str
    process_name: str
    pid: int
    client_width: int
    client_height: int
    is_minimized: bool

    def to_dict(self) -> dict[str, Any]:
        """转换为字典结构。"""
        return asdict(self)


def _normalize_process_stem(name: str) -> str:
    """归一化进程名（小写并去掉 .exe 后缀）。"""
    base = os.path.basename(name.strip()).lower()
    if base.endswith(".exe"):
        return base[:-4]
    return base


def is_window_blocked(
    process_name: str,
    title: str,
    *,
    blocked_processes: Iterable[str] | None = None,
    blocked_titles: Iterable[str] | None = None,
) -> tuple[bool, str | None]:
    """检查窗口进程名或标题是否命中隐私黑名单。

    返回 (是否被拦截, 命中原因描述)。
    """
    proc_list = (
        DEFAULT_BLOCKED_PROCESSES if blocked_processes is None else tuple(blocked_processes)
    )
    title_list = (
        DEFAULT_BLOCKED_TITLES if blocked_titles is None else tuple(blocked_titles)
    )

    stem = _normalize_process_stem(process_name)
    if stem:
        for raw_entry in proc_list:
            entry = _normalize_process_stem(str(raw_entry))
            if not entry:
                continue
            # 短进程名（如 qq / tim）做精确或边界匹配，避免误伤无关进程（如 runtime）
            if len(entry) <= 3:
                matched = (
                    stem == entry
                    or stem.startswith((f"{entry}-", f"{entry}_", f"{entry}."))
                    or (entry == "qq" and stem == "qqnt")
                )
            else:
                matched = stem == entry or entry in stem
            if matched:
                return True, f"blocked_process:{entry}"

    lower_title = title.lower()
    if lower_title:
        for raw_kw in title_list:
            kw = str(raw_kw).strip().lower()
            if kw and kw in lower_title:
                return True, f"blocked_title:{kw}"

    return False, None


def is_all_black_image(image: Image.Image) -> bool:
    """检测图像是否为全黑帧（RGB 所有通道极值均为 (0, 0)）。"""
    rgb = image if image.mode == "RGB" else image.convert("RGB")
    extrema = rgb.getextrema()
    return extrema == ((0, 0), (0, 0), (0, 0))


def resize_and_encode_jpeg(
    image: Image.Image,
    *,
    max_dim: int = 1280,
    quality: int = 80,
) -> tuple[bytes, int, int]:
    """按最长边等比缩放并编码为无网格 JPEG 字节流。

    返回 (jpeg_bytes, output_width, output_height)。
    """
    rgb = image if image.mode == "RGB" else image.convert("RGB")
    w, h = rgb.size
    safe_max_dim = max(64, int(max_dim))
    safe_quality = max(1, min(95, int(quality)))

    longest = max(w, h)
    if longest > safe_max_dim:
        scale = safe_max_dim / float(longest)
        new_w = max(1, int(round(w * scale)))
        new_h = max(1, int(round(h * scale)))
        rgb = rgb.resize((new_w, new_h), Image.Resampling.LANCZOS)

    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=safe_quality, optimize=True)
    return buf.getvalue(), rgb.size[0], rgb.size[1]


# ---------------------------------------------------------------------------
# Win32 API 绑定与 DPI 感知初始化
# ---------------------------------------------------------------------------

def _enable_dpi_awareness_windows() -> None:
    """在 Windows 上安全启用 PER_MONITOR_AWARE_V2 DPI 感知。"""
    if sys.platform != "win32":
        return
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = ctypes.c_bool
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass

    try:
        shcore = ctypes.WinDLL("shcore", use_last_error=True)
        # PROCESS_PER_MONITOR_DPI_AWARE = 2
        if shcore.SetProcessDpiAwareness(2) == 0:
            return
    except Exception:
        pass

    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


if sys.platform == "win32":
    from ctypes import wintypes

    _enable_dpi_awareness_windows()

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    try:
        _dwmapi = ctypes.WinDLL("dwmapi", use_last_error=True)
    except OSError:
        _dwmapi = None

    _WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    class _BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD),
            ("biWidth", wintypes.LONG),
            ("biHeight", wintypes.LONG),
            ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD),
            ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD),
            ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG),
            ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]

    class _RGBQUAD(ctypes.Structure):
        _fields_ = [
            ("rgbBlue", ctypes.c_ubyte),
            ("rgbGreen", ctypes.c_ubyte),
            ("rgbRed", ctypes.c_ubyte),
            ("rgbReserved", ctypes.c_ubyte),
        ]

    class _BITMAPINFO(ctypes.Structure):
        _fields_ = [
            ("bmiHeader", _BITMAPINFOHEADER),
            ("bmiColors", _RGBQUAD * 1),
        ]

    _user32.EnumWindows.argtypes = [_WNDENUMPROC, wintypes.LPARAM]
    _user32.EnumWindows.restype = wintypes.BOOL

    _user32.IsWindow.argtypes = [wintypes.HWND]
    _user32.IsWindow.restype = wintypes.BOOL

    _user32.IsWindowVisible.argtypes = [wintypes.HWND]
    _user32.IsWindowVisible.restype = wintypes.BOOL

    _user32.IsIconic.argtypes = [wintypes.HWND]
    _user32.IsIconic.restype = wintypes.BOOL

    _user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    _user32.GetWindowTextLengthW.restype = ctypes.c_int

    _user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _user32.GetWindowTextW.restype = ctypes.c_int

    _user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    _user32.GetClientRect.restype = wintypes.BOOL

    _user32.GetWindowThreadProcessId.argtypes = [
        wintypes.HWND,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _user32.GetWindowThreadProcessId.restype = wintypes.DWORD

    _user32.GetDC.argtypes = [wintypes.HWND]
    _user32.GetDC.restype = wintypes.HDC

    _user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    _user32.ReleaseDC.restype = ctypes.c_int

    _user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
    _user32.PrintWindow.restype = wintypes.BOOL

    _gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    _gdi32.CreateCompatibleDC.restype = wintypes.HDC

    _gdi32.DeleteDC.argtypes = [wintypes.HDC]
    _gdi32.DeleteDC.restype = wintypes.BOOL

    _gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    _gdi32.SelectObject.restype = wintypes.HGDIOBJ

    _gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    _gdi32.DeleteObject.restype = wintypes.BOOL

    _gdi32.CreateDIBSection.argtypes = [
        wintypes.HDC,
        ctypes.POINTER(_BITMAPINFO),
        wintypes.UINT,
        ctypes.POINTER(ctypes.c_void_p),
        wintypes.HANDLE,
        wintypes.DWORD,
    ]
    _gdi32.CreateDIBSection.restype = wintypes.HBITMAP

    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE

    _kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    if _dwmapi is not None:
        _dwmapi.DwmGetWindowAttribute.argtypes = [
            wintypes.HWND,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        _dwmapi.DwmGetWindowAttribute.restype = ctypes.c_long


def _require_windows() -> None:
    """非 Windows 平台返回结构化不支持错误。"""
    if sys.platform != "win32":
        raise CaptureError(
            "unsupported_platform",
            f"离屏窗口截图仅支持 Windows 平台（当前平台: {sys.platform}）。",
        )


def _get_process_name(pid: int) -> str:
    """通过 PID 查询可执行文件名（如 Code.exe）。"""
    if pid <= 0 or sys.platform != "win32":
        return ""
    handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        buf_size = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(buf_size.value)
        if _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_size)):
            return os.path.basename(buf.value)
        return ""
    finally:
        _kernel32.CloseHandle(handle)


def _is_cloaked(hwnd: int) -> bool:
    """判断窗口是否被 Windows DWM 隐身（如后台挂起的 UWP 应用）。"""
    if sys.platform != "win32" or _dwmapi is None:
        return False
    cloaked = wintypes.DWORD(0)
    hr = _dwmapi.DwmGetWindowAttribute(
        hwnd,
        DWMWA_CLOAKED,
        ctypes.byref(cloaked),
        ctypes.sizeof(cloaked),
    )
    return hr == 0 and cloaked.value != 0


def _inspect_hwnd(hwnd: int) -> WindowInfo | None:
    """读取单个窗口的标题、进程、客户区尺寸与最小化状态。"""
    if sys.platform != "win32" or not _user32.IsWindow(hwnd):
        return None

    title_len = _user32.GetWindowTextLengthW(hwnd)
    if title_len > 0:
        buf = ctypes.create_unicode_buffer(title_len + 1)
        _user32.GetWindowTextW(hwnd, buf, title_len + 1)
        title = buf.value.strip()
    else:
        title = ""

    pid = wintypes.DWORD(0)
    _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    process_name = _get_process_name(int(pid.value))

    is_minimized = bool(_user32.IsIconic(hwnd))
    rect = wintypes.RECT()
    if _user32.GetClientRect(hwnd, ctypes.byref(rect)):
        client_w = max(0, int(rect.right - rect.left))
        client_h = max(0, int(rect.bottom - rect.top))
    else:
        client_w = 0
        client_h = 0

    return WindowInfo(
        hwnd=int(hwnd),
        title=title,
        process_name=process_name,
        pid=int(pid.value),
        client_width=client_w,
        client_height=client_h,
        is_minimized=is_minimized,
    )


def _enumerate_visible_windows() -> list[WindowInfo]:
    """枚举当前桌面全部可见且未隐身的顶层窗口。"""
    _require_windows()
    results: list[WindowInfo] = []

    def _callback(hwnd: int, _lparam: int) -> bool:
        if not _user32.IsWindowVisible(hwnd):
            return True
        if _is_cloaked(hwnd):
            return True
        info = _inspect_hwnd(hwnd)
        if info is None or not info.title:
            return True
        if not info.is_minimized and (info.client_width <= 0 or info.client_height <= 0):
            return True
        results.append(info)
        return True

    enum_cb = _WNDENUMPROC(_callback)
    _user32.EnumWindows(enum_cb, 0)
    return results


def _print_window_client(hwnd: int, width: int, height: int, flags: int) -> Image.Image | None:
    """通过 Win32 PrintWindow 将目标窗口客户区离屏渲染到独立 DIB 位图。"""
    _require_windows()
    screen_dc = _user32.GetDC(0)
    if not screen_dc:
        raise CaptureError("gdi_error", "无法获取用于创建离屏缓冲区的设备上下文。")

    mem_dc = None
    hbmp = None
    old_obj = None
    try:
        mem_dc = _gdi32.CreateCompatibleDC(screen_dc)
        if not mem_dc:
            raise CaptureError("gdi_error", "CreateCompatibleDC 失败。")

        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = width
        # 负高度表示自顶向下的 DIB 像素排列
        bmi.bmiHeader.biHeight = -height
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = BI_RGB

        bits_ptr = ctypes.c_void_p()
        hbmp = _gdi32.CreateDIBSection(
            mem_dc,
            ctypes.byref(bmi),
            DIB_RGB_COLORS,
            ctypes.byref(bits_ptr),
            None,
            0,
        )
        if not hbmp or not bits_ptr.value:
            raise CaptureError("gdi_error", "CreateDIBSection 失败。")

        old_obj = _gdi32.SelectObject(mem_dc, hbmp)
        buf_size = width * height * 4
        # 预先清零离屏 DIB 内存，确保未渲染像素为确定值
        ctypes.memset(bits_ptr, 0, buf_size)

        ok = _user32.PrintWindow(hwnd, mem_dc, flags)
        if not ok:
            return None

        raw_bytes = ctypes.string_at(bits_ptr, buf_size)
        return Image.frombuffer("RGB", (width, height), raw_bytes, "raw", "BGRX", 0, 1).copy()
    finally:
        if mem_dc and old_obj:
            _gdi32.SelectObject(mem_dc, old_obj)
        if hbmp:
            _gdi32.DeleteObject(hbmp)
        if mem_dc:
            _gdi32.DeleteDC(mem_dc)
        _user32.ReleaseDC(0, screen_dc)


def list_windows(
    filter_text: str = "",
    blocked_processes: Iterable[str] | None = None,
    blocked_titles: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    """枚举当前可见顶层窗口，自动过滤命中敏感黑名单的窗口。"""
    _require_windows()
    keyword = filter_text.strip().lower()
    windows: list[dict[str, Any]] = []

    for info in _enumerate_visible_windows():
        blocked, _ = is_window_blocked(
            info.process_name,
            info.title,
            blocked_processes=blocked_processes,
            blocked_titles=blocked_titles,
        )
        if blocked:
            continue
        if keyword and keyword not in info.title.lower() and keyword not in info.process_name.lower():
            continue
        windows.append(info.to_dict())

    return windows


def _resolve_target_window(
    *,
    hwnd: int | None,
    query: str | None,
    blocked_processes: Iterable[str] | None,
    blocked_titles: Iterable[str] | None,
) -> WindowInfo:
    """按 hwnd 或 query 唯一解析目标窗口并执行隐私黑名单校验。"""
    if hwnd is None and (query is None or not query.strip()):
        raise CaptureError("invalid_argument", "必须提供 hwnd 或 query 参数以指定目标窗口。")

    if hwnd is not None:
        info = _inspect_hwnd(int(hwnd))
        if info is None:
            raise CaptureError("window_not_found", f"未找到指定句柄窗口: hwnd={hwnd}")
        blocked, reason = is_window_blocked(
            info.process_name,
            info.title,
            blocked_processes=blocked_processes,
            blocked_titles=blocked_titles,
        )
        if blocked:
            raise CaptureError(
                "window_blocked",
                f"目标窗口命中隐私黑名单（{reason}），已拒绝截图。",
                details={"hwnd": info.hwnd, "reason": reason},
            )
        return info

    assert query is not None
    needle = query.strip().lower()
    all_visible = _enumerate_visible_windows()
    allowed_matches: list[WindowInfo] = []
    blocked_reasons: list[str] = []

    for info in all_visible:
        if needle not in info.title.lower() and needle not in info.process_name.lower():
            continue
        blocked, reason = is_window_blocked(
            info.process_name,
            info.title,
            blocked_processes=blocked_processes,
            blocked_titles=blocked_titles,
        )
        if blocked:
            blocked_reasons.append(reason or "blocked")
        else:
            allowed_matches.append(info)

    if not allowed_matches:
        if blocked_reasons:
            raise CaptureError(
                "window_blocked",
                f"匹配的窗口命中隐私黑名单（{blocked_reasons[0]}），已拒绝截图。",
                details={"reason": blocked_reasons[0]},
            )
        raise CaptureError("window_not_found", f"未找到匹配 '{query}' 的可见窗口。")

    if len(allowed_matches) > 1:
        exact = [w for w in allowed_matches if w.title.lower() == needle]
        if len(exact) == 1:
            return exact[0]
        candidates = [
            {"hwnd": w.hwnd, "title": w.title, "process_name": w.process_name}
            for w in allowed_matches[:10]
        ]
        raise CaptureError(
            "ambiguous_window",
            f"关键词 '{query}' 命中了 {len(allowed_matches)} 个窗口，请改用精确 hwnd 指定。",
            details={"candidates": candidates},
        )

    return allowed_matches[0]


def capture_window(
    hwnd: int | None = None,
    query: str | None = None,
    max_dim: int = 1280,
    quality: int = 80,
    blocked_processes: Iterable[str] | None = None,
    blocked_titles: Iterable[str] | None = None,
) -> tuple[dict[str, Any], bytes]:
    """离屏截取单个非敏感窗口客户区，返回 (metadata_dict, jpeg_bytes)。

    绝不回退到物理屏幕截取；最小化或渲染全黑帧时返回明确结构化错误。
    """
    _require_windows()
    target = _resolve_target_window(
        hwnd=hwnd,
        query=query,
        blocked_processes=blocked_processes,
        blocked_titles=blocked_titles,
    )

    if target.is_minimized or target.client_width <= 0 or target.client_height <= 0:
        raise CaptureError(
            "window_minimized",
            "目标窗口当前处于最小化状态或客户区尺寸为 0，请先让用户恢复窗口后再截图。",
            details={"hwnd": target.hwnd, "title": target.title},
        )

    capture_method = "PrintWindow(PW_CLIENTONLY|PW_RENDERFULLCONTENT)"
    img = _print_window_client(
        target.hwnd,
        target.client_width,
        target.client_height,
        PW_CLIENTONLY | PW_RENDERFULLCONTENT,
    )

    # 仅在离屏接口内部回退至 PW_CLIENTONLY，严禁物理屏幕回退
    if img is None or is_all_black_image(img):
        fallback_img = _print_window_client(
            target.hwnd,
            target.client_width,
            target.client_height,
            PW_CLIENTONLY,
        )
        if fallback_img is not None:
            img = fallback_img
            capture_method = "PrintWindow(PW_CLIENTONLY)"

    if img is None or is_all_black_image(img):
        raise CaptureError(
            "blank_frame",
            "目标窗口离屏截图返回了全黑帧（可能被最小化、隐藏或开启了内容保护），"
            "请提示用户恢复并取消遮挡窗口；系统不会回退到物理屏幕抓取。",
            details={"hwnd": target.hwnd, "title": target.title},
        )

    jpeg_bytes, out_w, out_h = resize_and_encode_jpeg(
        img,
        max_dim=max_dim,
        quality=quality,
    )
    metadata: dict[str, Any] = {
        "hwnd": target.hwnd,
        "title": target.title,
        "process_name": target.process_name,
        "pid": target.pid,
        "original_width": target.client_width,
        "original_height": target.client_height,
        "width": out_w,
        "height": out_h,
        "mime_type": "image/jpeg",
        "bytes": len(jpeg_bytes),
        "quality": max(1, min(95, int(quality))),
        "capture_method": capture_method,
    }
    return metadata, jpeg_bytes


__all__ = [
    "DEFAULT_BLOCKED_PROCESSES",
    "DEFAULT_BLOCKED_TITLES",
    "PW_CLIENTONLY",
    "PW_RENDERFULLCONTENT",
    "CaptureError",
    "WindowInfo",
    "is_window_blocked",
    "is_all_black_image",
    "resize_and_encode_jpeg",
    "list_windows",
    "capture_window",
]
