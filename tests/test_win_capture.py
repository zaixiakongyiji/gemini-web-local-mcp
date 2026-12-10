"""win_capture.py 单元测试：验证隐私黑名单、最小化/全黑帧拒绝、JPEG 缩放与非 Windows 降级。"""

from __future__ import annotations

import inspect
import io
from unittest.mock import MagicMock

import pytest
from PIL import Image

from gemini_web_local_mcp import win_capture
from gemini_web_local_mcp.win_capture import (
    PW_CLIENTONLY,
    PW_RENDERFULLCONTENT,
    CaptureError,
    WindowInfo,
    capture_window,
    is_all_black_image,
    is_window_blocked,
    list_windows,
    resize_and_encode_jpeg,
)


def test_module_has_zero_mss_or_external_capture_dependency() -> None:
    """确认 win_capture.py 完全自包含，不含 mss 或 win-cua-mcp 导入。"""
    source = inspect.getsource(win_capture)
    assert "import mss" not in source
    assert "from mss" not in source
    assert "win_cua" not in source


@pytest.mark.parametrize(
    ("proc", "title", "expected_blocked"),
    [
        ("Bitwarden.exe", "Bitwarden", True),
        ("1Password.exe", "Vault", True),
        ("KeePassXC.exe", "Database.kdbx", True),
        ("Enpass.exe", "Enpass", True),
        ("WeChat.exe", "微信", True),
        ("WeChatAppEx.exe", "小程序", True),
        ("Telegram.exe", "Telegram", True),
        ("QQ.exe", "QQ", True),
        ("QQNT.exe", "QQ", True),
        ("TIM.exe", "TIM", True),
        ("Discord.exe", "Discord", True),
        ("Signal.exe", "Signal", True),
        ("chrome.exe", "Google Chrome - Incognito", True),
        ("msedge.exe", "InPrivate - Microsoft Edge", True),
        ("chrome.exe", "无痕窗口 - Chrome", True),
        ("chrome.exe", "隐私浏览", True),
        ("notepad.exe", "修改密码备忘.txt", True),
        ("chrome.exe", "Reset Password", True),
        ("chrome.exe", "My Vault App", True),
        ("chrome.exe", "2FA Authenticator", True),
        # 正常开发窗口不得误杀（尤其不能让 tim 误杀 runtime.exe）
        ("Code.exe", "app.py - Visual Studio Code", False),
        ("runtime.exe", "Runtime Monitor", False),
        ("WindowsTerminal.exe", "PowerShell", False),
        ("notepad.exe", "README.md - Notepad", False),
    ],
)
def test_is_window_blocked_defaults(
    proc: str,
    title: str,
    expected_blocked: bool,
) -> None:
    """验证默认敏感进程与敏感标题黑名单拦截准确且不误杀正常窗口。"""
    blocked, reason = is_window_blocked(proc, title)
    assert blocked is expected_blocked
    if expected_blocked:
        assert reason is not None
    else:
        assert reason is None


def test_list_windows_filters_blocked_and_applies_filter_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """list_windows 应过滤黑名单窗口并按 filter_text 大小写不敏感筛选。"""
    fake_windows = [
        WindowInfo(101, "Bitwarden", "Bitwarden.exe", 1001, 800, 600, False),
        WindowInfo(102, "无痕浏览 - Chrome", "chrome.exe", 1002, 1280, 720, False),
        WindowInfo(103, "main.py - VS Code", "Code.exe", 1003, 1920, 1080, False),
        WindowInfo(104, "PowerShell", "WindowsTerminal.exe", 1004, 1000, 700, True),
    ]
    monkeypatch.setattr(win_capture.sys, "platform", "win32")
    monkeypatch.setattr(win_capture, "_enumerate_visible_windows", lambda: fake_windows)

    visible = list_windows()
    assert [w["hwnd"] for w in visible] == [103, 104]
    assert visible[1]["is_minimized"] is True

    filtered = list_windows(filter_text="vs code")
    assert [w["hwnd"] for w in filtered] == [103]


def test_capture_window_rejects_minimized_without_printwindow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """最小化窗口必须被直接拒绝，不得尝试抓取或回退桌面截屏。"""
    minimized = WindowInfo(201, "Editor", "Code.exe", 2001, 0, 0, True)
    print_mock = MagicMock()
    monkeypatch.setattr(win_capture.sys, "platform", "win32")
    monkeypatch.setattr(win_capture, "_inspect_hwnd", lambda hwnd: minimized if hwnd == 201 else None)
    monkeypatch.setattr(win_capture, "_print_window_client", print_mock)

    with pytest.raises(CaptureError) as exc_info:
        capture_window(hwnd=201)

    assert exc_info.value.code == "window_minimized"
    print_mock.assert_not_called()


def test_capture_window_rejects_blocked_window_by_hwnd_and_query(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """无论是按 hwnd 还是按 query，命中隐私黑名单都必须拒绝截图。"""
    secret_win = WindowInfo(301, "My Secrets", "Bitwarden.exe", 3001, 900, 700, False)
    print_mock = MagicMock()
    monkeypatch.setattr(win_capture.sys, "platform", "win32")
    monkeypatch.setattr(win_capture, "_inspect_hwnd", lambda hwnd: secret_win if hwnd == 301 else None)
    monkeypatch.setattr(win_capture, "_enumerate_visible_windows", lambda: [secret_win])
    monkeypatch.setattr(win_capture, "_print_window_client", print_mock)

    with pytest.raises(CaptureError) as exc_hwnd:
        capture_window(hwnd=301)
    assert exc_hwnd.value.code == "window_blocked"

    with pytest.raises(CaptureError) as exc_query:
        capture_window(query="Secrets")
    assert exc_query.value.code == "window_blocked"

    print_mock.assert_not_called()


def test_capture_window_rejects_all_black_frame_without_screen_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PrintWindow 返回全黑帧时只允许尝试 PW_CLIENTONLY，仍全黑则报结构化错误。"""
    target = WindowInfo(401, "Demo App", "demo.exe", 4001, 800, 600, False)
    black_img = Image.new("RGB", (800, 600), (0, 0, 0))
    assert is_all_black_image(black_img) is True

    called_flags: list[int] = []

    def _fake_print(hwnd: int, width: int, height: int, flags: int) -> Image.Image:
        called_flags.append(flags)
        return black_img

    monkeypatch.setattr(win_capture.sys, "platform", "win32")
    monkeypatch.setattr(win_capture, "_inspect_hwnd", lambda hwnd: target if hwnd == 401 else None)
    monkeypatch.setattr(win_capture, "_print_window_client", _fake_print)

    with pytest.raises(CaptureError) as exc_info:
        capture_window(hwnd=401)

    assert exc_info.value.code == "blank_frame"
    assert called_flags == [PW_CLIENTONLY | PW_RENDERFULLCONTENT, PW_CLIENTONLY]


def test_capture_window_falls_back_to_pw_clientonly_and_encodes_jpeg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """首个标志全黑但 PW_CLIENTONLY 有内容时应成功缩放并返回 JPEG。"""
    target = WindowInfo(501, "Demo IDE", "Code.exe", 5001, 2000, 1000, False)
    black_img = Image.new("RGB", (2000, 1000), (0, 0, 0))
    valid_img = Image.new("RGB", (2000, 1000), (40, 120, 210))

    def _fake_print(hwnd: int, width: int, height: int, flags: int) -> Image.Image:
        if flags == (PW_CLIENTONLY | PW_RENDERFULLCONTENT):
            return black_img
        return valid_img

    monkeypatch.setattr(win_capture.sys, "platform", "win32")
    monkeypatch.setattr(win_capture, "_inspect_hwnd", lambda hwnd: target if hwnd == 501 else None)
    monkeypatch.setattr(win_capture, "_print_window_client", _fake_print)

    meta, jpeg_bytes = capture_window(hwnd=501, max_dim=1000, quality=75)
    assert meta["hwnd"] == 501
    assert meta["original_width"] == 2000
    assert meta["original_height"] == 1000
    assert meta["width"] == 1000
    assert meta["height"] == 500
    assert meta["mime_type"] == "image/jpeg"
    assert meta["capture_method"] == "PrintWindow(PW_CLIENTONLY)"
    assert jpeg_bytes[:2] == b"\xff\xd8"

    decoded = Image.open(io.BytesIO(jpeg_bytes))
    assert decoded.size == (1000, 500)
    assert decoded.format == "JPEG"


def test_resize_and_encode_jpeg_dimensions_and_quality() -> None:
    """验证 JPEG 等比缩放（不放大、最长边受限）与质量参数生效。"""
    # 横图缩小
    landscape = Image.new("RGB", (2560, 1440), (20, 80, 160))
    data_l, w_l, h_l = resize_and_encode_jpeg(landscape, max_dim=1280, quality=80)
    assert (w_l, h_l) == (1280, 720)
    assert data_l[:2] == b"\xff\xd8"

    # 竖图缩小
    portrait = Image.new("RGB", (1000, 2000), (90, 40, 120))
    _, w_p, h_p = resize_and_encode_jpeg(portrait, max_dim=1000, quality=80)
    assert (w_p, h_p) == (500, 1000)

    # 小图保持原尺寸不放大
    small = Image.new("RGB", (640, 480), (10, 200, 50))
    _, w_s, h_s = resize_and_encode_jpeg(small, max_dim=1280, quality=80)
    assert (w_s, h_s) == (640, 480)

    # 在高纹理图像上，低 quality 产出的字节数应小于高 quality
    textured = Image.effect_noise((512, 512), 40).convert("RGB")
    low_q, _, _ = resize_and_encode_jpeg(textured, max_dim=512, quality=25)
    high_q, _, _ = resize_and_encode_jpeg(textured, max_dim=512, quality=92)
    assert len(low_q) < len(high_q)


def test_non_windows_graceful_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """非 Windows 平台调用 list_windows 与 capture_window 应返回清晰结构化错误。"""
    monkeypatch.setattr(win_capture.sys, "platform", "linux")

    with pytest.raises(CaptureError) as exc_list:
        list_windows()
    assert exc_list.value.code == "unsupported_platform"

    with pytest.raises(CaptureError) as exc_cap:
        capture_window(query="Terminal")
    assert exc_cap.value.code == "unsupported_platform"
