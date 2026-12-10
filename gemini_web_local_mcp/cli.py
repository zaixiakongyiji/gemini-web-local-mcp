"""gemini-web-local-mcp 命令行入口：初始化、工作区热管理与内置 trycloudflare 快速隧道启动器。"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Sequence

import uvicorn

from gemini_web_local_mcp import __version__
from gemini_web_local_mcp.config import (
    DEFAULT_CONFIG_FILENAME,
    WorkspaceRegistry,
    init_config_file,
)
from gemini_web_local_mcp.server import create_asgi_app

# 匹配 cloudflared 输出的 trycloudflare.com 临时公网地址
_TRYCLOUDFLARE_RE = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")


def _configure_stdio_utf8() -> None:
    """尽量将标准输入输出流设为 UTF-8，避免 Windows 控制台中文乱码。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except OSError:
                pass


def _is_port_available(host: str, port: int) -> bool:
    """探测指定本地地址与端口是否可绑定。"""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def _find_cloudflared(explicit_path: str | None, *, base_dir: Path) -> str | None:
    """按优先级定位 cloudflared：显式参数 -> PATH -> 项目内 .tools/cloudflared(.exe)。"""
    if explicit_path:
        candidate = Path(explicit_path).expanduser()
        if candidate.is_file():
            return str(candidate.resolve())
        return None

    from_path = shutil.which("cloudflared")
    if from_path:
        return from_path

    exe_name = "cloudflared.exe" if os.name == "nt" else "cloudflared"
    search_roots = [base_dir, Path.cwd()]
    for root in search_roots:
        local_bin = root / ".tools" / exe_name
        if local_bin.is_file():
            return str(local_bin.resolve())
    return None


def _start_quick_tunnel(
    cloudflared_bin: str,
    *,
    local_host: str,
    port: int,
    secret: str,
) -> tuple[subprocess.Popen[str], threading.Thread]:
    """启动 cloudflared HTTP/2 临时隧道并异步监听打印完整 /mcp/<secret> 连接串。"""
    target_host = "127.0.0.1" if local_host in ("0.0.0.0", "::", "") else local_host
    cmd = [
        cloudflared_bin,
        "tunnel",
        "--url",
        f"http://{target_host}:{port}",
        "--protocol",
        "http2",
        "--no-autoupdate",
    ]
    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        shell=False,
        creationflags=creationflags,
    )

    def _watch_output() -> None:
        announced = False
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.rstrip()
            match = _TRYCLOUDFLARE_RE.search(line)
            if match and not announced:
                announced = True
                base_url = match.group(0).rstrip("/")
                full_url = f"{base_url}/mcp/{secret}"
                banner = (
                    "\n"
                    + "=" * 72
                    + "\n[Quick Tunnel 已就绪] Gemini 网页端自定义 MCP 连接地址：\n"
                    + f"  {full_url}\n"
                    + "  Auth: None | 支持免重启执行 `workspace add/remove` 热更新工作区\n"
                    + "=" * 72
                    + "\n"
                )
                print(banner, flush=True)
            elif "ERR" in line or "failed" in line.lower():
                print(f"[cloudflared] {line}", file=sys.stderr, flush=True)

    watcher = threading.Thread(target=_watch_output, name="cloudflared-watcher", daemon=True)
    watcher.start()
    return proc, watcher


def _stop_child_process(proc: subprocess.Popen[str] | None) -> None:
    """优雅终止并回收 cloudflared 子进程。"""
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=3.0)
        except Exception:
            pass


def _cmd_init(args: argparse.Namespace) -> int:
    config_path = init_config_file(args.config, force=args.force)
    registry = WorkspaceRegistry(config_path)
    _secret = registry.get_secret()
    print(f"[已初始化] 配置文件: {config_path}")
    print(f"[已就绪] 桥接密钥文件: {registry.secret_path}")
    print("下一步：注册本地项目工作区（支持服务运行期间免重启热更新）：")
    print("  gemini-web-local-mcp workspace add demo C:/Projects/demo-app --default")
    return 0


def _cmd_workspace_add(args: argparse.Namespace) -> int:
    target = Path(args.path).expanduser().resolve()
    if not target.exists() or not target.is_dir():
        print(f"[错误] 目标路径不存在或不是目录: {target}", file=sys.stderr)
        return 1

    registry = WorkspaceRegistry(args.config)
    allow_push = True if args.allow_git_push else None
    entry = registry.add_workspace(
        args.alias,
        target,
        description=args.description or "",
        set_default=args.default,
        allow_git_push=allow_push,
    )
    default_tag = " [默认]" if args.default else ""
    print(f"[已注册]{default_tag} {args.alias} -> {entry.path}")
    print("提示：若服务正在运行，新工作区将通过 mtime 热重载自动生效，无需重启隧道。")
    return 0


def _cmd_workspace_remove(args: argparse.Namespace) -> int:
    registry = WorkspaceRegistry(args.config)
    removed = registry.remove_workspace(args.alias)
    if not removed:
        print(f"[错误] 未找到工作区别名: {args.alias}", file=sys.stderr)
        return 1
    print(f"[已移除] 工作区 {args.alias}（运行中的服务将自动热重载生效）")
    return 0


def _cmd_workspace_list(args: argparse.Namespace) -> int:
    registry = WorkspaceRegistry(args.config)
    cfg = registry.config
    if not cfg.workspaces:
        print(f"当前配置文件 ({registry.config_path}) 中尚未注册任何工作区。")
        return 0

    print(f"配置文件: {registry.config_path}")
    for alias in sorted(cfg.workspaces.keys()):
        entry = cfg.workspaces[alias]
        resolved = entry.resolved_path(registry.base_dir)
        default_mark = "*" if cfg.default_workspace == alias else " "
        exists_mark = "OK" if resolved.is_dir() else "MISSING"
        push_mark = "push=ON" if registry.allow_git_push_for(alias) else "push=OFF"
        desc = f" | {entry.description}" if entry.description else ""
        print(
            f" {default_mark} {alias:<18} [{exists_mark}] ({push_mark}, tasks={len(entry.tasks)}) -> {resolved}{desc}"
        )
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    if not _is_port_available(args.host, args.port):
        print(
            f"[错误] 本地端口 {args.host}:{args.port} 已被占用，请改用其他端口（例如 --port {args.port + 1}）。",
            file=sys.stderr,
        )
        return 1

    config_path = Path(args.config).expanduser().resolve()
    if not config_path.exists():
        init_config_file(config_path)
        print(f"[提示] 未找到配置文件，已自动生成空白配置: {config_path}", flush=True)

    registry = WorkspaceRegistry(config_path)
    secret = registry.get_secret(rotate=args.rotate_secret)
    if args.rotate_secret:
        print(f"[安全] 已轮换新的 256-bit 桥接密钥并写入 {registry.secret_path}", flush=True)

    allowed_hosts = list(args.allowed_hosts) if args.allowed_hosts else None
    app = create_asgi_app(registry, secret=secret, allowed_hosts=allowed_hosts)

    tunnel_proc: subprocess.Popen[str] | None = None
    if args.quick_tunnel:
        cf_bin = _find_cloudflared(args.cloudflared, base_dir=registry.base_dir)
        if not cf_bin:
            print(
                "[错误] 启用了 --quick-tunnel 但未找到 cloudflared。\n"
                "请安装 cloudflared（winget install Cloudflare.cloudflared）、放入 .tools/cloudflared.exe，"
                "或通过 --cloudflared 指定路径。",
                file=sys.stderr,
            )
            return 1
        print(f"[隧道] 正在通过 {cf_bin} 启动 trycloudflare.com HTTP/2 临时隧道...", flush=True)
        tunnel_proc, _watcher = _start_quick_tunnel(
            cf_bin,
            local_host=args.host,
            port=args.port,
            secret=secret,
        )
    else:
        print(f"[就绪] 本地 Streamable HTTP MCP 端点: http://{args.host}:{args.port}/mcp/{secret}", flush=True)

    print(
        f"[服务] 监听 http://{args.host}:{args.port} | 回环健康检查: http://{args.host}:{args.port}/health | "
        f"已注册工作区: {len(registry.list_workspaces())}",
        flush=True,
    )

    def _handle_signal(_signum: int, _frame: object) -> None:
        _stop_child_process(tunnel_proc)
        raise KeyboardInterrupt

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    try:
        signal.signal(signal.SIGINT, _handle_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_signal)
    except ValueError:
        # 非主线程调用时忽略信号注册
        pass

    try:
        # 关闭 uvicorn 原始 access_log 以防 URL 中的高熵密钥直接刷屏输出
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            log_level="info",
            access_log=False,
        )
    except KeyboardInterrupt:
        pass
    finally:
        _stop_child_process(tunnel_proc)
        try:
            signal.signal(signal.SIGINT, prev_sigint)
            if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, prev_sigterm)
        except ValueError:
            pass
    return 0


def build_parser() -> argparse.ArgumentParser:
    """构建 CLI 参数解析器。"""
    parser = argparse.ArgumentParser(
        prog="gemini-web-local-mcp",
        description="Gemini 网页端 / 手机端本地开发、项目 Skill 加载与 Deep Research 桥接 MCP 服务",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = subparsers.add_parser("init", help="初始化本地 workspaces.json 与 .bridge_secret")
    p_init.add_argument("--config", default=DEFAULT_CONFIG_FILENAME, help="配置文件路径（默认 workspaces.json）")
    p_init.add_argument("--force", action="store_true", help="强制覆盖已有配置文件")
    p_init.set_defaults(handler=_cmd_init)

    # workspace
    p_ws = subparsers.add_parser("workspace", help="免重启热管理已注册本地工作区")
    ws_sub = p_ws.add_subparsers(dest="workspace_command", required=True)

    p_ws_add = ws_sub.add_parser("add", help="新增或更新本地工作区")
    p_ws_add.add_argument("alias", help="工作区别名（如 demo）")
    p_ws_add.add_argument("path", help="本地项目目录路径")
    p_ws_add.add_argument("--description", default="", help="项目简介（展示给 Gemini）")
    p_ws_add.add_argument("--default", action="store_true", help="设为默认工作区")
    p_ws_add.add_argument("--allow-git-push", action="store_true", help="显式允许该工作区执行 git push（默认关闭）")
    p_ws_add.add_argument("--config", default=DEFAULT_CONFIG_FILENAME, help="配置文件路径")
    p_ws_add.set_defaults(handler=_cmd_workspace_add)

    p_ws_rm = ws_sub.add_parser("remove", help="移除已注册工作区")
    p_ws_rm.add_argument("alias", help="要移除的工作区别名")
    p_ws_rm.add_argument("--config", default=DEFAULT_CONFIG_FILENAME, help="配置文件路径")
    p_ws_rm.set_defaults(handler=_cmd_workspace_remove)

    p_ws_ls = ws_sub.add_parser("list", help="列出当前全部已注册工作区")
    p_ws_ls.add_argument("--config", default=DEFAULT_CONFIG_FILENAME, help="配置文件路径")
    p_ws_ls.set_defaults(handler=_cmd_workspace_list)

    # serve
    p_serve = subparsers.add_parser("serve", help="启动本地 Streamable HTTP MCP 服务")
    p_serve.add_argument("--host", default="127.0.0.1", help="监听主机地址（默认 127.0.0.1）")
    p_serve.add_argument("--port", type=int, default=18765, help="监听端口（默认 18765）")
    p_serve.add_argument("--config", default=DEFAULT_CONFIG_FILENAME, help="配置文件路径（默认 workspaces.json）")
    p_serve.add_argument("--quick-tunnel", action="store_true", help="自动拉起 cloudflared trycloudflare.com 临时隧道")
    p_serve.add_argument("--cloudflared", default=None, help="显式指定 cloudflared 可执行文件路径")
    p_serve.add_argument("--rotate-secret", action="store_true", help="轮换生成新的 256-bit 桥接密钥")
    p_serve.add_argument("--allowed-hosts", nargs="*", default=None, help="固定域名模式下显式允许的 Host 列表")
    p_serve.set_defaults(handler=_cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI 主入口。"""
    _configure_stdio_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 1
    return int(handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
