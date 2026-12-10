"""gemini-web-local-mcp 命令行入口：初始化、工作区热管理与内置 Cloudflare 隧道启动器。"""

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
    normalize_public_hostname,
)
from gemini_web_local_mcp.server import create_asgi_app

# 匹配 cloudflared 输出的 trycloudflare.com 临时公网地址
_TRYCLOUDFLARE_RE = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")
DEFAULT_TUNNEL_TOKEN_ENV = "CLOUDFLARE_TUNNEL_TOKEN"


def _mask_sensitive_text(text: str, secrets_to_mask: Sequence[str]) -> str:
    """脱敏子进程输出中的敏感密钥或 Tunnel Token。"""
    masked = text
    for item in secrets_to_mask:
        if item:
            masked = masked.replace(item, "[REDACTED]")
    return masked


def _format_custom_domain_banner(public_hostname: str, secret: str) -> str:
    """格式化自有固定域名的 Gemini 连接器完整地址横幅。"""
    full_url = f"https://{public_hostname}/mcp/{secret}"
    return (
        "\n"
        + "=" * 72
        + "\n[固定域名已就绪] Gemini 网页端自定义 MCP 连接地址：\n"
        + f"  {full_url}\n"
        + f"  Auth: None | DNS Rebinding Host 已锁定到 {public_hostname}（保留本机回环）\n"
        + "  支持免重启执行 `workspace add/remove` 热更新工作区\n"
        + "=" * 72
        + "\n"
    )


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
                safe_line = _mask_sensitive_text(line, (secret,))
                print(f"[cloudflared] {safe_line}", file=sys.stderr, flush=True)

    watcher = threading.Thread(target=_watch_output, name="cloudflared-watcher", daemon=True)
    watcher.start()
    return proc, watcher


def _start_named_tunnel(
    cloudflared_bin: str,
    *,
    tunnel_name: str,
    secret: str,
) -> tuple[subprocess.Popen[str], threading.Thread]:
    """启动 Cloudflare Named Tunnel（本地凭证/config.yml 模式）。"""
    cmd = [
        cloudflared_bin,
        "tunnel",
        "--protocol",
        "http2",
        "--no-autoupdate",
        "run",
        tunnel_name,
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
        connected = False
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = _mask_sensitive_text(raw_line.rstrip(), (secret,))
            if not connected and "registered tunnel connection" in line.lower():
                connected = True
                print("[cloudflared] Named Tunnel 已成功连接到 Cloudflare 边缘节点。", flush=True)
            elif "ERR" in line or "failed" in line.lower():
                print(f"[cloudflared] {line}", file=sys.stderr, flush=True)

    watcher = threading.Thread(target=_watch_output, name="cloudflared-named-watcher", daemon=True)
    watcher.start()
    return proc, watcher


def _start_token_tunnel(
    cloudflared_bin: str,
    *,
    token: str,
    secret: str,
) -> tuple[subprocess.Popen[str], threading.Thread]:
    """启动 Cloudflare Zero Trust Token 隧道（Token 仅通过环境变量 TUNNEL_TOKEN 传递）。"""
    cmd = [
        cloudflared_bin,
        "tunnel",
        "--protocol",
        "http2",
        "--no-autoupdate",
        "run",
    ]
    child_env = os.environ.copy()
    child_env["TUNNEL_TOKEN"] = token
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
        env=child_env,
        creationflags=creationflags,
    )

    def _watch_output() -> None:
        connected = False
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = _mask_sensitive_text(raw_line.rstrip(), (token, secret))
            if not connected and "registered tunnel connection" in line.lower():
                connected = True
                print("[cloudflared] Zero Trust Token 隧道已成功连接到 Cloudflare 边缘节点。", flush=True)
            elif "ERR" in line or "failed" in line.lower():
                print(f"[cloudflared] {line}", file=sys.stderr, flush=True)

    watcher = threading.Thread(target=_watch_output, name="cloudflared-token-watcher", daemon=True)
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
    # 校验隧道模式互斥：最多只能激活一种内置隧道启动器
    active_tunnel_modes: list[str] = []
    if args.quick_tunnel:
        active_tunnel_modes.append("--quick-tunnel")
    if args.named_tunnel is not None:
        active_tunnel_modes.append("--named-tunnel")
    if args.tunnel_token is not None:
        active_tunnel_modes.append("--tunnel-token")
    if args.tunnel_token_env is not None:
        active_tunnel_modes.append("--tunnel-token-env")

    if len(active_tunnel_modes) > 1:
        print(
            f"[错误] 隧道模式参数互斥，不能同时指定：{'、'.join(active_tunnel_modes)}。"
            "请仅选择其中一种（--quick-tunnel / --named-tunnel / --tunnel-token / --tunnel-token-env）。",
            file=sys.stderr,
        )
        return 1

    try:
        cli_public_hostname = (
            normalize_public_hostname(args.public_hostname)
            if args.public_hostname is not None
            else None
        )
    except ValueError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1

    resolved_named_tunnel: str | None = None
    if args.named_tunnel is not None:
        resolved_named_tunnel = args.named_tunnel.strip()
        if not resolved_named_tunnel:
            print("[错误] --named-tunnel 不能为空，请提供 Cloudflare Tunnel 名称或 UUID。", file=sys.stderr)
            return 1

    resolved_tunnel_token: str | None = None
    if args.tunnel_token is not None:
        resolved_tunnel_token = args.tunnel_token.strip()
        if not resolved_tunnel_token:
            print("[错误] --tunnel-token 不能为空。", file=sys.stderr)
            return 1
    elif args.tunnel_token_env is not None:
        env_var_name = args.tunnel_token_env.strip() or DEFAULT_TUNNEL_TOKEN_ENV
        resolved_tunnel_token = os.environ.get(env_var_name, "").strip()
        if not resolved_tunnel_token:
            print(
                f"[错误] 未在环境变量 {env_var_name} 中检测到有效的 Cloudflare Tunnel Token。",
                file=sys.stderr,
            )
            return 1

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
    effective_public_hostname = (
        cli_public_hostname
        if cli_public_hostname is not None
        else registry.config.public_hostname
    )

    if args.quick_tunnel and cli_public_hostname is None and allowed_hosts is None and registry.config.public_hostname:
        print(
            "[提示] 当前启用了 --quick-tunnel，本次将临时忽略 workspaces.json 中的 public_hostname 以放行 trycloudflare.com。",
            flush=True,
        )
        effective_public_hostname = None
        app = create_asgi_app(registry, secret=secret, allowed_hosts=[])
    else:
        app = create_asgi_app(
            registry,
            secret=secret,
            allowed_hosts=allowed_hosts,
            public_hostname=cli_public_hostname,
        )

    tunnel_proc: subprocess.Popen[str] | None = None
    if args.quick_tunnel or resolved_named_tunnel or resolved_tunnel_token:
        cf_bin = _find_cloudflared(args.cloudflared, base_dir=registry.base_dir)
        if not cf_bin:
            print(
                "[错误] 已启用内置 Cloudflare 隧道模式但未找到 cloudflared。\n"
                "请安装 cloudflared（winget install Cloudflare.cloudflared 或 brew install cloudflared）、"
                "放入 .tools/cloudflared(.exe)，或通过 --cloudflared 指定路径。",
                file=sys.stderr,
            )
            return 1

        if args.quick_tunnel:
            print(f"[隧道] 正在通过 {cf_bin} 启动 trycloudflare.com HTTP/2 临时隧道...", flush=True)
            tunnel_proc, _watcher = _start_quick_tunnel(
                cf_bin,
                local_host=args.host,
                port=args.port,
                secret=secret,
            )
        elif resolved_named_tunnel:
            print(
                f"[隧道] 正在通过 {cf_bin} 启动 Cloudflare Named Tunnel ({resolved_named_tunnel})...",
                flush=True,
            )
            tunnel_proc, _watcher = _start_named_tunnel(
                cf_bin,
                tunnel_name=resolved_named_tunnel,
                secret=secret,
            )
        elif resolved_tunnel_token:
            print(
                f"[隧道] 正在通过 {cf_bin} 启动 Cloudflare Zero Trust Token 隧道（Token 经环境变量 TUNNEL_TOKEN 注入）...",
                flush=True,
            )
            tunnel_proc, _watcher = _start_token_tunnel(
                cf_bin,
                token=resolved_tunnel_token,
                secret=secret,
            )

    if effective_public_hostname:
        print(_format_custom_domain_banner(effective_public_hostname, secret), flush=True)
    elif not args.quick_tunnel:
        print(f"[就绪] 本地 Streamable HTTP MCP 端点: http://{args.host}:{args.port}/mcp/{secret}", flush=True)
        if resolved_named_tunnel or resolved_tunnel_token:
            print(
                "[提示] 可附加 --public-hostname mcp.example.com（或在 workspaces.json 中配置 public_hostname），"
                "自动打印固定域名连接串并锁定 DNS Rebinding Host 白名单。",
                flush=True,
            )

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
    p_serve.add_argument(
        "--named-tunnel",
        default=None,
        metavar="NAME_OR_UUID",
        help="一键拉起 Cloudflare Named Tunnel（cloudflared tunnel --protocol http2 --no-autoupdate run <NAME_OR_UUID>）",
    )
    p_serve.add_argument(
        "--tunnel-token",
        default=None,
        metavar="TOKEN",
        help="一键拉起 Cloudflare Zero Trust Token 隧道（Token 经环境变量 TUNNEL_TOKEN 注入子进程，不出现在命令行参数中）",
    )
    p_serve.add_argument(
        "--tunnel-token-env",
        nargs="?",
        const=DEFAULT_TUNNEL_TOKEN_ENV,
        default=None,
        metavar="VAR",
        help=f"从环境变量读取 Cloudflare Tunnel Token 启动隧道（默认读取 {DEFAULT_TUNNEL_TOKEN_ENV}）",
    )
    p_serve.add_argument(
        "--public-hostname",
        default=None,
        metavar="DOMAIN",
        help="自有固定公网域名（如 mcp.example.com；覆盖配置中的 public_hostname，自动锁定 allowed_hosts 并打印连接串）",
    )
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
