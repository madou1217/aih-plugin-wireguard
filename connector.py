#!/usr/bin/env python3
"""AIH network.connector plugin: WireGuard.

Reports a WireGuard tunnel only with a recent configured peer handshake. It never
claims direct P2P or DERP usage: WireGuard does not expose that distinction in
the local tooling, and a peer endpoint may itself be a relay.

Version is reported, never enforced. State lives under
$HOME/.ai_home/plugin-state/network.wireguard/ with 0600 config files.
"""
import atexit
import authorization_receipt
import base64
from configuration_validation import configuration_error
import json
import os
import re
import stat
import tempfile
import platform
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

if platform.system() == "Windows":
    import windows_ops
elif platform.system() == "Darwin":
    import darwin_ops

PLUGIN_ID = "network.wireguard"
PLUGIN_VERSION = "0.2.27"
STATE_DIR = Path(os.environ.get("AIH_PLUGIN_STATE_DIR", Path.home() / ".ai_home" / "plugin-state" / PLUGIN_ID))
STATE_FILE = STATE_DIR / "state.json"
DEFAULT_STATE = {"enabled": False, "config": {}, "updatedAt": 0}
DEFAULT_INTERFACE = "wg0"
BASE_REQUIRED_FIELDS = ("privateKey", "address", "peerPublicKey", "allowedIPs")
DEFAULT_LOCAL_UDP_PORT = 51822
DEFAULT_REMOTE_UDP_PORT = 51821
SSH_PROBE_TIMEOUT = 20

# 远端中继脚本：stdin/stdout 走 SSH 通道，按 2 字节长度分帧；本地/远端都是环回 UDP，
# 不监听任何公网端口。
SSH_RELAY_SCRIPT = r"""
import os, select, socket, struct, sys
target = ("{target_host}", {target_port})
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", {bind_port}))
sock.setblocking(False)
out = sys.stdout.buffer

def write(data):
    out.write(struct.pack(">H", len(data)) + data)
    out.flush()

def read_exact(n):
    data = b""
    while len(data) < n:
        chunk = os.read(0, n - len(data))
        if not chunk:
            return None
        data += chunk
    return data

while True:
    r, _, _ = select.select([sock, 0], [], [])
    if sock in r:
        data, _ = sock.recvfrom(65535)
        write(data)
    if 0 in r:
        head = read_exact(2)
        if head is None:
            break
        size = struct.unpack(">H", head)[0]
        body = read_exact(size)
        if body is None:
            break
        sock.sendto(body, target)
"""

_TRANSPORTS = {}


def log(message):
    print(f"[{PLUGIN_ID}] {message}", file=sys.stderr, flush=True)


def load_state():
    try:
        data = json.loads(STATE_FILE.read_text())
        if isinstance(data, dict):
            merged = dict(DEFAULT_STATE)
            merged.update(data)
            if not isinstance(merged.get("config"), dict):
                merged["config"] = {}
            return merged
    except (OSError, ValueError):
        pass
    return dict(DEFAULT_STATE)


def save_state(state):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    state["updatedAt"] = int(time.time() * 1000)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(STATE_FILE)


def run(cmd, timeout=20, env=None):
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                env={**os.environ, **(env or {})})
        return result.returncode, (result.stdout or "").strip(), (result.stderr or "").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def proxy_env(state):
    proxy = str((state.get("config") or {}).get("proxyUrl") or "").strip()
    if not proxy:
        return {}
    return {
        "HTTPS_PROXY": proxy,
        "HTTP_PROXY": proxy,
        "ALL_PROXY": proxy,
        "https_proxy": proxy,
        "http_proxy": proxy,
        "all_proxy": proxy,
    }


def transport_mode(config):
    mode = str(config.get("transport") or "udp").strip().lower()
    return mode if mode in ("udp", "ssh") else "udp"


def port_value(config, key, default):
    raw = str(config.get(key) or "").strip()
    if raw.isdigit() and 0 < int(raw) <= 65535:
        return int(raw)
    return default


class SSHTransport:
    """把 WireGuard 的 UDP 报文经 SSH 通道转发，避免要求对端开放任何 UDP 端口。"""

    def __init__(self, command, local_port):
        self.alive = True
        self.last = None
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", local_port))
        self.proc = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, bufsize=0,
        )
        threading.Thread(target=self._udp_to_ssh, daemon=True).start()
        threading.Thread(target=self._ssh_to_udp, daemon=True).start()

    def _udp_to_ssh(self):
        while self.alive:
            try:
                data, addr = self.udp.recvfrom(65535)
            except OSError:
                return
            self.last = addr
            try:
                self.proc.stdin.write(struct.pack(">H", len(data)) + data)
                self.proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError):
                return

    @staticmethod
    def _read_exact(stream, size):
        data = b""
        while len(data) < size:
            chunk = stream.read(size - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def _ssh_to_udp(self):
        stream = self.proc.stdout
        while self.alive:
            head = self._read_exact(stream, 2)
            if head is None:
                return
            size = struct.unpack(">H", head)[0]
            body = self._read_exact(stream, size)
            if body is None:
                return
            if self.last is not None:
                try:
                    self.udp.sendto(body, self.last)
                except OSError:
                    return

    def running(self):
        return self.alive and self.proc.poll() is None

    def stop(self):
        self.alive = False
        try:
            self.udp.close()
        except OSError:
            pass
        try:
            self.proc.terminate()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=3)
        except (subprocess.TimeoutExpired, OSError):
            try:
                self.proc.kill()
            except OSError:
                pass


def ssh_transport_command(config):
    host = str(config.get("sshHost") or "").strip()
    user = str(config.get("sshUser") or "").strip()
    peer = str(config.get("sshPeerUdp") or "").strip()
    if not host or not user or ":" not in peer:
        return None, "SSH 传输需要 sshHost、sshUser 与 sshPeerUdp（例如 127.0.0.1:51820）"
    target_host, target_port = peer.rsplit(":", 1)
    if target_host != "127.0.0.1" or not target_port.isdigit() or not 0 < int(target_port) <= 65535:
        return None, "sshPeerUdp 必须是 127.0.0.1:有效端口"
    bind_port = port_value(config, "remoteUdpPort", DEFAULT_REMOTE_UDP_PORT)
    script = SSH_RELAY_SCRIPT.format(
        target_host=target_host, target_port=int(target_port), bind_port=bind_port)
    encoded = base64.b64encode(script.encode()).decode()
    prefix = str(config.get("sshRemoteCommand") or "").strip() or "python3"
    remote_command = prefix + " -c \"import base64;exec(base64.b64decode('%s'))\"" % encoded
    args = [
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
        "-o", "ConnectTimeout=10",
        "-p", str(port_value(config, "sshPort", 22)),
    ]
    identity = str(config.get("sshIdentityFile") or "").strip()
    if identity:
        args += ["-i", str(Path(identity).expanduser())]
    args += [user + "@" + host, remote_command]
    return args, ""


def start_ssh_transport(state):
    interface = interface_name(state)
    stop_ssh_transport(interface)
    config = state.get("config") or {}
    command, error = ssh_transport_command(config)
    if command is None:
        return None, error
    local_port = port_value(config, "localUdpPort", DEFAULT_LOCAL_UDP_PORT)
    try:
        transport = SSHTransport(command, local_port)
    except OSError as exc:
        return None, f"SSH 传输启动失败：{exc}"
    time.sleep(2.0)
    if not transport.running():
        transport.stop()
        return None, "SSH 传输启动后立即退出，请检查 sshHost、sshUser 与身份文件"
    _TRANSPORTS[interface] = transport
    return transport, ""


def stop_ssh_transport(interface):
    transport = _TRANSPORTS.pop(interface, None)
    if transport is not None:
        transport.stop()


def stop_all_transports():
    for interface in list(_TRANSPORTS):
        stop_ssh_transport(interface)


atexit.register(stop_all_transports)


def command_output(out, err, limit=20):
    text = (err or out or "").strip()
    if not text:
        return []
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-limit:]


def executable(name):
    found = shutil.which(name)
    if found:
        return found
    for root in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/usr/sbin"):
        candidate = os.path.join(root, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return ""


def wg_path():
    return windows_ops.executable("wg.exe") if platform.system() == "Windows" else executable("wg")


def wg_quick_path():
    return executable("wg-quick")


def installed():
    if platform.system() == "Windows":
        return windows_ops.installed()
    return bool(wg_path() and wg_quick_path() and
                (platform.system() != "Darwin" or executable("wireguard-go")))


def tools_version():
    wg = wg_path()
    if not wg:
        return ""
    code, out, err = run([wg, "--version"], timeout=2)
    text = out or err
    if code != 0 or not text:
        return ""
    return text.splitlines()[0].strip()[:96]


def interface_name(state):
    raw = str((state.get("config") or {}).get("interfaceName") or DEFAULT_INTERFACE).strip()
    if not raw:
        raw = DEFAULT_INTERFACE
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_=+.-")
    cleaned = "".join(ch for ch in raw if ch in allowed)[:15]
    return cleaned or DEFAULT_INTERFACE


def actual_interface(name):
    """wg-quick on Darwin maps logical wg0 to a kernel-assigned utunN."""
    if platform.system() != "Darwin":
        return name
    root = Path("/var/run/wireguard")
    try:
        mapping = root / (name + ".name")
        real = mapping.read_text().strip()
        if not re.fullmatch(r"utun[0-9]+", real):
            return ""
        sock = root / (real + ".sock")
        if not stat.S_ISSOCK(sock.stat().st_mode):
            return ""
        if abs(sock.stat().st_mtime - mapping.stat().st_mtime) >= 2:
            return ""
        return real
    except OSError:
        return ""


def interface_up(name):
    if not name:
        return False
    if platform.system() == "Windows":
        return windows_ops.interface_up(name)
    if platform.system() == "Darwin":
        code, _, _ = run(["ifconfig", name], timeout=2)
        return code == 0
    code, _, _ = run(["ip", "link", "show", name], timeout=2)
    return code == 0


def config_safe(config):
    return all(not any(ch in str(value) for ch in ("\r", "\n", "\x00"))
               for value in config.values())


def config_complete(config):
    if not config_safe(config) or configuration_error(config):
        return False
    for key in BASE_REQUIRED_FIELDS:
        if not str(config.get(key) or "").strip():
            return False
    if transport_mode(config) == "ssh":
        for key in ("sshHost", "sshUser", "sshPeerUdp"):
            if not str(config.get(key) or "").strip():
                return False
        return True
    return bool(str(config.get("endpoint") or "").strip())


def config_file(state):
    return STATE_DIR / (interface_name(state) + ".conf")


def on_linux():
    return platform.system() == "Linux"


def system_config_path(state):
    return "/etc/wireguard/" + interface_name(state) + ".conf"


def install_system_config(path, state):
    """Linux: wg-quick 的 AppArmor 配置只放行 /etc/wireguard，把生成配置安装过去。"""
    code, out, err = run(["sudo", "-n", "install", "-d", "-m", "700", "/etc/wireguard"], timeout=30)
    if code == 0:
        code, out, err = run(["sudo", "-n", "install", "-m", "600", str(path), system_config_path(state)], timeout=30)
    return code, out, err


def write_config(state):
    config = state.get("config") or {}
    lines = ["[Interface]", f"PrivateKey = {str(config.get('privateKey') or '').strip()}"]
    address = str(config.get("address") or "").strip()
    if address:
        lines.append(f"Address = {address}")
    listen_port = str(config.get("listenPort") or "").strip()
    if listen_port.isdigit() and 0 < int(listen_port) <= 65535:
        lines.append(f"ListenPort = {int(listen_port)}")
    dns = str(config.get("dns") or "").strip()
    if dns:
        lines.append(f"DNS = {dns}")
    lines += ["", "[Peer]", f"PublicKey = {str(config.get('peerPublicKey') or '').strip()}"]
    preshared = str(config.get("presharedKey") or "").strip()
    if preshared:
        lines.append(f"PresharedKey = {preshared}")
    endpoint = str(config.get("endpoint") or "").strip()
    if transport_mode(config) == "ssh":
        endpoint = "127.0.0.1:%d" % port_value(config, "localUdpPort", DEFAULT_LOCAL_UDP_PORT)
    lines.append(f"Endpoint = {endpoint}")
    lines.append(f"AllowedIPs = {str(config.get('allowedIPs') or '').strip()}")
    keepalive = str(config.get("persistentKeepalive") or "").strip()
    if keepalive:
        lines.append(f"PersistentKeepalive = {keepalive}")
    path = config_file(state)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    if platform.system() == "Windows":
        windows_ops.secure_directory(STATE_DIR)
    with tempfile.NamedTemporaryFile(mode="w", dir=STATE_DIR, prefix=".wg-", delete=False) as handle:
        temporary = Path(handle.name)
        handle.write("\n".join(lines) + "\n")
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    return path


def configuration_view(state):
    config = state.get("config") or {}
    public = ('interfaceName', 'transport', 'sshHost', 'sshPort', 'sshUser', 'sshPeerUdp', 'sshRemoteCommand', 'localUdpPort', 'remoteUdpPort', 'address', 'dns', 'peerPublicKey', 'endpoint', 'allowedIPs', 'listenPort', 'persistentKeepalive')
    return {
        "values": {key: str(config[key]) for key in public if config.get(key)},
        "configuredFields": sorted(key for key, value in config.items() if str(value).strip()),
        "complete": config_complete(config),
        "pendingApply": bool(state.get("pendingApply")),
    }


def status_view(state=None):
    state = state or load_state()
    config = state.get("config") or {}
    name = interface_name(state)
    has_tools = installed()
    real_name = actual_interface(name) if has_tools else ""
    running = bool(real_name and interface_up(real_name))
    version = tools_version() if has_tools else ""
    if not has_tools:
        label = "未安装"
    elif not config_complete(config):
        label = "已安装，未配置"
    elif running:
        label = "运行中"
    else:
        label = "已停止"

    message = ""
    if not has_tools:
        message = "请通过插件安装 WireGuard 官方客户端" if platform.system() == "Windows" else "未找到 wg/wg-quick，可执行 install 安装"
    elif not config_complete(config):
        message = "请先配置接口、私钥、对端公钥、Endpoint 与 AllowedIPs"
    elif not running:
        message = "配置已保存；执行 enable 需要管理员权限"
    if running and transport_mode(config) == "ssh" and name not in _TRANSPORTS:
        message = "SSH 传输中继未运行；请重新执行 enable"

    connectivity = {"mode": "unavailable", "confidence": "observed"}
    if running:
        connectivity = {"mode": "unknown", "confidence": "observed"}
        relay = _TRANSPORTS.get(name)
        relay_ok = transport_mode(config) != "ssh" or (relay is not None and relay.running())
        if not relay_ok:
            message = "SSH 传输中继未运行；隧道数据面未验证"
        else:
            # An interface is not a handshake. Query only public peer IDs and
            # handshake timestamps, never private keys or full wg dumps.
            cmd = [wg_path(), "show", real_name, "latest-handshakes"]
            if platform.system() == "Windows":
                out = windows_ops.latest_handshakes(real_name, STATE_DIR)
                code = 0
            elif platform.system() == "Darwin":
                out = darwin_ops.latest_handshakes(real_name, STATE_DIR)
                code = 0
            else:
                code, out, _ = run(cmd, timeout=2)
                if code != 0:
                    code, out, _ = run(["sudo", "-n", *cmd], timeout=2)
            peer_key = str(config.get("peerPublicKey") or "").strip()
            now = int(time.time())
            for line in out.splitlines() if code == 0 else []:
                fields = line.split()
                if len(fields) != 2 or fields[0] != peer_key or not fields[1].isdigit():
                    continue
                handshake = int(fields[1])
                if 0 < handshake <= now and now - handshake <= 180:
                    connectivity = {
                        "mode": "wireguard-tunnel", "confidence": "verified",
                        "observedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(handshake)),
                        "peerId": peer_key,
                        "evidence": {"source": "wg show latest-handshakes", "path": "recent peer handshake",
                                     "transport": "wireguard-over-ssh" if transport_mode(config) == "ssh" else "wireguard-udp"},
                    }
                    break
            if connectivity["mode"] == "unknown":
                message = "接口存在，尚无近期对端握手证据；请点击“授权验证对端握手”刷新（记录有效期 180 秒）"

    return {
        "configuration": configuration_view(state),
        "installed": has_tools,
        "interface": {"name": real_name, "address": str(config.get("address") or "").split(",")[0].strip()} if running else None,
        "enabled": bool(state.get("enabled")) or running,
        "running": running,
        "state": label,
        "version": version,
        "message": message,
        "connectivity": connectivity,
    }


def describe():
    return {
        "schemaVersion": 1,
        "kind": "describe",
        "connector": {
            "id": "wireguard",
            "name": "WireGuard",
            "description": "本机 WireGuard 接口；只报告隧道是否启用，不推断直连 P2P 或中继",
            "transport": "wireguard",
            "operations": [
                {"id": "install", "label": "安装 WireGuard", "confirmation": "required"},
                {"id": "uninstall", "label": "卸载 WireGuard", "confirmation": "required"},
                {"id": "configure", "label": "配置接口与对端", "confirmation": "required"},
                {"id": "enable", "label": "启用 WireGuard", "confirmation": "required"},
                {"id": "restart", "label": "应用配置并重启 WireGuard", "confirmation": "required"},
                {"id": "disable", "label": "停用 WireGuard", "confirmation": "required"},
                {"id": "probe", "label": "探测接口状态", "confirmation": "none"},
                {"id": "verify-handshake", "label": "授权验证对端握手", "confirmation": "required"},
                {"id": "authorization-status", "label": "查看授权回执", "confirmation": "none"},
                *([{"id": "enable-private-routing", "label": "启用本机私网地址经隧道访问", "inputKind": "custom", "confirmation": "required"},
                   {"id": "restore-private-routing", "label": "恢复隧道私网收发限制", "confirmation": "required"}]
                  if platform.system() == "Windows" else []),
            ],
            "config": {
                "schema": {
                    "type": "object",
                    "properties": {
                        "interfaceName": {"type": "string", "description": "接口名，默认 wg0"},
                        "transport": {"type": "string", "description": "udp（默认，直连对端）或 ssh（复用现有 SSH 通道，无需对端开放端口）"},
                        "sshHost": {"type": "string", "description": "SSH 传输：对端主机名或 IP"},
                        "sshPort": {"type": "string", "description": "SSH 传输：SSH 端口，默认 22"},
                        "sshUser": {"type": "string", "description": "SSH 传输：SSH 用户名"},
                        "sshIdentityFile": {"type": "string", "description": "SSH 传输：可选的私钥路径（缺省用 ssh-agent）"},
                        "sshPeerUdp": {"type": "string", "description": "SSH 传输：对端 WireGuard 的 UDP 地址，例如 127.0.0.1:51820"},
                        "sshRemoteCommand": {"type": "string", "description": "SSH 传输：远端执行前缀，默认 python3（可指定命名空间包装等）"},
                        "localUdpPort": {"type": "string", "description": "SSH 传输：本机中继 UDP 端口，默认 51822"},
                        "remoteUdpPort": {"type": "string", "description": "SSH 传输：对端中继 UDP 端口，默认 51821"},
                        "privateKey": {"type": "string", "description": "本机 WireGuard 私钥（base64）"},
                        "address": {"type": "string", "description": "接口地址，例如 10.0.0.2/32"},
                        "dns": {"type": "string", "description": "可选 DNS，例如 1.1.1.1"},
                        "peerPublicKey": {"type": "string", "description": "对端 WireGuard 公钥"},
                        "presharedKey": {"type": "string", "description": "可选预共享密钥"},
                        "endpoint": {"type": "string", "description": "对端 endpoint，例如 vpn.example.com:51820"},
                        "allowedIPs": {"type": "string", "description": "路由网段，例如 0.0.0.0/0, ::/0"},
                        "listenPort": {"type": "string", "description": "可选监听端口；需要被对端主动连接或在端口映射后使用，例如 51820"},
                        "persistentKeepalive": {"type": "string", "description": "可选保活秒数，例如 25"},
                        "proxyUrl": {"type": "string", "description": "安装使用的 HTTP(S) 或 SOCKS 代理"},
                    },
                },
                "secretFields": ["privateKey", "presharedKey", "proxyUrl"],
            },
            "connectivityModes": ["wireguard-tunnel", "unknown", "unavailable"],
        },
    }


def configure(state, value):
    config = dict(state.get("config") or {})
    if isinstance(value, dict):
        if isinstance(value.get("value"), str):
            config["privateKey"] = value["value"].strip()
        for key in ("interfaceName", "privateKey", "address", "dns", "peerPublicKey",
                    "presharedKey", "endpoint", "allowedIPs", "listenPort", "persistentKeepalive", "proxyUrl",
                    "transport", "sshHost", "sshPort", "sshUser", "sshIdentityFile", "sshPeerUdp",
                    "sshRemoteCommand", "localUdpPort", "remoteUdpPort"):
            if isinstance(value.get(key), str):
                config[key] = value[key].strip()
    elif isinstance(value, str):
        config["privateKey"] = value.strip()
    config = {key: val for key, val in config.items() if str(val).strip()}
    if not config_safe(config):
        return {"ok": False, "changed": False, "message": "配置字段禁止换行或 NUL 字符"}
    error = configuration_error(config)
    if error:
        return {"ok": False, "changed": False, "message": error}
    changed = config != (state.get("config") or {})
    if changed:
        state["pendingApply"] = True
    state["config"] = config
    save_state(state)
    return {"ok": True, "changed": changed, "message": "配置已保存；点击应用配置并重启后生效" if config else "配置为空", "status": status_view(state)}


def install(state):
    if installed():
        return {"ok": True, "changed": False, "message": "WireGuard 依赖已安装", "status": status_view(state)}
    system = platform.system()
    if system == "Windows":
        result = windows_ops.install(STATE_DIR)
        result["status"] = status_view(state)
        return result
    env = proxy_env(state)
    if system == "Darwin":
        brew = executable("brew")
        if not brew:
            return {"ok": False, "changed": False, "message": "未找到 Homebrew；请先安装 Homebrew"}
        command = [brew, "install", "wireguard-tools", "wireguard-go"]
        # Avoid unnecessary package-manager updates and interactive prompts.
        env.update({"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_INSTALL_CLEANUP": "1", "NONINTERACTIVE": "1"})
    elif system == "Linux":
        if executable("apt-get"):
            command = [executable("apt-get"), "install", "-y", "wireguard-tools"]
            env["DEBIAN_FRONTEND"] = "noninteractive"
        elif executable("dnf"):
            command = [executable("dnf"), "install", "-y", "wireguard-tools"]
        elif executable("pacman"):
            command = [executable("pacman"), "-S", "--needed", "--noconfirm", "wireguard-tools"]
        elif executable("zypper"):
            command = [executable("zypper"), "--non-interactive", "install", "wireguard-tools"]
        elif executable("apk"):
            command = [executable("apk"), "add", "wireguard-tools"]
        else:
            return {"ok": False, "changed": False, "message": "未识别 Linux 包管理器；请安装 wireguard-tools"}
        if os.geteuid() != 0:
            # Never escalate automatically: the local administrator provisions packages.
            return {"ok": False, "changed": False, "message": "Linux 系统包安装需要管理员授权；请由管理员执行发行版包管理器安装 wireguard-tools 后重试"}
    else:
        return {"ok": False, "changed": False, "message": "当前平台不支持此 wg-quick 插件安装；Windows 需独立适配"}
    # Keep the operation inside the host's 10-minute request budget.
    code, out, err = run(command, timeout=540, env=env)
    output = command_output(out, err)
    ready = installed()
    if code != 0 or not ready:
        return {"ok": False, "changed": False, "message": "WireGuard 依赖安装失败或未通过可执行文件检查；请检查包管理器输出", "output": output, "status": status_view(state)}
    return {"ok": True, "changed": True, "message": "WireGuard 依赖安装并检查完成", "output": output, "status": status_view(state)}


def uninstall(state):
    if not installed():
        return {"ok": True, "changed": False, "message": "wireguard-tools 未安装", "status": status_view(state)}
    if state.get("enabled") or interface_up(actual_interface(interface_name(state))):
        return {"ok": False, "changed": False, "message": "请先确认隧道已停用，再卸载依赖"}
    if platform.system() == "Windows":
        return {"ok": False, "changed": False, "message": "请在 Windows 已安装的应用中卸载 WireGuard；插件不会删除其他隧道"}
    brew = executable("brew")
    if not brew:
        return {"ok": False, "changed": False, "message": "请使用系统包管理器卸载 WireGuard 依赖"}
    code, out, err = run([brew, "uninstall", "wireguard-tools"], timeout=300, env=proxy_env(state))
    output = command_output(out, err)
    if code != 0:
        log(err or out)
        reason = output[-1] if output else "Homebrew 卸载失败"
        return {"ok": False, "changed": False, "message": "Homebrew 卸载失败：" + reason[:200], "output": output}
    return {"ok": True, "changed": True, "message": "wireguard-tools 已卸载", "output": output, "status": status_view(state)}


def sudo_message(output, action, path):
    text = "\n".join(output).lower()
    if "password is required" in text or "a password is required" in text or "sudo:" in text:
        return f"需要管理员权限：请在终端执行 sudo wg-quick {action} {path}"
    reason = output[-1] if output else "wg-quick 执行失败"
    return f"wg-quick {action} 失败：{reason[:200]}"


def enable(state):
    if not installed():
        return {"ok": False, "changed": False, "message": "wireguard-tools 尚未安装", "status": status_view(state)}
    config = state.get("config") or {}
    if not config_complete(config):
        return {"ok": False, "changed": False, "message": "配置不完整：需要私钥、地址、对端公钥、Endpoint 与 AllowedIPs", "status": status_view(state)}
    path = write_config(state)
    if transport_mode(config) == "ssh":
        _, transport_error = start_ssh_transport(state)
        if transport_error:
            return {"ok": False, "changed": False, "message": transport_error,
                    "status": status_view(state)}
    if platform.system() == "Windows":
        result = windows_ops.tunnel("enable", interface_name(state), path, STATE_DIR)
        state["enabled"] = windows_ops.interface_up(interface_name(state))
        if result.get("ok"):
            state["pendingApply"] = False
        save_state(state)
        if not result["ok"]:
            stop_ssh_transport(interface_name(state))
        result["status"] = status_view(state)
        if result.get("ok") and result["status"].get("connectivity", {}).get("confidence") == "verified":
            result["message"] = "WireGuard 服务已运行，对端握手已验证"
        return result
    if on_linux():
        code, out, err = install_system_config(path, state)
        if code == 0:
            # 按接口名启动，wg-quick 会读取 /etc/wireguard/<iface>.conf。
            code, out, err = run(["sudo", "-n", wg_quick_path(), "up", interface_name(state)], timeout=90)
        target = system_config_path(state)
    else:
        # The plugin system job must own wireguard-go for its entire lifetime.
        # Even a cached sudo ticket must not fall back to a transient SSH job.
        code, out, err = darwin_ops.tunnel("up", wg_quick_path(), path, STATE_DIR)
        target = str(path)
    output = command_output(out, err)
    if code != 0:
        log(err or out)
        stop_ssh_transport(interface_name(state))
        return {"ok": False, "changed": False, "message": sudo_message(output, "up", target), "output": output, "status": status_view(state)}
    deadline = time.monotonic() + (12 if platform.system() == "Darwin" else 0)
    running = interface_up(actual_interface(interface_name(state)))
    while not running and time.monotonic() < deadline:
        time.sleep(0.2)
        running = interface_up(actual_interface(interface_name(state)))
    if not running:
        stop_ssh_transport(interface_name(state))
        state["enabled"] = False
        save_state(state)
        return {"ok": False, "changed": False, "message": "WireGuard 启动命令已结束，但接口未运行", "output": output, "status": status_view(state)}
    state["pendingApply"] = False
    state["enabled"] = True
    save_state(state)
    return {"ok": True, "changed": True, "message": "WireGuard 已启用", "output": output, "status": status_view(state)}


def disable(state):
    if not installed():
        return {"ok": False, "changed": False, "message": "wireguard-tools 尚未安装", "status": status_view(state)}
    path = config_file(state)
    before = status_view(state).get("running")
    # A missing/inaccessible Darwin mapping is not proof of teardown.
    if not before and not state.get("enabled"):
        stop_ssh_transport(interface_name(state))
        state["enabled"] = False
        save_state(state)
        return {"ok": True, "changed": False, "message": "WireGuard 未在运行", "status": status_view(state)}
    if platform.system() == "Windows":
        result = windows_ops.tunnel("disable", interface_name(state), path, STATE_DIR)
        if result["ok"]:
            stop_ssh_transport(interface_name(state))
            state["enabled"] = False
            save_state(state)
        result["status"] = status_view(state)
        return result
    if on_linux():
        target = interface_name(state)
        code, out, err = run(["sudo", "-n", wg_quick_path(), "down", target], timeout=60)
        if code == 0:
            run(["sudo", "-n", "rm", "-f", system_config_path(state)], timeout=30)
        display = system_config_path(state)
    else:
        # The same persistent service owns startup and teardown; a cached sudo
        # ticket must not bypass removal of its LaunchDaemon and root config.
        code, out, err = darwin_ops.tunnel("down", wg_quick_path(), path, STATE_DIR)
        display = str(path)
    output = command_output(out, err)
    if code != 0:
        log(err or out)
        return {"ok": False, "changed": False, "message": sudo_message(output, "down", display), "output": output, "status": status_view(state)}
    stop_ssh_transport(interface_name(state))
    state["enabled"] = False
    save_state(state)
    return {"ok": True, "changed": True, "message": "WireGuard 已停用", "output": output, "status": status_view(state)}


def diagnostics_output(state):
    name = actual_interface(interface_name(state))
    if platform.system() == "Windows":
        fields = windows_ops.diagnostics(name, STATE_DIR)
    elif platform.system() == "Darwin":
        fields = darwin_ops.diagnostics(name, STATE_DIR)
    else:
        return []
    labels = {"listen-port": "本机 UDP 监听端口", "endpoints": "实际对端地址",
              "latest-handshakes": "对端最近握手时间戳", "transfer": "对端接收字节 / 发送字节",
              "allowed-ips": "对端路由"}
    return [labels[key] + ": " + str(fields[key]).strip() for key in labels if fields.get(key)]


def operate(action, value):
    state = load_state()
    if action == "authorization-status":
        return {**authorization_receipt.view(STATE_DIR), "status": status_view(state)}
    if action == "install":
        return install(state)
    if action == "uninstall":
        return uninstall(state)
    if action == "configure":
        return configure(state, value)
    if action in ("enable-private-routing", "restore-private-routing"):
        if platform.system() != "Windows":
            return {"ok": False, "changed": False, "message": "此操作仅用于 Windows 隧道的 strong-host 收发限制"}
        local_address = value.get("localAddress", "") if isinstance(value, dict) else ""
        if not isinstance(local_address, str):
            return {"ok": False, "changed": False, "message": "localAddress 必须是 IPv4 地址字符串"}
        result = windows_ops.routed_services(interface_name(state), STATE_DIR, action == "enable-private-routing", local_address.strip())
        result["status"] = status_view(state)
        return result
    if action in ("enable", "restart"):
        return enable(state)
    if action == "disable":
        return disable(state)
    if action in ("probe", "verify-handshake"):
        diagnostics_error = ""
        if platform.system() in ("Windows", "Darwin") and installed():
            ops = windows_ops if platform.system() == "Windows" else darwin_ops
            real_name = actual_interface(interface_name(state))
            if real_name and interface_up(real_name):
                try:
                    ops.latest_handshakes(real_name, STATE_DIR, authorize=(action == "verify-handshake"))
                except ops.DiagnosticsError as exc:
                    diagnostics_error = str(exc)
        status = status_view(state)
        verified = status.get("connectivity", {}).get("mode") == "wireguard-tunnel"
        return {"ok": not diagnostics_error and (action != "verify-handshake" or verified), "changed": False,
                "message": diagnostics_error or ("对端握手已验证" if verified else ("尚无近期握手；请检查对端地址、密钥与 UDP 可达性" if action == "verify-handshake" else "接口状态已读取；对端连通性仍需验证")),
                "output": [] if diagnostics_error else diagnostics_output(state), "status": status}
    return {"ok": False, "changed": False, "message": f"未声明的操作：{action}"}


def handle_invoke(value):
    if not isinstance(value, dict):
        return describe()
    kind = value.get("kind")
    if kind == "describe":
        return describe()
    if kind == "status":
        return {"schemaVersion": 1, "kind": "status", "status": status_view()}
    if kind == "operate":
        if value.get("action") == "authorization-status":
            return operate("authorization-status", None)
        if not _OPERATION_LOCK.acquire(blocking=False):
            return {"ok": False, "changed": False, "message": "WireGuard 操作正在进行；请等待系统授权完成"}
        try:
            return operate(str(value.get("action") or ""), value.get("input"))
        finally:
            _OPERATION_LOCK.release()
    return describe()


# Lifecycle authorization can wait for a human. Keep read-only RPCs available
# while one mutation is running, and bound concurrent requests explicitly.
_OPERATION_LOCK = threading.Lock()
_OUTPUT_LOCK = threading.Lock()
_RPC_SLOTS = threading.BoundedSemaphore(12)


def reply(request_id, result):
    with _OUTPUT_LOCK:
        print(json.dumps({"id": request_id, "result": result}, ensure_ascii=False), flush=True)


def invoke(request_id, value):
    try:
        result = handle_invoke(value)
    except Exception as exc:
        log("RPC operation failed: " + type(exc).__name__)
        result = {"ok": False, "changed": False, "message": "WireGuard 操作失败；请检查插件日志"}
    try:
        reply(request_id, result)
    finally:
        _RPC_SLOTS.release()


def main():
    for line in sys.stdin:
        try:
            request = json.loads(line)
        except ValueError:
            continue
        if not isinstance(request, dict):
            continue
        request_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}
        if method == "invoke":
            if not _RPC_SLOTS.acquire(blocking=False):
                reply(request_id, {"ok": False, "message": "WireGuard 请求繁忙；请稍后重试"})
                continue
            threading.Thread(target=invoke, args=(request_id, params.get("value")), daemon=True).start()
            continue
        if method == "prepare":
            result = {"state": "prepared"}
        elif method == "activate":
            result = {"state": "active"}
        elif method in ("dispose", "shutdown"):
            result = {"state": "disposed"}
        elif method == "ping":
            result = {"ok": True}
        else:
            result = {"ok": False, "message": f"unknown method: {method}"}
        reply(request_id, result)
        if method in ("dispose", "shutdown"):
            return


if __name__ == "__main__":
    main()
