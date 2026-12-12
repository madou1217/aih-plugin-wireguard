"""Validate submitted WireGuard fields without changing the running tunnel."""
import base64
import ipaddress
import re


def _host(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return not re.fullmatch(r"[\d.]+", value) and len(value) <= 253 and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in value.rstrip(".").split("."))


def _endpoint(value):
    match = re.fullmatch(r"(?:\[([^\]]+)\]|([^\s:/]+)):(\d+)", value)
    if not match or not 1 <= int(match[3]) <= 65535:
        return False
    if match[1]:
        try:
            return ipaddress.ip_address(match[1]).version == 6
        except ValueError:
            return False
    return _host(match[2])


def configuration_error(config):
    """Allow incomplete drafts; reject invalid nonempty values before saving."""
    for key in ("address", "allowedIPs"):
        value = config.get(key)
        if not value:
            continue
        try:
            for item in value.split(","):
                item = item.strip()
                if "/" not in item:
                    raise ValueError()
                if key == "address":
                    ipaddress.ip_interface(item)
                else:
                    ipaddress.ip_network(item, strict=False)
        except ValueError:
            return "本机隧道地址无效，请填写 IP/掩码" if key == "address" else "访问网段无效，请填写 IP/掩码，多项用逗号分隔"
    for key in ("privateKey", "peerPublicKey", "presharedKey"):
        value = config.get(key)
        if not value:
            continue
        try:
            if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", value) or len(base64.b64decode(value, validate=True)) != 32:
                raise ValueError()
        except ValueError:
            return "WireGuard 密钥必须为 32 字节的 Base64 字符串"
    for key in ("listenPort", "sshPort", "localUdpPort", "remoteUdpPort", "persistentKeepalive"):
        value = config.get(key)
        if value and (not re.fullmatch(r"[0-9]+", value) or not (0 if key == "persistentKeepalive" else 1) <= int(value) <= 65535):
            return "端口范围为 1–65535；保活间隔范围为 0–65535"
    name = config.get("interfaceName")
    if name and not re.fullmatch(r"[A-Za-z0-9_=+.-]{1,15}", name):
        return "接口名称限 1–15 个英文字母、数字或 _ = + . -"
    mode = config.get("transport") or "udp"
    if mode not in ("udp", "ssh"):
        return "连接方式仅支持 udp 或 ssh"
    if mode == "udp" and config.get("endpoint") and not _endpoint(config["endpoint"]):
        return "对端地址无效，请填写主机:端口；IPv6 使用 [地址]:端口"
    if mode == "ssh":
        if config.get("sshHost") and not _host(config["sshHost"]):
            return "SSH 主机必须为主机名或 IP 地址"
        if config.get("sshPeerUdp") and not (re.fullmatch(r"127\.0\.0\.1:[0-9]+", config["sshPeerUdp"]) and _endpoint(config["sshPeerUdp"])):
            return "对端 WireGuard 监听地址必须为 127.0.0.1:端口"
    return ""
