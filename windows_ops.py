"""Windows WireGuard lifecycle, using signed official tools and explicit UAC."""
import base64
import hashlib
import json
import ipaddress
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request
import authorization_receipt


def powershell(script, timeout=120):
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    environment = {key.upper(): value for key, value in os.environ.items()}
    system_root = Path(environment.get("SYSTEMROOT", r"C:\Windows"))
    environment.setdefault("SYSTEMDRIVE", system_root.drive)
    environment.setdefault("PROGRAMDATA", str(Path(system_root.anchor) / "ProgramData"))
    result = subprocess.run(
        [str(system_root / "System32/WindowsPowerShell/v1.0/powershell.exe"),
         "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        cwd=str(Path.home()),
        env=environment,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    return result.returncode, result.stdout.strip(), result.stderr.strip()


def quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def executable(name):
    for root in [os.environ.get("ProgramW6432"), os.environ.get("ProgramFiles"), r"C:\Program Files"]:
        if root:
            candidate = Path(root) / "WireGuard" / name
            if candidate.is_file():
                return str(candidate)
    return ""


def installed():
    return bool(executable("wireguard.exe") and executable("wg.exe"))


def secure_directory(directory):
    directory.mkdir(parents=True, exist_ok=True)
    code, _, error = powershell(
        "$ErrorActionPreference='Stop'; $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
        "& icacls.exe " + quote(directory) +
        " /inheritance:r /grant:r ('*'+$sid+':(OI)(CI)F') '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null; "
        "if($LASTEXITCODE -ne 0){throw 'WireGuard state ACL failed'}", timeout=10)
    if code:
        raise OSError("WireGuard private state permissions could not be secured: " + error[-200:])


def elevated(script, directory, timeout=120, operation="administrator-command"):
    secure_directory(directory)
    receipt = authorization_receipt.begin(directory, operation)
    result_path = directory / ("admin-result-" + receipt["requestId"] + ".json")
    started_path = directory / ("admin-started-" + receipt["requestId"])
    script_path = directory / ("admin-command-" + receipt["requestId"] + ".ps1")
    inner = (
        "$ErrorActionPreference='Stop'; try { 'started' | Set-Content -LiteralPath " + quote(started_path) + "; " + script +
        "; @{ok=$true} | ConvertTo-Json -Compress | Set-Content -Encoding UTF8 -LiteralPath " + quote(result_path) +
        " } catch { @{ok=$false;message=$_.Exception.Message} | ConvertTo-Json -Compress | "
        "Set-Content -Encoding UTF8 -LiteralPath " + quote(result_path) + "; exit 1 }"
    )
    # ShellExecute/UAC has a smaller argument budget than CreateProcess. Keep
    # the actual operation in the protected state directory, and verify its
    # bytes before invoking it; no command body is placed in launch arguments.
    script_bytes = inner.encode("utf-8-sig")
    with script_path.open("xb") as stream:
        stream.write(script_bytes)
    bootstrap = (
        "$ErrorActionPreference='Stop'; $path=" + quote(script_path) + "; "
        "$hash=(Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash; "
        "if($hash -ne '" + hashlib.sha256(script_bytes).hexdigest() + "'){throw 'Administrator operation changed'}; "
        "& ([ScriptBlock]::Create([IO.File]::ReadAllText($path))); "
        "if(!$?){exit 1}; exit 0"
    )
    encoded = base64.b64encode(bootstrap.encode("utf-16-le")).decode("ascii")
    keep_result = False
    deadline = time.monotonic() + timeout
    try:
        environment = {key.upper(): value for key, value in os.environ.items()}
        system_root = Path(environment.get("SYSTEMROOT", r"C:\Windows"))
        launcher = subprocess.run([
            sys.executable, "-B", str(Path(__file__).with_name("windows_elevation.py")),
            str(system_root / "System32/WindowsPowerShell/v1.0/powershell.exe"),
            "-NoProfile -NonInteractive -EncodedCommand " + encoded, str(result_path),
        ], timeout=timeout, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        code = launcher.returncode
        # Start-Process -Wait also waits for descendant processes. The signed
        # operation's own receipt is the completion boundary, not that tree.
        while not result_path.is_file() and time.monotonic() < deadline:
            time.sleep(0.2)
        if not result_path.is_file():
            raise subprocess.TimeoutExpired("administrator receipt", timeout)
        result_text = result_path.read_text(encoding="utf-8-sig")
        result = json.loads(result_text)
        (directory / "last-admin-result.json").write_text(result_text, encoding="utf-8")
        phase = "succeeded" if result.get("ok") and not code else "command-failed"
        native = result.get("authorizationError")
        if "authorizationError" in result:
            phase = "authorization-canceled" if native == 1223 else "launch-failed"
        elif not started_path.exists():
            phase = "receipt-invalid"
        authorization_receipt.save(directory, receipt, phase, native if native is not None else code)
        if phase == "succeeded":
            return True, ""
        return False, (result.get("message") or authorization_receipt.failure(directory, "Windows"))[:300]
    except subprocess.TimeoutExpired:
        keep_result = True
        authorization_receipt.save(directory, receipt, "command-timeout" if started_path.exists() else "authorization-timeout")
        return False, authorization_receipt.failure(directory, "Windows")
    except (OSError, ValueError):
        authorization_receipt.save(directory, receipt, "receipt-invalid")
        return False, authorization_receipt.failure(directory, "Windows")
    finally:
        if not keep_result:
            result_path.unlink(missing_ok=True)
            started_path.unlink(missing_ok=True)
            script_path.unlink(missing_ok=True)


def install(directory):
    if installed():
        return {"ok": True, "changed": False, "message": "WireGuard 已安装"}
    secure_directory(directory)
    installer = directory / "wireguard-installer.exe"
    url = "https://download.wireguard.com/windows-client/wireguard-installer.exe"
    with urllib.request.urlopen(url, timeout=45) as response:
        data = response.read((2 << 20) + 1)
    if len(data) > 2 << 20 or not data.startswith(b"MZ"):
        return {"ok": False, "changed": False, "message": "WireGuard 官方安装包格式或大小校验失败"}
    installer.write_bytes(data)
    verification = (
        "$sig=Get-AuthenticodeSignature -LiteralPath " + quote(installer) +
        "; if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'CN=WireGuard LLC(?:,|$)')"
        "{throw 'Official WireGuard signature verification failed'}"
    )
    code, _, _ = powershell("$ErrorActionPreference='Stop'; " + verification, timeout=20)
    if code:
        return {"ok": False, "changed": False, "message": "WireGuard LLC 数字签名验证失败，已停止安装"}
    ok, message = elevated(
        verification + "; $p=Start-Process -FilePath " + quote(installer) +
        " -WindowStyle Hidden -Wait -PassThru; if($p.ExitCode -ne 0){throw ('WireGuard installer exit '+$p.ExitCode)}",
        directory, timeout=480)
    if not ok:
        return {"ok": False, "changed": False, "message": message}
    for _ in range(20):
        if installed():
            return {"ok": True, "changed": True, "message": "WireGuard 官方客户端已通过插件安装并验证"}
        time.sleep(0.5)
    return {"ok": False, "changed": False, "message": "安装程序已结束，但尚未检测到 WireGuard 可执行文件"}


def interface_up(name):
    code, out, _ = powershell(
        "Get-Service -Name " + quote("WireGuardTunnel$" + name) +
        " -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Status", timeout=5)
    return not code and out == "Running"


DIAGNOSTIC_FIELDS = ("public-key", "peers", "listen-port", "endpoints", "latest-handshakes", "transfer", "allowed-ips")


class DiagnosticsError(RuntimeError):
    """An authorization/read failure is different from a missing handshake."""


def diagnostics_script(name, directory, peer_key="", wait_seconds=0):
    receipt = directory / "diagnostics.json"
    script = ""
    if peer_key and wait_seconds:
        script += (
            "$handshakeDeadline=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+" + str(wait_seconds) + "; "
            "do {$recent=$false; $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); "
            "$handshakes=& " + quote(executable("wg.exe")) + " show " + quote(name) + " latest-handshakes; "
            "if($LASTEXITCODE -ne 0){throw 'WireGuard public telemetry query failed'}; "
            r"foreach($line in $handshakes){$parts=$line -split '\s+'; "
            "if($parts.Count -eq 2 -and $parts[0] -eq " + quote(peer_key) + ") {"
            "$stamp=0L; if([long]::TryParse($parts[1],[ref]$stamp) -and "
            "$stamp -gt 0 -and $stamp -le $now -and ($now-$stamp) -le 180){$recent=$true}}}; "
            "if($recent -or $now -ge $handshakeDeadline){break}; Start-Sleep -Milliseconds 250} while($true); "
        )
    script += "$fields=@{}; "
    for field in DIAGNOSTIC_FIELDS:
        script += (
            "$value=& " + quote(executable("wg.exe")) + " show " + quote(name) + " " + field + "; "
            "if($LASTEXITCODE -ne 0){throw 'WireGuard public telemetry query failed'}; "
            "$fields[" + quote(field) + "]=($value -join \"\x60n\"); "
        )
    return script + (
        "@{at=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();interface=" + quote(name) + ";fields=$fields} | "
        "ConvertTo-Json -Depth 4 -Compress | Set-Content -Encoding UTF8 -LiteralPath " + quote(receipt)
    )


def diagnostics(name, directory, authorize=False):
    if authorize:
        try:
            ok, _ = elevated(diagnostics_script(name, directory), directory, timeout=180, operation="verify-handshake")
        except subprocess.TimeoutExpired:
            raise DiagnosticsError("Windows 管理员授权等待超时，尚未读取握手信息；请处理 UAC 后重新验证") from None
        except OSError:
            raise DiagnosticsError("Windows 握手诊断无法启动；请检查 WireGuard 工具和插件状态目录权限") from None
        if not ok:
            raise DiagnosticsError(authorization_receipt.failure(directory, "Windows"))
    try:
        data = json.loads((directory / "diagnostics.json").read_text(encoding="utf-8-sig"))
        if data.get("interface") == name and 0 <= time.time() - data["at"] <= 180:
            return {key: value for key, value in data.get("fields", {}).items() if key in DIAGNOSTIC_FIELDS}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    if authorize:
        raise DiagnosticsError("Windows 握手信息未写入有效记录；请重新验证")
    return {}


def latest_handshakes(name, directory, authorize=False):
    if authorize:
        return diagnostics(name, directory, True).get("latest-handshakes", "")
    try:
        result = subprocess.run([executable("wg.exe"), "show", name, "latest-handshakes"],
                                capture_output=True, text=True, timeout=5,
                                creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return diagnostics(name, directory).get("latest-handshakes", "")
    if not result.returncode:
        return result.stdout
    return diagnostics(name, directory).get("latest-handshakes", "")


def listen_port_error(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip().lower() == "listenport":
            port = int(value.strip())
            for family, host in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
                try:
                    with socket.socket(family, socket.SOCK_DGRAM) as probe:
                        if family == socket.AF_INET6:
                            probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                        probe.bind((host, port))
                except OSError as exc:
                    if exc.winerror in (10047, 10049):
                        continue
                    return f"WireGuard UDP 端口 {port} 无法绑定：端口已被占用或被 Windows 保留，请在插件配置中更换 listenPort"
    return ""


def tunnel(action, name, path, directory):
    service = quote("WireGuardTunnel$" + name)
    was_running = interface_up(name)
    if action == "enable":
        if not was_running:
            error = listen_port_error(path)
            if error:
                return {"ok": False, "changed": False, "message": error}
        arguments = "/installtunnelservice " + '"' + str(path) + '"'
        script = (
            "$svc=Get-Service -Name " + service + " -ErrorAction SilentlyContinue; "
            "if($null -eq $svc){$p=Start-Process -FilePath " + quote(executable("wireguard.exe")) +
            " -ArgumentList " + quote(arguments) + " -WindowStyle Hidden -Wait -PassThru; "
            "if($p.ExitCode -ne 0){throw ('WireGuard tunnel exit '+$p.ExitCode)}} "
            "elseif($svc.Status -eq 'Running'){Restart-Service -Name " + service + " -ErrorAction Stop} "
            "else{Start-Service -Name " + service + " -ErrorAction Stop}; "
            "$svc=Get-Service -Name " + service + "; "
            "$svc.WaitForStatus('Running',[TimeSpan]::FromSeconds(15)); Start-Sleep -Seconds 2; "
            "$svc.Refresh(); if($svc.Status -ne 'Running'){throw 'WireGuard tunnel stopped during startup'}"
        )
        fields = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
        fields = {key.strip().lower(): value.strip() for key, value in fields.items()}
        peer = fields.get("endpoint", "").rsplit(":", 1)[0].strip("[]")
        port = fields.get("listenport", "")
        try:
            peer = str(ipaddress.ip_address(peer))
        except ValueError:
            peer = ""
        if peer and port.isdigit():
            # WireGuard authenticates the configured public key and supports endpoint
            # roaming. IPv6 privacy addresses can differ from Endpoint; pinning
            # the inbound source to that address silently drops valid handshakes.
            # Limit the rule to this tunnel's UDP listen port, never other ports.
            rule = quote("AIH-WireGuard-" + name)
            script += (
                "; $rule=Get-NetFirewallRule -Name " + rule + " -ErrorAction SilentlyContinue; "
                "if($rule){$rule | Remove-NetFirewallRule}; "
                "New-NetFirewallRule -Name " + rule + " -DisplayName " + rule +
                " -Direction Inbound -Action Allow -Protocol UDP -LocalPort " + port +
                " -Profile Any | Out-Null"
            )
            family = "IPv6" if ":" in peer else "IPv4"
            default = "::/0" if family == "IPv6" else "0.0.0.0/0"
            prefix = peer + ("/128" if family == "IPv6" else "/32")
            route = (
                "$physical=@(Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -ExpandProperty ifIndex); "
                "$gateway=Get-NetRoute -AddressFamily " + family + " -DestinationPrefix " + quote(default) +
                " | Where-Object {$physical -contains $_.InterfaceIndex} | Sort-Object RouteMetric | Select-Object -First 1; "
                "if($null -eq $gateway){throw 'WireGuard has no active physical default route'}; "
                "$existing=Get-NetRoute -DestinationPrefix " + quote(prefix) +
                " -InterfaceIndex $gateway.InterfaceIndex -ErrorAction SilentlyContinue; "
                "if(!$existing){$owned=New-NetRoute -DestinationPrefix " + quote(prefix) +
                " -InterfaceIndex $gateway.InterfaceIndex -NextHop $gateway.NextHop -PolicyStore ActiveStore -RouteMetric 1; "
                "$owned | Select-Object DestinationPrefix,InterfaceIndex,NextHop | ConvertTo-Json -Compress | "
                "Set-Content -Encoding UTF8 -LiteralPath " + quote(directory / "endpoint-route.json") + "}; "
            )
            script = route + script
    else:
        arguments = "/uninstalltunnelservice " + name
        script = (
            "$p=Start-Process -FilePath " + quote(executable("wireguard.exe")) +
            " -ArgumentList " + quote(arguments) +
            " -WindowStyle Hidden -Wait -PassThru; if($p.ExitCode -ne 0){throw ('WireGuard tunnel exit '+$p.ExitCode)}; "
            "if(Get-Service -Name " + service + " -ErrorAction SilentlyContinue){throw 'WireGuard tunnel service still exists'}"
        )
        script += "; Get-NetFirewallRule -Name " + quote("AIH-WireGuard-" + name) + " -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
        route_path = quote(directory / "endpoint-route.json")
        script += (
            "; if(Test-Path -LiteralPath " + route_path + "){$owned=Get-Content -LiteralPath " + route_path +
            " | ConvertFrom-Json; Get-NetRoute -DestinationPrefix $owned.DestinationPrefix -InterfaceIndex $owned.InterfaceIndex "
            "-NextHop $owned.NextHop -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false; Remove-Item -LiteralPath " + route_path + "}"
        )
    if action == "enable":
        script += "; if((Test-Path -LiteralPath " + quote(directory / "private-routing-before.json") + ") -or (Test-Path -LiteralPath " + quote(directory / "private-routing-source-before.json") + ")){" + private_routing_script(name, directory, True) + "}; " + diagnostics_script(name, directory, fields.get("publickey", ""), 12)
    elif was_running and any((directory / p).exists() for p in ("private-routing-before.json", "private-routing-source-before.json")):
        script = private_routing_script(name, directory, False) + "; " + script
    ok, message = elevated(script, directory)
    running = interface_up(name)
    if ok and ((action == "enable" and not running) or (action == "disable" and running)):
        ok, message = False, "WireGuard 服务实际状态与请求不一致，请检查隧道启动日志"
    return {"ok": ok, "changed": was_running != running, "message": message or ("WireGuard 服务已运行；对端握手仍需验证" if action == "enable" else "WireGuard 已停用")}


def private_routing_script(name, directory, enable, local_address=""):
    """Bind recovery to adapter GUID; Windows may renumber the same adapter."""
    previous = quote(directory / "private-routing-before.json")
    script = (
        "$interface=@(Get-NetIPInterface -InterfaceAlias " + quote(name) +
        " -AddressFamily IPv4 -ErrorAction Stop); "
        "if($interface.Count -ne 1){throw 'Expected one WireGuard IPv4 interface'}; "
        "$interface=$interface[0]; "
        "$adapter=Get-NetAdapter -InterfaceIndex $interface.InterfaceIndex -IncludeHidden -ErrorAction Stop; "
        "$before=$null; if(Test-Path -LiteralPath " + previous + "){"
        "$before=Get-Content -LiteralPath " + previous + " -Raw | ConvertFrom-Json; "
        "if($before.interfaceAlias -ne $interface.InterfaceAlias -or "
        "$before.interfaceGuid -ne [string]$adapter.InterfaceGuid -or "
        "$before.weakHostSend -notin @('Enabled','Disabled') -or "
        "$before.weakHostReceive -notin @('Enabled','Disabled'))"
        "{throw 'WireGuard interface changed or routing record invalid; retain original record'}}; "
    )
    if enable:
        script += (
            "if($null -eq $before){"
            "@{interfaceAlias=$interface.InterfaceAlias;interfaceIndex=$interface.InterfaceIndex;"
            "interfaceGuid=[string]$adapter.InterfaceGuid;"
            "weakHostSend=[string]$interface.WeakHostSend;weakHostReceive=[string]$interface.WeakHostReceive} | "
            "ConvertTo-Json -Compress | Set-Content -Encoding UTF8 -LiteralPath " + previous + "}; "
            "Set-NetIPInterface -InterfaceIndex $interface.InterfaceIndex -AddressFamily IPv4 "
            "-WeakHostSend Enabled -WeakHostReceive Enabled -ErrorAction Stop; "
            "$verified=Get-NetIPInterface -InterfaceIndex $interface.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop; "
            "if($verified.WeakHostSend -ne 'Enabled' -or $verified.WeakHostReceive -ne 'Enabled')"
            "{throw 'WireGuard private routing verification failed'}"
        )
    else:
        script += (
            "if($null -ne $before){"
            "Set-NetIPInterface -InterfaceIndex $interface.InterfaceIndex -AddressFamily IPv4 "
            "-WeakHostSend $before.weakHostSend -WeakHostReceive $before.weakHostReceive -ErrorAction Stop; "
            "$verified=Get-NetIPInterface -InterfaceIndex $interface.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop; "
            "if([string]$verified.WeakHostSend -ne $before.weakHostSend -or "
            "[string]$verified.WeakHostReceive -ne $before.weakHostReceive)"
            "{throw 'WireGuard private routing restore verification failed'}; "
            "Remove-Item -LiteralPath " + previous + " -ErrorAction Stop}"
        )
    return script + "; " + private_source_routing_script(name, directory, enable, local_address)


def private_source_routing_script(name, directory, enable, local_address=""):
    """Opt in only the physical owner of an explicit private IPv4 address."""
    previous = quote(directory / "private-routing-source-before.json")
    script = (
        "$sourceBefore=$null; if(Test-Path -LiteralPath " + previous + "){"
        "$sourceBefore=Get-Content -LiteralPath " + previous + " -Raw | ConvertFrom-Json}; "
        "$sourceAddress=" + quote(local_address) + "; "
        "if($sourceBefore){"
        "if($sourceAddress -and $sourceAddress -ne $sourceBefore.address)"
        "{throw 'Restore the previous private source address before choosing another'}; "
        "$sourceAddress=[string]$sourceBefore.address}; "
        "if($sourceAddress){"
        "$sourceIPs=@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $sourceAddress -ErrorAction Stop); "
        "if($sourceIPs.Count -ne 1){throw 'Expected one owner of the explicit private address'}; "
        "$sourceIP=$sourceIPs[0]; "
        "$sourceNIC=@(Get-NetAdapter -Physical | Where-Object InterfaceIndex -eq $sourceIP.InterfaceIndex); "
        "if($sourceNIC.Count -ne 1 -or $sourceNIC[0].Status -ne 'Up' -or "
        "$sourceNIC[0].Name -eq " + quote(name) + ")"
        "{throw 'Private source address must belong to one active physical adapter'}; "
        "$sourceNIC=$sourceNIC[0]; "
        "$sourceIF=Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $sourceIP.InterfaceIndex -ErrorAction Stop; "
        "if($sourceBefore -and ($sourceBefore.interfaceAlias -ne $sourceIF.InterfaceAlias -or "
        "$sourceBefore.interfaceGuid -ne [string]$sourceNIC.InterfaceGuid -or "
        "$sourceBefore.weakHostSend -notin @('Enabled','Disabled')))"
        "{throw 'Private source adapter changed; retain recovery record'}; "
    )
    if enable:
        script += (
            "if(!$sourceBefore){@{address=$sourceAddress;interfaceAlias=$sourceIF.InterfaceAlias;"
            "interfaceIndex=$sourceIF.InterfaceIndex;interfaceGuid=[string]$sourceNIC.InterfaceGuid;"
            "weakHostSend=[string]$sourceIF.WeakHostSend} | ConvertTo-Json -Compress | "
            "Set-Content -Encoding UTF8 -LiteralPath " + previous + "}; "
            "Set-NetIPInterface -InterfaceIndex $sourceIF.InterfaceIndex -AddressFamily IPv4 "
            "-WeakHostSend Enabled -ErrorAction Stop; "
            "$sourceVerified=Get-NetIPInterface -InterfaceIndex $sourceIF.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop; "
            "if($sourceVerified.WeakHostSend -ne 'Enabled'){throw 'Private source return route verification failed'}"
        )
    else:
        script += (
            "if($sourceBefore){"
            "Set-NetIPInterface -InterfaceIndex $sourceIF.InterfaceIndex -AddressFamily IPv4 "
            "-WeakHostSend $sourceBefore.weakHostSend -ErrorAction Stop; "
            "$sourceVerified=Get-NetIPInterface -InterfaceIndex $sourceIF.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop; "
            "if([string]$sourceVerified.WeakHostSend -ne $sourceBefore.weakHostSend)"
            "{throw 'Private source return route restore failed'}; "
            "Remove-Item -LiteralPath " + previous + " -ErrorAction Stop}"
        )
    return script + "}"


def routed_services(name, directory, enable, local_address=""):
    """Apply or restore this tunnel and an explicitly selected source owner."""
    if local_address:
        try:
            address = ipaddress.ip_address(local_address)
            if not isinstance(address, ipaddress.IPv4Address) or not address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified:
                raise ValueError("Expected private IPv4 address")
        except ValueError:
            return {"ok": False, "changed": False, "message": "localAddress 必须是本机物理网卡的私有 IPv4 地址"}
    if not interface_up(name):
        return {"ok": False, "changed": False, "message": "WireGuard 隧道未运行，请先启用隧道"}
    script = private_routing_script(name, directory, enable, local_address)
    if enable:
        script += "; " + diagnostics_script(name, directory)
    ok, message = elevated(script, directory)
    return {"ok": ok, "changed": ok,
            "message": message or ("WireGuard 私网路由已启用；指定源地址所属网卡的回程已处理，原值已保存" if enable else "WireGuard 隧道及指定源地址网卡的私网收发已恢复原值")}
