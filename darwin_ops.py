"""Run WireGuard lifecycle through the standard macOS authorization dialog."""
import os
from pathlib import Path
import json
import plistlib
import shlex
import subprocess
import tempfile
import time
import authorization_receipt


def authorized(command, directory, timeout=180, operation="administrator-command"):
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    receipt = authorization_receipt.begin(directory, operation)
    label = "cn.aih.wireguard.authorization." + receipt["requestId"]
    files = {}
    for kind in ["output", "status", "error", "plist", "started"]:
        descriptor, name = tempfile.mkstemp(prefix="wg-" + kind + "-", suffix=".plist" if kind == "plist" else ".log", dir=directory)
        os.close(descriptor)
        files[kind] = Path(name)
    command = "{ printf started >" + shlex.quote(str(files["started"])) + "; " + command + "; } >" + shlex.quote(str(files["output"])) + " 2>&1"
    status_command = "printf '%s' "
    status_target = " >" + shlex.quote(str(files["status"]))
    script = (
        "try\n do shell script " + json.dumps(command, ensure_ascii=False) + " with administrator privileges\n"
        " do shell script " + json.dumps(status_command + "0" + status_target) + "\n"
        "on error errorMessage number errorNumber\n"
        " do shell script " + json.dumps(status_command) + " & (quoted form of (errorNumber as text)) & " + json.dumps(status_target) + "\n"
        " error errorMessage number errorNumber\nend try"
    )
    target = "gui/" + str(os.getuid())
    files["plist"].write_bytes(plistlib.dumps({
        "Label": label, "ProgramArguments": ["/usr/bin/osascript", "-e", script],
        "RunAtLoad": True, "LimitLoadToSessionType": "Aqua",
        "AbandonProcessGroup": True,
        "StandardErrorPath": str(files["error"]),
    }))
    try:
        process = subprocess.run(
            ["/bin/launchctl", "bootstrap", target, str(files["plist"])],
            capture_output=True, text=True, timeout=10,
        )
        if process.returncode:
            authorization_receipt.save(directory, receipt, "launch-failed", process.returncode)
            return process.returncode, "", process.stderr
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status = files["status"].read_text().strip()
            if status:
                code = int(status)
                phase = "succeeded" if code == 0 else "command-failed"
                if code == -128:
                    phase = "authorization-canceled"
                elif not files["started"].stat().st_size:
                    phase = "launch-failed"
                    code = code or 1
                authorization_receipt.save(directory, receipt, phase, code)
                return code, files["output"].read_text(errors="replace"), files["error"].read_text(errors="replace")
            time.sleep(0.2)
        authorization_receipt.save(directory, receipt, "command-timeout" if files["started"].stat().st_size else "authorization-timeout")
        return 1, "", authorization_receipt.failure(directory, "macOS")
    except (OSError, subprocess.TimeoutExpired):
        authorization_receipt.save(directory, receipt, "launch-failed")
        return 1, "", authorization_receipt.failure(directory, "macOS")
    finally:
        subprocess.run(["/bin/launchctl", "bootout", target + "/" + label], capture_output=True, timeout=10)
        for path in files.values():
            path.unlink(missing_ok=True)


def tunnel(action, quick, path, directory):
    # wg-quick launched from a transient authorization job loses its userspace
    # interface when that job exits. A named system job owns the tunnel instead.
    label = "cn.aih.wireguard." + str(os.getuid()) + "." + path.stem
    system_plist = Path("/Library/LaunchDaemons") / (label + ".plist")
    root_dir = Path("/Library/Application Support/AIH/WireGuard") / str(os.getuid())
    root_config = root_dir / path.name
    mapping = Path("/var/run/wireguard") / (path.stem + ".name")
    environment = "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin "
    if action == "up":
        descriptor, name = tempfile.mkstemp(prefix="wg-service-", suffix=".plist", dir=directory)
        os.close(descriptor)
        staged = Path(name)
        staged.write_bytes(plistlib.dumps({
            "Label": label,
            "ProgramArguments": [quick, "up", str(root_config)],
            "EnvironmentVariables": {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"},
            "RunAtLoad": True,
            "AbandonProcessGroup": False,
            "StandardOutPath": str(root_dir / "service.log"),
            "StandardErrorPath": str(root_dir / "service.log"),
        }))
        # Root copies are immutable to a user process and contain no shell hooks.
        command = "/bin/launchctl bootout system/" + shlex.quote(label) + " >/dev/null 2>&1 || true; "
        command += "if [ -f " + shlex.quote(str(mapping)) + " ]; then "
        # The root-only configuration cannot be stat'ed by the plugin process.
        # Select the teardown path inside the already-authorized command.
        command += "if [ -f " + shlex.quote(str(root_config)) + " ]; then " + environment
        command += shlex.join([quick, "down", str(root_config)]) + " >/dev/null 2>&1 || true; else " + environment
        command += shlex.join([quick, "down", str(path)]) + " >/dev/null 2>&1 || true; fi; fi; "
        # bootout may leave the previous name file until its process exits.
        # A stale name is never evidence that this launch has a usable socket.
        command += shlex.join(["/bin/rm", "-f", str(mapping)]) + " && "
        command += "/usr/bin/install -d -m 700 -o root -g wheel " + shlex.quote(str(root_dir)) + " && "
        command += shlex.join(["/usr/bin/install", "-m", "600", "-o", "root", "-g", "wheel", str(path), str(root_config)]) + " && "
        command += shlex.join(["/usr/bin/install", "-m", "644", "-o", "root", "-g", "wheel", str(staged), str(system_plist)]) + " && "
        command += shlex.join(["/bin/launchctl", "bootstrap", "system", str(system_plist)])
        command += "; code=$?; [ \"$code\" -eq 0 ] || exit \"$code\"; "
        command += "interface=''; deadline=$(($(/bin/date +%s) + 12)); while :; do "
        command += "candidate=$(/bin/cat " + shlex.quote(str(mapping)) + " 2>/dev/null) || candidate=''; "
        command += "case \"$candidate\" in utun*[!0-9]*|utun) ;; utun[0-9]*) "
        command += "if [ -S \"/var/run/wireguard/$candidate.sock\" ] && /opt/homebrew/bin/wg show \"$candidate\" peers >/dev/null 2>&1; then interface=$candidate; break; fi;; esac; "
        command += "[ \"$(/bin/date +%s)\" -ge \"$deadline\" ] && break; /bin/sleep 0.2; done; "
        command += "[ -n \"$interface\" ] || { printf '%s\\n' 'WireGuard interface did not become ready within 12 seconds'; exit 1; }; "
        command += "/bin/chmod 644 " + shlex.quote(str(mapping)) + " || exit $?; "
        # Read public telemetry while this lifecycle command is already authorized.
        # A running interface and a recent configured-peer handshake remain distinct.
        fields = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
        fields = {key.strip().lower(): value.strip() for key, value in fields.items()}
        command += "interface=$(/bin/cat " + shlex.quote(str(mapping)) + "); "
        command += "case \"$interface\" in utun*[!0-9]*|utun) exit 1;; utun[0-9]*) ;; *) exit 1;; esac; "
        command += diagnostics_command('"$interface"', fields.get("publickey", ""), 12)
        try:
            code, output, error = authorized(command, directory)
            if code == 0:
                try:
                    record_diagnostics(output, directory)
                except DiagnosticsError as exc:
                    return 1, output, str(exc)
            return code, output, (output.strip() or error) if code else error
        finally:
            staged.unlink(missing_ok=True)
    command = "/bin/launchctl bootout system/" + shlex.quote(label) + " >/dev/null 2>&1 || true; "
    command += "if [ -f " + shlex.quote(str(mapping)) + " ]; then " + environment
    command += shlex.join([quick, "down", str(root_config)]) + " || exit $?; fi; "
    command += shlex.join(["/bin/rm", "-f", str(system_plist), str(root_config)])
    return authorized(command, directory)


DIAGNOSTIC_FIELDS = ("public-key", "peers", "listen-port", "endpoints", "latest-handshakes", "transfer", "allowed-ips")


class DiagnosticsError(RuntimeError):
    """An authorization/read failure is different from a missing handshake."""


def diagnostics_command(interface_expression, peer_key="", wait_seconds=0):
    # interface_expression is either shlex.quote(name) or the validated mapping above.
    query = "/opt/homebrew/bin/wg show " + interface_expression
    command = ""
    if peer_key and wait_seconds:
        command += "deadline=$(($(/bin/date +%s) + " + str(wait_seconds) + ")); "
        command += "while :; do handshakes=$(" + query + " latest-handshakes) || exit $?; "
        command += "now=$(/bin/date +%s); "
        command += "if /usr/bin/printf '%s\\n' \"$handshakes\" | /usr/bin/awk -v peer=" + shlex.quote(peer_key)
        command += " -v now=\"$now\" " + shlex.quote(
            '$1 == peer && $2 > 0 && $2 <= now && now - $2 <= 180 {ok=1} END {exit !ok}')
        command += "; then break; fi; [ \"$now\" -ge \"$deadline\" ] && break; /bin/sleep 0.25; done; "
    command += "printf 'AIH_INTERFACE:%s\\n' " + interface_expression + "; "
    command += "printf 'AIH_DIAGNOSTICS_AT:%s\\n' \"$(/bin/date +%s)\"; "
    return command + "; ".join(
        "printf '%s\\n' " + shlex.quote("AIH_FIELD:" + field) + "; " +
        query + " " + shlex.quote(field) + " || exit $?"
        for field in DIAGNOSTIC_FIELDS
    )


def record_diagnostics(output, directory):
    fields = {}
    key, interface = "", ""
    observed = 0
    for line in output.splitlines():
        if line.startswith("AIH_INTERFACE:"):
            interface = line[len("AIH_INTERFACE:"):]
        elif line.startswith("AIH_DIAGNOSTICS_AT:"):
            try:
                observed = int(line[len("AIH_DIAGNOSTICS_AT:"):])
            except ValueError:
                observed = 0
        elif line.startswith("AIH_FIELD:"):
            key = line[len("AIH_FIELD:"):]
            fields[key] = ""
        elif key in DIAGNOSTIC_FIELDS:
            fields[key] += line + "\n"
    if (set(fields) != set(DIAGNOSTIC_FIELDS) or not interface.startswith("utun")
            or not interface[4:].isdigit() or not 0 <= time.time() - observed <= 180):
        raise DiagnosticsError("macOS 握手诊断返回不完整或已过期，未更新记录")
    try:
        receipt = directory / "diagnostics.json"
        receipt.write_text(json.dumps({"at": observed, "interface": interface, "fields": fields}))
        os.chmod(receipt, 0o600)
    except OSError:
        raise DiagnosticsError("macOS 无法保存公开握手信息；请检查插件状态目录权限") from None


def diagnostics(name, directory, authorize=False):
    receipt = directory / "diagnostics.json"
    if authorize:
        code, output, error = authorized(diagnostics_command(shlex.quote(name)), directory, operation="verify-handshake")
        if code:
            raise DiagnosticsError(authorization_receipt.failure(directory, "macOS"))
        record_diagnostics(output, directory)
    try:
        data = json.loads(receipt.read_text())
        if data.get("interface") == name and 0 <= time.time() - data["at"] <= 180:
            return {key: value for key, value in data.get("fields", {}).items() if key in DIAGNOSTIC_FIELDS}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {}


def latest_handshakes(name, directory, authorize=False):
    return diagnostics(name, directory, authorize).get("latest-handshakes", "")
