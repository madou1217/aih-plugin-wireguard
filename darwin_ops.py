"""Run WireGuard lifecycle through the standard macOS authorization dialog."""
import os
from pathlib import Path
import json
import plistlib
import shlex
import subprocess
import tempfile
import time
import uuid


def authorized(command, directory, timeout=180):
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    label = "cn.aih.wireguard.authorization." + uuid.uuid4().hex
    files = {}
    for kind in ["output", "status", "error", "plist"]:
        descriptor, name = tempfile.mkstemp(prefix="wg-" + kind + "-", suffix=".plist" if kind == "plist" else ".log", dir=directory)
        os.close(descriptor)
        files[kind] = Path(name)
    command = "{ " + command + "; } >" + shlex.quote(str(files["output"])) + " 2>&1"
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
            return process.returncode, "", process.stderr
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status = files["status"].read_text().strip()
            if status:
                return int(status), files["output"].read_text(errors="replace"), files["error"].read_text(errors="replace")
            time.sleep(0.2)
        return 1, "", "macOS 管理员授权未完成或已超时"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", "macOS 管理员授权未完成：" + str(exc)
    finally:
        subprocess.run(["/bin/launchctl", "bootout", target + "/" + label], capture_output=True, timeout=10)
        for path in files.values():
            path.unlink(missing_ok=True)


def tunnel(action, quick, path, directory):
    command = "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin "
    command += shlex.join([quick, action, str(path)])
    if action == "up":
        mapping = "/var/run/wireguard/" + path.stem + ".name"
        command += " && /bin/chmod 644 " + shlex.quote(mapping)
    return authorized(command, directory)


def latest_handshakes(name, directory, authorize=False):
    receipt = directory / "handshakes.json"
    if authorize:
        code, output, _ = authorized(shlex.join(["/opt/homebrew/bin/wg", "show", name, "latest-handshakes"]), directory)
        if code:
            return ""
        receipt.write_text(json.dumps({"at": time.time(), "interface": name, "value": output}))
        os.chmod(receipt, 0o600)
    try:
        data = json.loads(receipt.read_text())
        if data.get("interface") == name and 0 <= time.time() - data["at"] <= 180:
            return data["value"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return ""
