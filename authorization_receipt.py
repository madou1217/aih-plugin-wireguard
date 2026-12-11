"""Record authorization phases without commands, credentials, or raw output."""
import json
import os
from pathlib import Path
import tempfile
import time
import uuid


def begin(directory, operation):
    receipt = {"schemaVersion": 1, "requestId": uuid.uuid4().hex,
               "operation": operation, "phase": "authorization-requested",
               "requestedAt": time.time(), "updatedAt": time.time()}
    save(directory, receipt)
    return receipt


def save(directory, receipt, phase=None, code=None):
    if phase is not None:
        receipt.update(phase=phase, updatedAt=time.time())
    if code is not None:
        receipt["exitCode"] = int(code)
    descriptor, name = tempfile.mkstemp(prefix=".authorization-", dir=directory)
    path = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(receipt, stream)
        os.chmod(path, 0o600)
        path.replace(directory / "authorization.json")
    finally:
        path.unlink(missing_ok=True)


def failure(directory, platform_name):
    try:
        receipt = json.loads((directory / "authorization.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return platform_name + " 无法读取本次授权回执，尚未验证握手"
    labels = {
        "authorization-canceled": "系统授权已取消，尚未执行读取命令",
        "authorization-timeout": "系统授权等待超时，尚未执行读取命令",
        "command-timeout": "系统授权后读取命令超时",
        "command-failed": "系统授权已完成，但公开握手信息读取失败",
        "launch-failed": "系统授权任务未能启动",
        "receipt-invalid": "系统任务已结束，但未返回有效回执",
    }
    detail = labels.get(receipt.get("phase"), "系统授权未完成，尚未验证握手")
    code = receipt.get("exitCode")
    suffix = "；系统代码 " + str(code) if code is not None else ""
    return platform_name + " " + detail + suffix + "（请求 " + str(receipt.get("requestId", ""))[:8] + "）"
