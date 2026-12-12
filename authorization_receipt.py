"""Record authorization phases without commands, credentials, or raw output."""
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time
import uuid


PHASE_LABELS = {
    "authorization-requested": "等待系统授权或命令回执",
    "authorization-canceled": "系统授权已取消，尚未执行命令",
    "authorization-timeout": "系统授权等待超时，执行状态待核对",
    "command-timeout": "系统授权后命令超时",
    "command-failed": "系统授权后命令执行失败",
    "launch-failed": "系统授权任务未能启动",
    "receipt-invalid": "系统任务已结束，但未返回有效回执",
    "succeeded": "系统授权与命令执行完成",
}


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
        "authorization-timeout": "系统授权等待超时，执行状态待核对",
        "command-timeout": "系统授权后读取命令超时",
        "command-failed": "系统授权已完成，但公开握手信息读取失败",
        "launch-failed": "系统授权任务未能启动",
        "receipt-invalid": "系统任务已结束，但未返回有效回执",
    }
    detail = labels.get(receipt.get("phase"), "系统授权未完成，尚未验证握手")
    code = receipt.get("exitCode")
    suffix = "；系统代码 " + str(code) if code is not None else ""
    return platform_name + " " + detail + suffix + "（请求 " + str(receipt.get("requestId", ""))[:8] + "）"


def view(directory):
    path = directory / "authorization.json"
    try:
        if path.stat().st_size > 4096:
            raise ValueError("oversized authorization receipt")
        receipt = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(receipt, dict) or receipt.get("schemaVersion") != 1:
            raise ValueError("invalid authorization receipt")
        request_id = receipt.get("requestId", "")
        if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
            raise ValueError("invalid request id")
        operation = receipt.get("operation")
        phase = receipt.get("phase")
        if operation not in ("administrator-command", "verify-handshake") or phase not in PHASE_LABELS:
            raise ValueError("invalid authorization phase")
        times = [receipt.get(key) for key in ("requestedAt", "updatedAt")]
        if any(type(value) not in (int, float) or not math.isfinite(value) or value <= 0 for value in times):
            raise ValueError("invalid authorization timestamp")
        # The UAC launcher can outlive its caller. Reconcile only this exact
        # request's protected result, without displaying commands or raw output.
        if phase in ("authorization-timeout", "command-timeout", "receipt-invalid"):
            result_path = directory / ("admin-result-" + request_id + ".json")
            try:
                if result_path.stat().st_size > 8192:
                    raise ValueError("oversized administrator result")
                result = json.loads(result_path.read_text(encoding="utf-8-sig"))
                if type(result.get("ok")) is bool and "authorizationError" not in result:
                    phase = "succeeded" if result["ok"] else "command-failed"
                    receipt["completedAfterWait"] = True
                    save(directory, receipt, phase, 0 if result["ok"] else 1)
                    times[1] = receipt["updatedAt"]
            except (OSError, ValueError, AttributeError):
                pass
        output = ["请求编号: " + request_id,
                  "操作: " + ("握手诊断" if operation == "verify-handshake" else "管理员命令"),
                  "阶段: " + PHASE_LABELS[phase]]
        for label, value in zip(("请求时间", "更新时间"), times):
            output.append(label + ": " + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(value)))
        code = receipt.get("exitCode")
        if receipt.get("completedAfterWait") is True:
            output.append("执行回执在等待超时后到达，现已核对")
        if type(code) is int and -(2**31) <= code < 2**32:
            output.append("系统退出码: " + str(code))
        return {"ok": True, "changed": False,
                "message": "已读取最近一次授权回执；当前握手以连通性证据为准", "output": output}
    except FileNotFoundError:
        return {"ok": True, "changed": False,
                "message": "尚无授权回执；查看记录不会发起新的系统授权", "output": []}
    except (OSError, ValueError, TypeError, OverflowError):
        return {"ok": False, "changed": False, "message": "授权回执无效或无法读取；未发起系统授权", "output": []}
