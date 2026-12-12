"""Launch a single explicit UAC request from the interactive desktop."""
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import sys


class ShellExecuteInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD), ("hIcon", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


def launch(executable, parameters, result_path):
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    user = ctypes.WinDLL("user32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(ShellExecuteInfo)]
    shell.ShellExecuteExW.restype = wintypes.BOOL
    user.GetForegroundWindow.restype = wintypes.HWND
    user.GetShellWindow.restype = wintypes.HWND
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    request = ShellExecuteInfo()
    request.cbSize = ctypes.sizeof(request)
    # NOASYNC keeps this helper alive for the user's decision. It is bounded
    # by the caller; NO_UI suppresses shell errors, never the UAC consent UI.
    request.fMask = 0x40 | 0x100 | 0x400
    request.hwnd = user.GetForegroundWindow() or user.GetShellWindow()
    request.lpVerb = "runas"
    request.lpFile = executable
    request.lpParameters = parameters
    request.lpDirectory = str(Path.home())
    request.nShow = 0
    try:
        if not shell.ShellExecuteExW(ctypes.byref(request)):
            error = ctypes.get_last_error()
            Path(result_path).write_text(json.dumps({
                "ok": False, "authorizationError": error,
                "message": ctypes.FormatError(error).strip(),
            }), encoding="utf-8")
            return 1
        return 0
    finally:
        if request.hProcess:
            kernel.CloseHandle(request.hProcess)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(2)
    raise SystemExit(launch(*sys.argv[1:]))
