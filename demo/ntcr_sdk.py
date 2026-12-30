import ctypes
import json
import os
import pathlib

_RT = None
_K32 = None
_LAST_RC = 0


def _win32_env(name: str) -> str:
    global _K32
    if _K32 is None:
        _K32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _K32.GetEnvironmentVariableW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        _K32.GetEnvironmentVariableW.restype = ctypes.c_uint32
    buf = ctypes.create_unicode_buffer(4096)
    got = int(_K32.GetEnvironmentVariableW(name, buf, 4096))
    if got > 0 and got < 4096:
        return buf.value
    return os.environ.get(name, "")


def _runtime():
    global _RT
    if _RT is None:
        _RT = ctypes.WinDLL("ntcr_runtime.dll")
        _RT.ntcr_action_boundary.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        _RT.ntcr_action_boundary.restype = ctypes.c_uint32
        _RT.ntcr_cuda_seal_immutable.argtypes = [ctypes.c_uint64]
        _RT.ntcr_cuda_seal_immutable.restype = ctypes.c_int32
    return _RT


def is_supervised() -> bool:
    return bool(_win32_env("NTCR_GUARD_PIPE"))


def branch_id() -> str:
    return _win32_env("WINCR_BRANCH_ID") or _win32_env("NTCR_BRANCH_ID")


def fork_index() -> int:
    raw = _win32_env("WINCR_FORK_INDEX") or _win32_env("NTCR_FORK_INDEX")
    return int(raw) if raw.isdigit() else -1


def workspace_root() -> str:
    return _win32_env("NTCR_WORKSPACE_ROOT")


def checkpoint(name: str) -> int:
    global _LAST_RC
    raw = name.encode("utf-8")
    _LAST_RC = int(_runtime().ntcr_action_boundary(raw, len(raw)))
    return _LAST_RC


def seal_cuda_immutable(dptr: int) -> bool:
    return int(_runtime().ntcr_cuda_seal_immutable(ctypes.c_uint64(dptr))) == 0


def violations() -> list:
    p = _win32_env("NTCR_INBOX_PATH")
    if not p or not pathlib.Path(p).exists():
        return []
    lines = pathlib.Path(p).read_text(encoding="utf-8").splitlines()
    return [json.loads(x) for x in lines if x.strip()]


def rewound() -> bool:
    return _LAST_RC > 0
