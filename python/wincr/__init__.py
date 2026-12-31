import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

PathLike = Union[str, os.PathLike]

_RT = None
_K32 = None
_LAST_GUARD_RC = 0

_CREATE_NO_WINDOW = 0x08000000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


@dataclass
class LaunchResult:
    pid: int
    exe_path: str
    command_line: str
    runtime_dll: str
    exit_code: Optional[int]
    raw: Dict[str, Any]


@dataclass
class CheckpointResult:
    image_path: str
    image_id: str
    pid: int
    restored: bool
    threads: int
    file_size: int
    raw: Dict[str, Any]


@dataclass
class RestoreResult:
    pid: int
    original_pid: int
    branch_id: str
    image_id: str
    image_path: str
    exit_code: Optional[int]
    raw: Dict[str, Any]


@dataclass
class BranchProcess:
    branch_id: str
    pid: int
    index: int
    overlay_dir: Optional[str]
    stdout_log: Optional[str]
    exit_code: Optional[int]
    raw: Dict[str, Any]


def _k32():
    global _K32
    if _K32 is None:
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.GetCurrentProcessId.argtypes = []
        k.GetCurrentProcessId.restype = wintypes.DWORD
        k.GetEnvironmentVariableW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        k.GetEnvironmentVariableW.restype = wintypes.DWORD
        k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        k.GetModuleHandleW.restype = wintypes.HMODULE
        k.CreateProcessW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.POINTER(_STARTUPINFOW),
            ctypes.POINTER(_PROCESS_INFORMATION),
        ]
        k.CreateProcessW.restype = wintypes.BOOL
        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.OpenProcess.restype = wintypes.HANDLE
        k.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k.GetExitCodeProcess.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL
        _K32 = k
    return _K32


def _live_pid() -> int:
    return int(_k32().GetCurrentProcessId())


def _win32_env(name: str) -> str:
    buf = ctypes.create_unicode_buffer(4096)
    got = int(_k32().GetEnvironmentVariableW(name, buf, 4096))
    if 0 < got < 4096:
        return buf.value
    return os.environ.get(name, "")


def _runtime():
    global _RT
    if _RT is None:
        hmod = _k32().GetModuleHandleW("ntcr_runtime.dll")
        if hmod:
            rt = ctypes.WinDLL("ntcr_runtime.dll")
        else:
            dll_cand = locate_binary().parent / "ntcr_runtime.dll"
            rt = ctypes.WinDLL(str(dll_cand) if dll_cand.is_file() else "ntcr_runtime.dll")
        rt.ntcr_action_boundary.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        rt.ntcr_action_boundary.restype = ctypes.c_uint32
        rt.ntcr_cuda_seal_immutable.argtypes = [ctypes.c_uint64]
        rt.ntcr_cuda_seal_immutable.restype = ctypes.c_int32
        _RT = rt
    return _RT


def locate_binary() -> pathlib.Path:
    env_bin = _win32_env("WINCR_BIN")
    if env_bin:
        p = pathlib.Path(env_bin)
        if p.is_dir():
            p = p / "wincr.exe"
        if p.is_file():
            return p.resolve()

    pkg_dir = pathlib.Path(__file__).resolve().parent
    bundled = pkg_dir / "bin" / "wincr.exe"
    if bundled.is_file():
        return bundled.resolve()

    repo_root = pkg_dir.parent.parent
    search_roots = [repo_root, pathlib.Path.cwd().resolve(), *pathlib.Path.cwd().resolve().parents]
    for root in search_roots:
        direct = root / "wincr.exe"
        if direct.is_file() and (root / "ntcr_runtime.dll").is_file():
            return direct.resolve()
        for prof in ("release", "debug"):
            for name in ("wincr.exe", "ntcr.exe"):
                cand = root / "target" / prof / name
                if cand.is_file():
                    return cand.resolve()

    found = shutil.which("wincr.exe") or shutil.which("wincr")
    if found:
        return pathlib.Path(found).resolve()

    raise FileNotFoundError(
        "wincr.exe not found; set WINCR_BIN, add a WinCR release directory to PATH, "
        "or build from source with cargo build --release --workspace"
    )


def _run_cli_json(args: Sequence[str], use_receipt: bool = True) -> Any:
    exe = locate_binary()
    if not use_receipt:
        proc = subprocess.run(
            [str(exe), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"wincr {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}"
            )
        return json.loads(proc.stdout)

    fd, rec_str = tempfile.mkstemp(prefix="wincr_rec_", suffix=".json")
    os.close(fd)
    rec_path = pathlib.Path(rec_str)
    try:
        rec_path.unlink(missing_ok=True)
        proc = subprocess.run(
            [str(exe), *args, "--receipt", str(rec_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"wincr {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}"
            )
        raw_text = rec_path.read_text(encoding="utf-8") if rec_path.is_file() else proc.stdout
        return json.loads(raw_text)
    finally:
        rec_path.unlink(missing_ok=True)


def _pid_is_running(pid: int) -> bool:
    h = _k32().OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        code = wintypes.DWORD(0)
        if not _k32().GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return int(code.value) == _STILL_ACTIVE
    finally:
        _k32().CloseHandle(h)


def _spawn_detached_no_handles(argv: Sequence[str]) -> int:
    cmdline_str = subprocess.list2cmdline([str(a) for a in argv])
    cmd_buf = ctypes.create_unicode_buffer(cmdline_str)
    si = _STARTUPINFOW()
    si.cb = ctypes.sizeof(_STARTUPINFOW)
    pi = _PROCESS_INFORMATION()
    ok = _k32().CreateProcessW(
        str(argv[0]),
        cmd_buf,
        None,
        None,
        False,
        _CREATE_NO_WINDOW,
        None,
        None,
        ctypes.byref(si),
        ctypes.byref(pi),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(err, f"CreateProcessW failed for {argv[0]}")
    child_pid = int(pi.dwProcessId)
    _k32().CloseHandle(pi.hThread)
    _k32().CloseHandle(pi.hProcess)
    return child_pid


def is_instrumented() -> bool:
    return bool(_k32().GetModuleHandleW("ntcr_runtime.dll"))


def is_supervised() -> bool:
    return bool(_win32_env("NTCR_GUARD_PIPE"))


def branch_id() -> str:
    return _win32_env("WINCR_BRANCH_ID") or _win32_env("NTCR_BRANCH_ID")


def fork_index() -> int:
    raw = _win32_env("WINCR_FORK_INDEX") or _win32_env("NTCR_FORK_INDEX")
    return int(raw) if raw.isdigit() else -1


def workspace_root() -> str:
    return _win32_env("NTCR_WORKSPACE_ROOT")


def guard_checkpoint(name: str) -> int:
    global _LAST_GUARD_RC
    raw = name.encode("utf-8")
    _LAST_GUARD_RC = int(_runtime().ntcr_action_boundary(raw, len(raw)))
    return _LAST_GUARD_RC


def seal_cuda_immutable(dptr: int) -> bool:
    return int(_runtime().ntcr_cuda_seal_immutable(ctypes.c_uint64(dptr))) == 0


def violations() -> List[Dict[str, Any]]:
    p = _win32_env("NTCR_INBOX_PATH")
    if not p or not pathlib.Path(p).exists():
        return []
    lines = pathlib.Path(p).read_text(encoding="utf-8").splitlines()
    return [json.loads(x) for x in lines if x.strip()]


def rewound() -> bool:
    return _LAST_GUARD_RC > 0


def launch(
    argv: Sequence[PathLike],
    *,
    cwd: Optional[PathLike] = None,
    env: Optional[Mapping[str, str]] = None,
    wait: bool = False,
    pid_file: Optional[PathLike] = None,
    stdout_log: Optional[PathLike] = None,
) -> LaunchResult:
    if not argv:
        raise ValueError("argv must not be empty")
    cmd: List[str] = ["launch"]
    if cwd is not None:
        cmd.extend(["--cwd", str(cwd)])
    if env:
        for k, v in env.items():
            cmd.extend(["--env", f"{k}={v}"])
    if wait:
        cmd.append("--wait")
    if pid_file is not None:
        cmd.extend(["--pid-file", str(pid_file)])
    if stdout_log is not None:
        cmd.extend(["--stdout-log", str(stdout_log)])
    cmd.append("--")
    cmd.extend(str(a) for a in argv)
    data = _run_cli_json(cmd)
    info = data["launch"]
    return LaunchResult(
        pid=int(info["pid"]),
        exe_path=str(info["exe_path"]),
        command_line=str(info["command_line"]),
        runtime_dll=str(info["runtime_dll"]),
        exit_code=data.get("exit_code"),
        raw=data,
    )


def checkpoint(
    out: PathLike,
    *,
    pid: Optional[int] = None,
    parent: Optional[PathLike] = None,
    kill: bool = False,
    timeout_s: float = 30.0,
) -> CheckpointResult:
    out_path = pathlib.Path(out)
    if out_path.suffix == "":
        out_path = out_path.with_suffix(".ckpt")
    out_path = out_path.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    cur_pid = _live_pid()
    target_pid = cur_pid if pid is None else int(pid)

    if target_pid != cur_pid:
        cmd = ["ckpt", "--pid", str(target_pid), "--out", str(out_path)]
        if parent is not None:
            cmd.extend(["--parent", str(pathlib.Path(parent).resolve())])
        if kill:
            cmd.append("--kill")
        data = _run_cli_json(cmd)
        fsize = int(
            data.get("file_size")
            or data.get("image_bytes")
            or (out_path.stat().st_size if out_path.is_file() else 0)
        )
        return CheckpointResult(
            image_path=str(out_path),
            image_id=str(data.get("image_id", "")),
            pid=target_pid,
            restored=False,
            threads=int(data.get("threads", 0)),
            file_size=fsize,
            raw=data,
        )

    exe = locate_binary()
    fd, rec_str = tempfile.mkstemp(prefix="wincr_self_", suffix=".json")
    os.close(fd)
    rec_path = pathlib.Path(rec_str)
    rec_path.unlink(missing_ok=True)

    helper_cmd = [str(exe), "ckpt", "--pid", str(cur_pid), "--out", str(out_path)]
    if parent is not None:
        helper_cmd.extend(["--parent", str(pathlib.Path(parent).resolve())])
    if kill:
        helper_cmd.append("--kill")
    helper_cmd.extend(["--receipt", str(rec_path)])

    helper_pid = _spawn_detached_no_handles(helper_cmd)
    t0 = time.monotonic()
    next_liveness_probe = 1.5
    while _live_pid() == cur_pid and not rec_path.is_file():
        time.sleep(0.01)
        if _live_pid() != cur_pid:
            break
        elapsed = time.monotonic() - t0
        if elapsed >= timeout_s:
            rec_path.unlink(missing_ok=True)
            raise TimeoutError(f"timed out self-checkpointing PID {cur_pid} to {out_path}")
        if elapsed >= next_liveness_probe:
            next_liveness_probe += 1.0
            if not rec_path.is_file() and not _pid_is_running(helper_pid):
                raise RuntimeError(f"self-checkpoint helper exited without writing {out_path}")

    now_pid = _live_pid()
    if now_pid != cur_pid:
        return CheckpointResult(
            image_path=str(out_path),
            image_id="",
            pid=now_pid,
            restored=True,
            threads=0,
            file_size=out_path.stat().st_size if out_path.is_file() else 0,
            raw={"restored_pid": now_pid, "original_pid": cur_pid},
        )

    try:
        data = json.loads(rec_path.read_text(encoding="utf-8"))
    finally:
        rec_path.unlink(missing_ok=True)

    fsize = int(
        data.get("file_size")
        or data.get("image_bytes")
        or (out_path.stat().st_size if out_path.is_file() else 0)
    )
    return CheckpointResult(
        image_path=str(out_path),
        image_id=str(data.get("image_id", "")),
        pid=cur_pid,
        restored=False,
        threads=int(data.get("threads", 0)),
        file_size=fsize,
        raw=data,
    )


def restore(
    image: PathLike,
    *,
    branch_name: str = "main",
    workspace: Optional[PathLike] = None,
    overlay: Optional[PathLike] = None,
    stdout_log: Optional[PathLike] = None,
    strict_fidelity: bool = False,
    virtualize_pid: bool = False,
    tcp_proxy_pipe: Optional[str] = None,
    tcp_escrow_pipe: Optional[str] = None,
    wait_ms: Optional[int] = None,
) -> RestoreResult:
    img_path = pathlib.Path(image)
    if img_path.suffix == "" and not img_path.is_file():
        img_path = img_path.with_suffix(".ckpt")
    cmd = ["restore", str(img_path), "--branch-id", branch_name]
    if workspace is not None:
        cmd.extend(["--workspace", str(workspace)])
    if overlay is not None:
        cmd.extend(["--overlay", str(overlay)])
    if stdout_log is not None:
        cmd.extend(["--stdout-log", str(stdout_log)])
    if strict_fidelity:
        cmd.append("--strict-fidelity")
    if virtualize_pid:
        cmd.append("--virtualize-pid")
    if tcp_proxy_pipe is not None:
        cmd.extend(["--tcp-proxy-pipe", tcp_proxy_pipe])
    if tcp_escrow_pipe is not None:
        cmd.extend(["--tcp-escrow-pipe", tcp_escrow_pipe])
    if wait_ms is not None:
        cmd.extend(["--wait-ms", str(int(wait_ms))])
    data = _run_cli_json(cmd)
    rec = data["restore"]
    return RestoreResult(
        pid=int(rec["restored_pid"]),
        original_pid=int(rec["original_pid"]),
        branch_id=str(rec["branch_id"]),
        image_id=str(rec["image_id"]),
        image_path=str(rec["image_path"]),
        exit_code=data.get("exit_code"),
        raw=data,
    )


def fork(
    image: PathLike,
    *,
    branches: int = 2,
    workspace: Optional[PathLike] = None,
    out_dir: PathLike = "forks",
    wait_ms: Optional[int] = None,
) -> List[BranchProcess]:
    img_path = pathlib.Path(image)
    if img_path.suffix == "" and not img_path.is_file():
        img_path = img_path.with_suffix(".ckpt")
    cmd = [
        "fork",
        str(img_path),
        "--branches",
        str(int(branches)),
        "--out-dir",
        str(out_dir),
    ]
    if workspace is not None:
        cmd.extend(["--workspace", str(workspace)])
    if wait_ms is not None:
        cmd.extend(["--wait-ms", str(int(wait_ms))])
    data = _run_cli_json(cmd)
    results: List[BranchProcess] = []
    for idx, b in enumerate(data.get("branches", [])):
        results.append(
            BranchProcess(
                branch_id=str(b["branch_id"]),
                pid=int(b["pid"]),
                index=idx,
                overlay_dir=b.get("overlay_dir"),
                stdout_log=b.get("stdout_log"),
                exit_code=b.get("exit_code"),
                raw=b,
            )
        )
    return results


def inspect(image: PathLike, *, verify_payloads: bool = False) -> Dict[str, Any]:
    img_path = pathlib.Path(image)
    if img_path.suffix == "" and not img_path.is_file():
        img_path = img_path.with_suffix(".ckpt")
    cmd = ["inspect", str(img_path)]
    if verify_payloads:
        cmd.append("--verify-payloads")
    return _run_cli_json(cmd, use_receipt=False)


def migrate(
    pid: int,
    to: str,
    *,
    token: Optional[str] = None,
    max_rounds: int = 5,
    interval_ms: int = 35,
    cutover_pages: int = 64,
    tcp_proxy_ctl: Optional[str] = None,
    tcp_proxy_token: Optional[str] = None,
) -> Dict[str, Any]:
    cmd = [
        "migrate",
        "--pid",
        str(int(pid)),
        "--to",
        to,
        "--max-rounds",
        str(int(max_rounds)),
        "--interval-ms",
        str(int(interval_ms)),
        "--cutover-pages",
        str(int(cutover_pages)),
    ]
    if token is not None:
        cmd.extend(["--token", token])
    if tcp_proxy_ctl is not None:
        cmd.extend(["--tcp-proxy-ctl", tcp_proxy_ctl])
    if tcp_proxy_token is not None:
        cmd.extend(["--tcp-proxy-token", tcp_proxy_token])
    return _run_cli_json(cmd)


__all__ = [
    "BranchProcess",
    "CheckpointResult",
    "LaunchResult",
    "RestoreResult",
    "branch_id",
    "checkpoint",
    "fork",
    "fork_index",
    "guard_checkpoint",
    "inspect",
    "is_instrumented",
    "is_supervised",
    "launch",
    "locate_binary",
    "migrate",
    "restore",
    "rewound",
    "seal_cuda_immutable",
    "violations",
    "workspace_root",
]
