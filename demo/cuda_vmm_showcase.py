import argparse
import ctypes
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
NTCR_EXE = REPO_ROOT / "target" / "release" / "ntcr.exe"
ROLLOUT_EXE = REPO_ROOT / "target" / "release" / "wincr-cuda-rollout.exe"


class NvmlMemory(ctypes.Structure):
    _fields_ = [
        ("total", ctypes.c_uint64),
        ("free", ctypes.c_uint64),
        ("used", ctypes.c_uint64),
    ]


def ensure_built():
    if NTCR_EXE.exists() and ROLLOUT_EXE.exists():
        return
    env = dict(os.environ)
    env["RUSTFLAGS"] = "-D warnings"
    subprocess.run(
        ["cargo", "build", "--release", "--workspace"],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
    )


def init_nvml():
    nvml = ctypes.WinDLL(r"C:\Windows\System32\nvml.dll")
    rc = nvml.nvmlInit_v2()
    if rc != 0:
        raise RuntimeError(f"nvmlInit_v2 failed with {rc}")
    dev = ctypes.c_void_p()
    rc = nvml.nvmlDeviceGetHandleByIndex_v2(0, ctypes.byref(dev))
    if rc != 0:
        raise RuntimeError(f"nvmlDeviceGetHandleByIndex_v2 failed with {rc}")
    return nvml, dev


def query_nvml_free_bytes(nvml, dev) -> int:
    mem = NvmlMemory()
    rc = nvml.nvmlDeviceGetMemoryInfo(dev, ctypes.byref(mem))
    if rc != 0:
        raise RuntimeError(f"nvmlDeviceGetMemoryInfo failed with {rc}")
    return int(mem.free)


def wait_for_path(path: pathlib.Path, timeout_s: float = 45.0):
    t0 = time.perf_counter()
    while not path.exists():
        if time.perf_counter() - t0 > timeout_s:
            raise TimeoutError(f"timed out waiting for {path}")
        time.sleep(0.01)


def is_pid_alive(pid: int) -> bool:
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.WaitForSingleObject.restype = ctypes.c_uint32
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    h = k32.OpenProcess(0x00100000, 0, int(pid))
    if not h:
        return False
    w = k32.WaitForSingleObject(h, 0)
    k32.CloseHandle(h)
    return w != 0


def run_ntcr(args: list[str]):
    subprocess.run(
        [str(NTCR_EXE), *args],
        cwd=str(REPO_ROOT),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def run_ntcr_detached(args: list[str]):
    subprocess.run(
        [str(NTCR_EXE), *args],
        cwd=str(REPO_ROOT),
        check=True,
    )


def run_cuda_fork_stage(nvml, dev, weight_mib: int) -> dict:
    alphas = [0.15, 0.35, 0.60, 0.85]
    expected_weight_bytes = weight_mib * 1024 * 1024

    with tempfile.TemporaryDirectory(prefix="wincr_cuda_fork_", ignore_cleanup_errors=True) as td:
        root = pathlib.Path(td)
        time.sleep(0.35)
        free_before_priv = query_nvml_free_bytes(nvml, dev)
        priv_pids = []
        priv_dirs = []
        try:
            for idx, alpha in enumerate(alphas):
                wdir = root / f"priv_{idx}"
                wdir.mkdir(parents=True, exist_ok=True)
                (wdir / "branch.go").write_text("1", encoding="utf-8")
                rec_path = root / f"priv_launch_{idx}.json"
                run_ntcr_detached(
                    [
                        "launch",
                        "--cwd",
                        str(wdir),
                        "--env",
                        f"NTCR_CUDA_WEIGHT_MIB={weight_mib}",
                        "--env",
                        f"NTCR_ROLLOUT_INDEX={idx}",
                        "--env",
                        f"NTCR_ROLLOUT_ALPHA={alpha}",
                        "--receipt",
                        str(rec_path),
                        "--",
                        str(ROLLOUT_EXE),
                        ".",
                        "--hold-vram",
                    ]
                )
                pid = int(json.loads(rec_path.read_text(encoding="utf-8"))["launch"]["pid"])
                priv_pids.append(pid)
                priv_dirs.append(wdir)
                wait_for_path(wdir / "rollout_done.json", 45.0)

            time.sleep(0.25)
            for pid in priv_pids:
                if not is_pid_alive(pid):
                    raise RuntimeError(f"private baseline worker {pid} exited before NVML sample")
            free_during_priv = query_nvml_free_bytes(nvml, dev)
            vram_4priv_bytes = max(0, free_before_priv - free_during_priv)
        finally:
            for wdir in priv_dirs:
                (wdir / "release_vram.go").write_text("1", encoding="utf-8")
            time.sleep(0.45)
            for pid in priv_pids:
                subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)

        time.sleep(0.55)
        tmpl_dir = root / "warm_src"
        tmpl_dir.mkdir(parents=True, exist_ok=True)
        tmpl_launch_rec = root / "warm_launch.json"
        run_ntcr_detached(
            [
                "launch",
                "--cwd",
                str(tmpl_dir),
                "--env",
                f"NTCR_CUDA_WEIGHT_MIB={weight_mib}",
                "--receipt",
                str(tmpl_launch_rec),
                "--",
                str(ROLLOUT_EXE),
                ".",
                "--hold-vram",
            ]
        )
        source_pid = int(json.loads(tmpl_launch_rec.read_text(encoding="utf-8"))["launch"]["pid"])
        wait_for_path(tmpl_dir / "warm.ready", 45.0)
        warm_info = json.loads((tmpl_dir / "warm.ready").read_text(encoding="utf-8"))

        warm_ckpt = root / "gpu_warm.ckpt"
        warm_ckpt_rec_path = root / "warm_ckpt.json"
        run_ntcr(
            [
                "ckpt",
                "--pid",
                str(source_pid),
                "--out",
                str(warm_ckpt),
                "--receipt",
                str(warm_ckpt_rec_path),
            ]
        )
        warm_ckpt_rec = json.loads(warm_ckpt_rec_path.read_text(encoding="utf-8"))

        subprocess.run(["taskkill", "/F", "/PID", str(source_pid)], capture_output=True)
        t_wait_dead = time.perf_counter()
        while is_pid_alive(source_pid) and (time.perf_counter() - t_wait_dead) < 5.0:
            time.sleep(0.02)
        if is_pid_alive(source_pid):
            raise RuntimeError(f"warm template PID {source_pid} still alive")
        time.sleep(0.55)

        (tmpl_dir / "branch.go").write_text("1", encoding="utf-8")
        forks_dir = root / "gpu_forks"
        fork_rec_path = root / "fork_matrix.json"
        free_before_shared = query_nvml_free_bytes(nvml, dev)
        run_ntcr_detached(
            [
                "fork",
                str(warm_ckpt),
                "--branches",
                "4",
                "--workspace",
                str(tmpl_dir),
                "--out-dir",
                str(forks_dir),
                "--receipt",
                str(fork_rec_path),
            ]
        )
        fork_matrix = json.loads(fork_rec_path.read_text(encoding="utf-8"))
        if int(fork_matrix["branch_count"]) != 4:
            raise RuntimeError("expected 4 forked CUDA branches")
        if int(fork_matrix["gpu_shared_weights_bytes"]) != expected_weight_bytes:
            raise RuntimeError("unexpected gpu_shared_weights_bytes in ForkMatrixReceipt")

        branch_pids = []
        overlay_dirs = []
        branch_records = []
        try:
            for b in fork_matrix["branches"]:
                bpid = int(b["pid"])
                ov = pathlib.Path(b["overlay_dir"])
                imp_bytes = int(b["receipt"]["gpu_shared_imported_bytes"])
                imp_exts = int(b["receipt"]["gpu_shared_imported_extents"])
                if imp_bytes != expected_weight_bytes or imp_exts != 1:
                    raise RuntimeError(
                        f"branch {b['branch_id']} failed shared VRAM import check ({imp_bytes}, {imp_exts})"
                    )
                branch_pids.append(bpid)
                overlay_dirs.append(ov)

            for ov in overlay_dirs:
                wait_for_path(ov / "rollout_done.json", 45.0)
            time.sleep(0.25)
            for bpid in branch_pids:
                if not is_pid_alive(bpid):
                    raise RuntimeError(f"forked branch {bpid} exited before NVML sample")
            free_during_shared = query_nvml_free_bytes(nvml, dev)
            vram_4shared_bytes = max(0, free_before_shared - free_during_shared)

            for idx, ov in enumerate(overlay_dirs):
                done = json.loads((ov / "rollout_done.json").read_text(encoding="utf-8"))
                if not done["cpu_ref_match"] or int(done["max_ulp"]) != 0:
                    raise RuntimeError(f"branch {idx} failed IEEE-754 CPU FP32 verification: {done}")
                if not done["post_seal_write_rejected"]:
                    raise RuntimeError(f"branch {idx} did not reject post-seal write")
                if int(done["weights_dptr"]) != int(warm_info["weights_dptr"]):
                    raise RuntimeError("weights_dptr mismatch across forked branch")
                branch_records.append(
                    {
                        "branch_id": f"branch-{idx:02d}",
                        "pid": int(done["final_pid"]),
                        "alpha": round(float(done["alpha"]), 2),
                        "weights_dptr_hex": f"0x{int(done['weights_dptr']):x}",
                        "state_dptr_hex": f"0x{int(done['state_dptr']):x}",
                        "step_count": int(done["step_count"]),
                        "l2_norm": round(float(done["l2_norm"]), 4),
                        "top_logit": round(float(done["top_logit"]), 4),
                        "shared_imported_mib": round(expected_weight_bytes / (1024 * 1024), 1),
                        "max_ulp": int(done["max_ulp"]),
                    }
                )
        finally:
            (tmpl_dir / "release_vram.go").write_text("1", encoding="utf-8")
            for ov in overlay_dirs:
                (ov / "release_vram.go").write_text("1", encoding="utf-8")
            time.sleep(0.45)
            for bpid in branch_pids:
                subprocess.run(["taskkill", "/F", "/PID", str(bpid)], capture_output=True)

        if len(set(b["pid"] for b in branch_records)) != 4:
            raise RuntimeError("branch PIDs were not 4 distinct OS processes")
        if len(set(b["l2_norm"] for b in branch_records)) != 4:
            raise RuntimeError("branch FP32 rollout norms were not distinct")

        vram_4priv_mib = round(vram_4priv_bytes / (1024 * 1024), 1)
        vram_4shared_mib = round(vram_4shared_bytes / (1024 * 1024), 1)
        vram_saved_mib = round((vram_4priv_bytes - vram_4shared_bytes) / (1024 * 1024), 1)
        if vram_saved_mib <= 0:
            raise RuntimeError(
                f"invalid NVML VRAM savings measurement: priv={vram_4priv_mib} shared={vram_4shared_mib}"
            )

        return {
            "source_pid": source_pid,
            "weight_mib": weight_mib,
            "state_mib": int(warm_info["state_mib"]),
            "rows": int(warm_info["rows"]),
            "cols": int(warm_info["cols"]),
            "weights_dptr_hex": f"0x{int(warm_info['weights_dptr']):x}",
            "state_dptr_hex": f"0x{int(warm_info['state_dptr']):x}",
            "warm_ckpt_mib": round(int(warm_ckpt_rec["file_bytes"]) / (1024 * 1024), 1),
            "warm_freeze_ms": round(int(warm_ckpt_rec["suspend_freeze_us"]) / 1000.0, 1),
            "fork_spawn_ms": int(fork_matrix["total_spawn_elapsed_ms"]),
            "shared_weights_mib": round(expected_weight_bytes / (1024 * 1024), 1),
            "vram_4priv_mib": vram_4priv_mib,
            "vram_4shared_mib": vram_4shared_mib,
            "vram_saved_mib": vram_saved_mib,
            "branches": branch_records,
        }


def encode_req_frame(seq: int, alpha: float, op: str = "step") -> bytes:
    body = json.dumps({"seq": seq, "alpha": alpha, "op": op}).encode("utf-8")
    return struct.pack("<I", len(body)) + body


def recv_resp_frame(sock: socket.socket) -> dict:
    hdr = b""
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            raise RuntimeError("unexpected EOF reading response length")
        hdr += chunk
    (n,) = struct.unpack("<I", hdr)
    payload = b""
    while len(payload) < n:
        chunk = sock.recv(n - len(payload))
        if not chunk:
            raise RuntimeError("unexpected EOF reading response payload")
        payload += chunk
    return json.loads(payload.decode("utf-8"))


def run_vram_hibernate_escrow_stage(nvml, dev, weight_mib: int) -> dict:
    expected_weight_bytes = weight_mib * 1024 * 1024
    pipe_name = f"wincr_gpu_escrow_{os.getpid()}"
    escrow_proc = subprocess.Popen(
        [str(NTCR_EXE), "escrow", "--ctl-pipe", pipe_name],
        cwd=str(REPO_ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.25)

    try:
        with tempfile.TemporaryDirectory(prefix="wincr_cuda_hib_", ignore_cleanup_errors=True) as td:
            root = pathlib.Path(td)
            wdir = root / "srv_ws"
            wdir.mkdir(parents=True, exist_ok=True)
            launch_rec_path = root / "srv_launch.json"

            time.sleep(0.35)
            free_before_srv = query_nvml_free_bytes(nvml, dev)

            run_ntcr_detached(
                [
                    "launch",
                    "--cwd",
                    str(wdir),
                    "--env",
                    f"NTCR_CUDA_WEIGHT_MIB={weight_mib}",
                    "--env",
                    f"NTCR_TCP_ESCROW_PIPE={pipe_name}",
                    "--receipt",
                    str(launch_rec_path),
                    "--",
                    str(ROLLOUT_EXE),
                    ".",
                    "--mode",
                    "server",
                ]
            )
            orig_pid = int(json.loads(launch_rec_path.read_text(encoding="utf-8"))["launch"]["pid"])
            wait_for_path(wdir / "server.ready", 45.0)
            srv_info = json.loads((wdir / "server.ready").read_text(encoding="utf-8"))
            port = int(srv_info["port"])
            endpoint = f"127.0.0.1:{port}"

            cli = socket.create_connection(("127.0.0.1", port), timeout=20.0)
            cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client_fd = int(cli.fileno())
            client_local_addr = f"{cli.getsockname()[0]}:{cli.getsockname()[1]}"

            wait_for_path(wdir / "accepted.ready", 15.0)
            acc_info = json.loads((wdir / "accepted.ready").read_text(encoding="utf-8"))
            orig_socket_slot = int(acc_info["server_socket_slot"])

            t1 = time.perf_counter()
            cli.sendall(encode_req_frame(1, 0.20))
            r1 = recv_resp_frame(cli)
            r1_ms = round((time.perf_counter() - t1) * 1000.0, 1)
            wait_for_path(wdir / "step_1.done", 10.0)

            base_ckpt = root / "gpu_base.ckpt"
            base_rec_path = root / "base_ckpt.json"
            run_ntcr(
                [
                    "ckpt",
                    "--pid",
                    str(orig_pid),
                    "--out",
                    str(base_ckpt),
                    "--receipt",
                    str(base_rec_path),
                ]
            )

            t2 = time.perf_counter()
            cli.sendall(encode_req_frame(2, 0.35))
            r2 = recv_resp_frame(cli)
            r2_ms = round((time.perf_counter() - t2) * 1000.0, 1)
            wait_for_path(wdir / "step_2.done", 10.0)

            free_while_live = query_nvml_free_bytes(nvml, dev)
            live_vram_bytes = max(0, free_before_srv - free_while_live)

            delta_ckpt = root / "gpu_delta.ckpt"
            delta_rec_path = root / "delta_ckpt.json"
            run_ntcr(
                [
                    "ckpt",
                    "--pid",
                    str(orig_pid),
                    "--parent",
                    str(base_ckpt),
                    "--out",
                    str(delta_ckpt),
                    "--receipt",
                    str(delta_rec_path),
                ]
            )
            delta_rec = json.loads(delta_rec_path.read_text(encoding="utf-8"))
            skipped_bytes = int(delta_rec["gpu_immutable_skipped_bytes"])
            dtoh_bytes = int(delta_rec["gpu_dtoh_bytes"])
            if skipped_bytes != expected_weight_bytes:
                raise RuntimeError(
                    f"expected gpu_immutable_skipped_bytes={expected_weight_bytes}, got {skipped_bytes}"
                )

            subprocess.run(["taskkill", "/F", "/PID", str(orig_pid)], capture_output=True)
            t_kill = time.perf_counter()
            while is_pid_alive(orig_pid) and (time.perf_counter() - t_kill) < 5.0:
                time.sleep(0.02)
            if is_pid_alive(orig_pid):
                raise RuntimeError(f"server PID {orig_pid} did not terminate")
            time.sleep(0.35)
            free_after_kill = query_nvml_free_bytes(nvml, dev)
            released_vram_bytes = max(0, free_after_kill - free_while_live)
            if released_vram_bytes < expected_weight_bytes:
                raise RuntimeError(
                    f"expected WDDM to reclaim >= {expected_weight_bytes} bytes, got {released_vram_bytes}"
                )

            frame_seq3 = encode_req_frame(3, 0.50)
            offline_wire_bytes = len(frame_seq3)
            cli.sendall(frame_seq3)

            rest_rec_path = root / "restore.json"
            t_rest_start = time.perf_counter()
            run_ntcr_detached(
                [
                    "restore",
                    str(delta_ckpt),
                    "--workspace",
                    str(wdir),
                    "--tcp-escrow-pipe",
                    pipe_name,
                    "--strict-fidelity",
                    "--receipt",
                    str(rest_rec_path),
                ]
            )
            r3 = recv_resp_frame(cli)
            r3_turnaround_ms = round((time.perf_counter() - t_rest_start) * 1000.0, 1)
            rest_data = json.loads(rest_rec_path.read_text(encoding="utf-8"))["restore"]
            restored_pid = int(rest_data["restored_pid"])

            t4 = time.perf_counter()
            cli.sendall(encode_req_frame(4, 0.65))
            r4 = recv_resp_frame(cli)
            r4_ms = round((time.perf_counter() - t4) * 1000.0, 1)

            local_after = f"{cli.getsockname()[0]}:{cli.getsockname()[1]}"
            fd_after = int(cli.fileno())
            cli.sendall(encode_req_frame(5, 0.0, "quit"))
            cli.close()

            if restored_pid == orig_pid:
                raise RuntimeError("restored_pid unexpectedly matched orig_pid")
            if int(r1["pid"]) != orig_pid or int(r2["pid"]) != orig_pid:
                raise RuntimeError("pre-kill responses did not come from orig_pid")
            if int(r3["pid"]) != restored_pid or int(r4["pid"]) != restored_pid:
                raise RuntimeError("post-restore responses did not come from restored_pid")
            if int(r3["socket_slot"]) != orig_socket_slot or int(r4["socket_slot"]) != orig_socket_slot:
                raise RuntimeError(
                    f"server socket slot changed: {orig_socket_slot} vs {r3['socket_slot']}"
                )
            if fd_after != client_fd or local_after != client_local_addr:
                raise RuntimeError("client TCP descriptor changed across server preemption")
            for rx in (r1, r2, r3, r4):
                if int(rx["max_ulp"]) != 0:
                    raise RuntimeError(f"non-zero GPU FP32 ULP error on seq={rx['seq']}: {rx}")

            return {
                "escrow_pipe": "gpu_escrow",
                "endpoint": endpoint,
                "client_local_addr": client_local_addr,
                "client_fd": client_fd,
                "reconnects": 0,
                "orig_pid": orig_pid,
                "restored_pid": restored_pid,
                "server_socket_slot": orig_socket_slot,
                "restored_socket_slot": int(r3["socket_slot"]),
                "weights_dptr_hex": f"0x{int(r3['weights_dptr']):x}",
                "state_dptr_hex": f"0x{int(r3['state_dptr']):x}",
                "delta_ckpt_mib": round(int(delta_rec["file_bytes"]) / (1024 * 1024), 1),
                "delta_freeze_ms": round(int(delta_rec["suspend_freeze_us"]) / 1000.0, 1),
                "dtoh_bytes": dtoh_bytes,
                "dtoh_mib": round(dtoh_bytes / (1024 * 1024), 1),
                "skipped_bytes": skipped_bytes,
                "skipped_mib": round(skipped_bytes / (1024 * 1024), 1),
                "live_vram_mib": round(live_vram_bytes / (1024 * 1024), 1),
                "released_vram_mib": round(released_vram_bytes / (1024 * 1024), 1),
                "offline_wire_bytes": offline_wire_bytes,
                "restore_ms": int(rest_data["elapsed_ms"]),
                "first_reply_ms": r3_turnaround_ms,
                "gpu_extents_restored": int(rest_data["gpu_extents_restored"]),
                "failed_slots": len(rest_data["handle_fidelity"]["failed_slots"]),
                "steps": [
                    {
                        "seq": 1,
                        "step": int(r1["step"]),
                        "pid": int(r1["pid"]),
                        "l2_norm": round(float(r1["l2_norm"]), 4),
                        "ms": r1_ms,
                    },
                    {
                        "seq": 2,
                        "step": int(r2["step"]),
                        "pid": int(r2["pid"]),
                        "l2_norm": round(float(r2["l2_norm"]), 4),
                        "ms": r2_ms,
                    },
                    {
                        "seq": 3,
                        "step": int(r3["step"]),
                        "pid": int(r3["pid"]),
                        "l2_norm": round(float(r3["l2_norm"]), 4),
                        "ms": r3_turnaround_ms,
                    },
                    {
                        "seq": 4,
                        "step": int(r4["step"]),
                        "pid": int(r4["pid"]),
                        "l2_norm": round(float(r4["l2_norm"]), 4),
                        "ms": r4_ms,
                    },
                ],
            }
    finally:
        escrow_proc.terminate()
        try:
            escrow_proc.wait(timeout=3.0)
        except Exception:
            escrow_proc.kill()


def run_cuda_vmm_showcase(weight_mib: int = 256, verbose: bool = True) -> dict:
    ensure_built()
    nvml, dev = init_nvml()
    if verbose:
        print(f"Running 4-way CUDA shared-VRAM fork ({weight_mib} MiB FP32 weights)...")
    fork_res = run_cuda_fork_stage(nvml, dev, weight_mib)
    if verbose:
        print(
            f"  4-PID private VRAM: {fork_res['vram_4priv_mib']} MiB | "
            f"4-PID shared WIN32_KMT VRAM: {fork_res['vram_4shared_mib']} MiB | "
            f"saved: {fork_res['vram_saved_mib']} MiB"
        )
        for b in fork_res["branches"]:
            print(
                f"  {b['branch_id']}  pid={b['pid']}  weights={b['weights_dptr_hex']}  "
                f"alpha={b['alpha']:.2f}  norm={b['l2_norm']:.4f}  max_ulp={b['max_ulp']}"
            )
        print("Running zero-VRAM CUDA preemption + incremental weight-skip + TCP socket escrow...")
    hib_res = run_vram_hibernate_escrow_stage(nvml, dev, weight_mib)
    if verbose:
        print(
            f"  delta dtoh={hib_res['dtoh_mib']} MiB  skipped_weights={hib_res['skipped_mib']} MiB  "
            f"released_vram={hib_res['released_vram_mib']} MiB"
        )
        print(
            f"  restored pid={hib_res['orig_pid']} -> {hib_res['restored_pid']} in {hib_res['restore_ms']} ms "
            f"on socket slot {hib_res['restored_socket_slot']} (client fd={hib_res['client_fd']}, reconnects={hib_res['reconnects']})"
        )
    return {
        "captured_clock": time.strftime("%H:%M"),
        "fork": fork_res,
        "hibernate": hib_res,
    }


def run_live_client_cli(endpoint: str):
    host, port_s = endpoint.rsplit(":", 1)
    cli = socket.create_connection((host, int(port_s)), timeout=20.0)
    cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    fd = int(cli.fileno())
    for idx, alpha in enumerate((0.20, 0.35, 0.50, 0.65), 1):
        t0 = time.perf_counter()
        cli.sendall(encode_req_frame(idx, alpha))
        r = recv_resp_frame(cli)
        ms = (time.perf_counter() - t0) * 1000.0
        if idx == 1:
            print(
                f"connected  fd={fd}  server_slot={r['socket_slot']}  weights=0x{int(r['weights_dptr']):x}"
            )
        print(
            f"recv  seq={r['seq']}  step={r['step']}  pid={r['pid']}  norm={r['l2_norm']:.4f}  {ms:.1f}ms"
        )
    cli.sendall(encode_req_frame(5, 0.0, "quit"))
    cli.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--weight-mib", type=int, default=256)
    parser.add_argument("--receipt", type=str, default=None)
    parser.add_argument("--client", type=str, default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    if args.client:
        run_live_client_cli(args.client)
        return

    payload = run_cuda_vmm_showcase(weight_mib=args.weight_mib, verbose=not args.quiet)
    if args.receipt:
        out_p = pathlib.Path(args.receipt)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.quiet:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")


if __name__ == "__main__":
    main()
