import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
NTCR_EXE = REPO_ROOT / "target" / "release" / "ntcr.exe"
PY_EXE = pathlib.Path(sys.executable)


def ensure_built():
    if NTCR_EXE.exists():
        return
    env = dict(os.environ)
    env["RUSTFLAGS"] = "-D warnings"
    subprocess.run(
        ["cargo", "build", "--release", "--workspace"],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
    )


def run_iterative_predump(verbose=True):
    ensure_built()
    with tempfile.TemporaryDirectory(prefix="ntcr_predump_512m_") as raw_tmp:
        ws = pathlib.Path(raw_tmp)
        worker_py = ws / "resident_512m.py"
        worker_py.write_text(
            "\n".join(
                [
                    "import ctypes, json, pathlib, time",
                    "ws = pathlib.Path('.')",
                    "k32 = ctypes.WinDLL('kernel32')",
                    "k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]",
                    "k32.VirtualAlloc.restype = ctypes.c_void_p",
                    "k32.GetCurrentProcessId.restype = ctypes.c_uint32",
                    "total_bytes = 512 * 1024 * 1024",
                    "total_pages = total_bytes // 4096",
                    "ptr = k32.VirtualAlloc(None, total_bytes, 0x3000, 0x04)",
                    "arr = (ctypes.c_uint64 * (total_bytes // 8)).from_address(ptr)",
                    "for p in range(0, total_pages, 16):",
                    "    arr[p * 512] = 0x5120000000000000 | p",
                    "ws.joinpath('base.ready').write_text(str(int(k32.GetCurrentProcessId())))",
                    "rounds_spec = [",
                    "    ('r1', 256, 0x6100000000000000),",
                    "    ('r2', 48,  0x7200000000000000),",
                    "    ('r3', 8,   0x8300000000000000),",
                    "]",
                    "for tag, count, prefix in rounds_spec:",
                    "    while not ws.joinpath(tag + '.go').exists():",
                    "        time.sleep(0.005)",
                    "    stride = total_pages // count",
                    "    for i in range(count):",
                    "        p = (i * stride + 17) % total_pages",
                    "        arr[p * 512 + 3] = prefix | i",
                    "    ws.joinpath(tag + '.ready').write_text('1')",
                    "while not ws.joinpath('verify.go').exists():",
                    "    time.sleep(0.005)",
                    "ok0 = all(arr[p * 512] == (0x5120000000000000 | p) for p in range(0, total_pages, 16))",
                    "stride3 = total_pages // 8",
                    "ok3 = all(arr[((i * stride3 + 17) % total_pages) * 512 + 3] == (0x8300000000000000 | i) for i in range(8))",
                    "ws.joinpath('verified.json').write_text(json.dumps({",
                    "    'pid': int(k32.GetCurrentProcessId()),",
                    "    'resident_mib': 512,",
                    "    'base_intact': ok0,",
                    "    'final_cutover_intact': ok3,",
                    "}))",
                ]
            ),
            encoding="utf-8",
        )

        launch_json = ws / "launch.json"
        subprocess.run(
            [
                str(NTCR_EXE),
                "launch",
                "--cwd",
                str(ws),
                "--receipt",
                str(launch_json),
                "--",
                str(PY_EXE),
                "-u",
                str(worker_py),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        t0 = time.perf_counter()
        while not (ws / "base.ready").exists():
            if time.perf_counter() - t0 > 25.0:
                raise RuntimeError("512 MiB workload did not initialize")
            time.sleep(0.015)
        orig_pid = json.loads(launch_json.read_text(encoding="utf-8"))["launch"]["pid"]

        chain_dir = ws / "predump"
        chain_dir.mkdir(exist_ok=True)

        rounds_out = []
        base_img = chain_dir / "round_00_base.ntcr"
        base_rec_file = chain_dir / "round_00.json"
        t_b = time.perf_counter()
        subprocess.run(
            [
                str(NTCR_EXE),
                "ckpt",
                "--pid",
                str(orig_pid),
                "--out",
                str(base_img),
                "--receipt",
                str(base_rec_file),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )
        base_wall_ms = round((time.perf_counter() - t_b) * 1000.0, 1)
        base_rec = json.loads(base_rec_file.read_text(encoding="utf-8"))
        rounds_out.append(base_rec)

        if verbose:
            print(
                f"round 0 (base 512 MiB)  scanned={base_rec['pages_scanned']:>7} pages  "
                f"size={base_rec['file_bytes'] / (1024 * 1024):>6.2f} MiB  "
                f"freeze={base_rec['suspend_freeze_us'] / 1000.0:.2f} ms  wall={base_wall_ms:.1f} ms"
            )

        prev_img = base_img
        for idx, (tag, mutated) in enumerate([("r1", 256), ("r2", 48), ("r3", 8)], start=1):
            (ws / f"{tag}.go").write_text("1", encoding="utf-8")
            while not (ws / f"{tag}.ready").exists():
                time.sleep(0.005)
            cur_img = chain_dir / f"round_{idx:02}_delta.ntcr"
            cur_rec_file = chain_dir / f"round_{idx:02}.json"
            t_d = time.perf_counter()
            subprocess.run(
                [
                    str(NTCR_EXE),
                    "ckpt",
                    "--pid",
                    str(orig_pid),
                    "--parent",
                    str(prev_img),
                    "--out",
                    str(cur_img),
                    "--receipt",
                    str(cur_rec_file),
                ],
                cwd=str(REPO_ROOT),
                check=True,
                capture_output=True,
            )
            d_wall_ms = round((time.perf_counter() - t_d) * 1000.0, 1)
            d_rec = json.loads(cur_rec_file.read_text(encoding="utf-8"))
            rounds_out.append(d_rec)
            prev_img = cur_img

            if not d_rec["write_watch_accelerated"]:
                raise AssertionError(f"Expected NtGetWriteWatch acceleration in round {idx}")
            if verbose:
                print(
                    f"round {idx} (mutated {mutated:>3})   scanned={d_rec['pages_scanned']:>7} pages  "
                    f"size={d_rec['file_bytes'] / 1024.0:>6.1f} KiB  "
                    f"freeze={d_rec['suspend_freeze_us'] / 1000.0:.2f} ms  wall={d_wall_ms:.1f} ms  "
                    f"write_watch=true"
                )

        subprocess.run(["taskkill", "/F", "/PID", str(orig_pid)], capture_output=True)
        (ws / "verify.go").write_text("1", encoding="utf-8")

        rest_rec_file = ws / "restore.json"
        t_r = time.perf_counter()
        subprocess.run(
            [
                str(NTCR_EXE),
                "restore",
                str(prev_img),
                "--workspace",
                str(ws),
                "--strict-fidelity",
                "--wait-ms",
                "15000",
                "--receipt",
                str(rest_rec_file),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )
        rest_wall_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
        verified = json.loads((ws / "verified.json").read_text(encoding="utf-8"))
        if not (verified["base_intact"] and verified["final_cutover_intact"]):
            raise AssertionError(f"512 MiB pre-dump chain verification failed: {verified}")

        final_rec = rounds_out[-1]
        if verbose:
            print(
                f"\nVerified 512 MiB 4-round pre-dump cutover | old_pid={orig_pid} new_pid={verified['pid']} | "
                f"final scan={final_rec['pages_scanned']} pages (vs {base_rec['pages_scanned']} base) | "
                f"restore+verify={rest_wall_ms:.1f} ms"
            )
        return {
            "orig_pid": orig_pid,
            "restored_pid": verified["pid"],
            "base_pages_scanned": base_rec["pages_scanned"],
            "final_pages_scanned": final_rec["pages_scanned"],
            "final_freeze_ms": round(final_rec["suspend_freeze_us"] / 1000.0, 2),
            "restore_and_verify_ms": rest_wall_ms,
        }


if __name__ == "__main__":
    run_iterative_predump(verbose=True)
