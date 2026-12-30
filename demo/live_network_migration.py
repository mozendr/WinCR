import hashlib
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
NTCR_EXE = REPO_ROOT / "target" / "release" / "ntcr.exe"


def _resolve_python_exe() -> pathlib.Path:
    ov = os.environ.get("WINCR_PYTHON", "").strip()
    if ov and pathlib.Path(ov).is_file():
        return pathlib.Path(ov).resolve()
    cur = pathlib.Path(sys.executable)
    if cur.is_file() and cur.stat().st_size > 0:
        return cur.resolve()
    found = shutil.which("python")
    if found and pathlib.Path(found).is_file() and pathlib.Path(found).stat().st_size > 0:
        return pathlib.Path(found).resolve()
    raise RuntimeError("python.exe not found")


PY_EXE = _resolve_python_exe()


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


def pick_free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_tcp_ready(host, port, timeout_s=10.0):
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.015)
    raise RuntimeError(f"Timed out waiting for TCP listener {host}:{port}")


def build_worker_script(listen_port):
    lines = [
        "import ctypes, hashlib, json, pathlib, socket, threading, time",
        "k32 = ctypes.windll.kernel32",
        "arena = bytearray(32 * 1024 * 1024)",
        "for off in range(0, len(arena), 4096):",
        "    arena[off] = (off // 4096) & 0xFF",
        "state = {'ticks': 0, 'running': True}",
        "def dirty_loop():",
        "    step = 0",
        "    while state['running']:",
        "        step += 1",
        "        for p in range(12):",
        "            idx = ((step * 17 + p * 31) % 8192) * 4096",
        "            arena[idx] = (arena[idx] + 1) & 0xFF",
        "        state['ticks'] = step",
        "        time.sleep(0.012)",
        "bg = threading.Thread(target=dirty_loop, daemon=True)",
        "bg.start()",
        "ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
        "ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
        f"ls.bind(('127.0.0.1', {listen_port}))",
        "ls.listen(16)",
        "pathlib.Path('ready.tmp').write_text(str(int(k32.GetCurrentProcessId())))",
        "pathlib.Path('ready.tmp').replace('ready.flag')",
        "def serve_client(conn, cid):",
        "    chain = '7a31c90e'",
        "    seq = 0",
        "    buf = b''",
        "    try:",
        "        while True:",
        "            chunk = conn.recv(4096)",
        "            if not chunk:",
        "                break",
        "            buf += chunk",
        "            while b'\\n' in buf:",
        "                raw_line, buf = buf.split(b'\\n', 1)",
        "                op = raw_line.decode('utf-8').strip()",
        "                if not op:",
        "                    continue",
        "                seq += 1",
        "                salt = (seq * 97) & 0xFF",
        "                _ = arena[(seq * 4096) % len(arena)]",
        "                chain = hashlib.sha256(f'{chain}:{seq}:{op}:{salt}'.encode('utf-8')).hexdigest()[:12]",
        "                cur_pid = int(k32.GetCurrentProcessId())",
        "                cwd_name = pathlib.Path.cwd().name",
        "                reply = json.dumps({'cid': cid, 'seq': seq, 'op': op, 'pid': cur_pid, 'node': cwd_name, 'chain': chain, 'ticks': state['ticks']}) + '\\n'",
        "                conn.sendall(reply.encode('utf-8'))",
        "    finally:",
        "        conn.close()",
        "next_cid = 1",
        "while True:",
        "    cli, _ = ls.accept()",
        "    cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)",
        "    t = threading.Thread(target=serve_client, args=(cli, next_cid), daemon=True)",
        "    next_cid += 1",
        "    t.start()",
    ]
    return "\n".join(lines) + "\n"


def terminate_pid_quiet(pid):
    if not pid:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass


def run_live_network_migration(verbose=True):
    ensure_built()
    used = set()

    def alloc_port():
        while True:
            p = pick_free_port()
            if p not in used:
                used.add(p)
                return p

    backend_port = alloc_port()
    proxy_port = alloc_port()
    proxy_ctl_port = alloc_port()
    recv_port = alloc_port()

    mig_token = f"wincr_mig_{os.getpid()}_{int(time.time() * 1000)}"
    proxy_token = f"wincr_prx_{os.getpid()}_{int(time.time() * 1000)}"

    with tempfile.TemporaryDirectory(prefix="wincr_live_mig_") as raw_tmp:
        root = pathlib.Path(raw_tmp)
        node_a = root / "node_a"
        node_b = root / "node_b"
        node_a.mkdir(parents=True, exist_ok=True)
        node_b.mkdir(parents=True, exist_ok=True)

        script_src = build_worker_script(backend_port)
        (node_a / "live_service.py").write_text(script_src, encoding="utf-8")
        (node_b / "live_service.py").write_text(script_src, encoding="utf-8")

        proxy_proc = subprocess.Popen(
            [
                str(NTCR_EXE),
                "proxy",
                "--listen",
                f"127.0.0.1:{proxy_port}",
                "--target",
                f"127.0.0.1:{backend_port}",
                "--ctl-tcp",
                f"127.0.0.1:{proxy_ctl_port}",
                "--ctl-token",
                proxy_token,
                "--handoff-bind",
                "127.0.0.1",
                "--handoff-advertise",
                "127.0.0.1",
            ],
            cwd=str(REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        recv_proc = None
        src_pid = 0
        dest_pid = 0
        client = None
        try:
            wait_tcp_ready("127.0.0.1", proxy_port)
            wait_tcp_ready("127.0.0.1", proxy_ctl_port)

            launch_rec_path = root / "launch.json"
            subprocess.run(
                [
                    str(NTCR_EXE),
                    "launch",
                    "--cwd",
                    str(node_a),
                    "--receipt",
                    str(launch_rec_path),
                    "--",
                    str(PY_EXE),
                    "-u",
                    "live_service.py",
                ],
                cwd=str(REPO_ROOT),
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            t0 = time.perf_counter()
            while not (node_a / "ready.flag").exists():
                if time.perf_counter() - t0 > 15.0:
                    raise RuntimeError("Source service did not reach ready state")
                time.sleep(0.015)
            src_pid = int(json.loads(launch_rec_path.read_text(encoding="utf-8"))["launch"]["pid"])

            recv_rec_path = root / "recv_receipt.json"
            recv_proc = subprocess.Popen(
                [
                    str(NTCR_EXE),
                    "migrate-recv",
                    "--listen",
                    f"127.0.0.1:{recv_port}",
                    "--token",
                    mig_token,
                    "--workspace",
                    str(node_b),
                    "--rebind-listen",
                    "127.0.0.1:0",
                    "--strict-fidelity",
                    "--once",
                    "--receipt",
                    str(recv_rec_path),
                ],
                cwd=str(REPO_ROOT),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_tcp_ready("127.0.0.1", recv_port)

            client = socket.create_connection(("127.0.0.1", proxy_port), timeout=10.0)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            reader = client.makefile("rb")
            fd_initial = client.fileno()
            endpoints_initial = (client.getsockname(), client.getpeername())

            if verbose:
                print(
                    f"client connected once  fd={fd_initial}  "
                    f"local={endpoints_initial[0][0]}:{endpoints_initial[0][1]}  "
                    f"proxy={endpoints_initial[1][0]}:{endpoints_initial[1][1]}"
                )

            stream_frames = []
            stream_err = []

            def stream_driver():
                try:
                    for idx in range(1, 25):
                        op = f"STREAM_BATCH_{idx:02d}"
                        t_req = time.perf_counter()
                        client.sendall((op + "\n").encode("utf-8"))
                        raw = reader.readline()
                        if not raw:
                            raise RuntimeError(f"Unexpected EOF during live migration at frame {idx}")
                        lat_ms = round((time.perf_counter() - t_req) * 1000.0, 1)
                        msg = json.loads(raw.decode("utf-8"))
                        msg["lat_ms"] = lat_ms
                        stream_frames.append(msg)
                        time.sleep(0.022)
                except Exception as exc:
                    stream_err.append(exc)

            driver = threading.Thread(target=stream_driver)
            driver.start()
            time.sleep(0.11)

            send_rec_path = root / "send_receipt.json"
            subprocess.run(
                [
                    str(NTCR_EXE),
                    "migrate",
                    "--pid",
                    str(src_pid),
                    "--to",
                    f"127.0.0.1:{recv_port}",
                    "--token",
                    mig_token,
                    "--max-rounds",
                    "3",
                    "--interval-ms",
                    "25",
                    "--cutover-pages",
                    "8",
                    "--tcp-proxy-ctl",
                    f"127.0.0.1:{proxy_ctl_port}",
                    "--tcp-proxy-token",
                    proxy_token,
                    "--receipt",
                    str(send_rec_path),
                ],
                cwd=str(REPO_ROOT),
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            recv_proc.wait(timeout=15.0)
            driver.join(timeout=15.0)
            if stream_err:
                raise stream_err[0]

            send_rec = json.loads(send_rec_path.read_text(encoding="utf-8"))
            recv_rec = json.loads(recv_rec_path.read_text(encoding="utf-8"))
            dest_pid = int(send_rec["dest_pid"])
            new_port = int(send_rec["dest_new_listen_port"])

            fd_final = client.fileno()
            endpoints_final = (client.getsockname(), client.getpeername())
            if fd_final != fd_initial or endpoints_final != endpoints_initial:
                raise RuntimeError("Client TCP socket reconnected instead of surviving live migration")

            ckpt_files = [
                p for p in root.rglob("*") if p.suffix.lower() in (".ckpt", ".ntcr")
            ]
            if ckpt_files:
                raise RuntimeError(f"Expected diskless migration, found {ckpt_files}")

            if len(stream_frames) != 24:
                raise RuntimeError(f"Expected 24 continuous frames, got {len(stream_frames)}")
            if stream_frames[0]["pid"] != src_pid or stream_frames[-1]["pid"] != dest_pid:
                raise RuntimeError("Live TCP stream did not transition from source PID to destination PID")

            exp_chain = "7a31c90e"
            for idx, item in enumerate(stream_frames, 1):
                exp_op = f"STREAM_BATCH_{idx:02d}"
                exp_salt = (idx * 97) & 0xFF
                exp_chain = hashlib.sha256(
                    f"{exp_chain}:{idx}:{exp_op}:{exp_salt}".encode("utf-8")
                ).hexdigest()[:12]
                if item["seq"] != idx or item["chain"] != exp_chain:
                    raise RuntimeError(
                        f"Rolling SHA-256 chain mismatch at seq={idx}: got {item['chain']}, expected {exp_chain}"
                    )

            if verbose:
                for item in stream_frames:
                    if item["seq"] in (1, 4, 5, 6, 7, 8, 24):
                        print(
                            f"  seq={item['seq']:02d}  pid={item['pid']}  node={item['node']}  "
                            f"chain={item['chain']}  latency={item['lat_ms']:.1f}ms"
                        )

            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as fresh_cli:
                fresh_cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                fresh_cli.sendall(b"POST_CUTOVER_CLIENT\n")
                fresh_line = fresh_cli.makefile("rb").readline()
                fresh_msg = json.loads(fresh_line.decode("utf-8"))
                if fresh_msg["pid"] != dest_pid:
                    raise RuntimeError("New post-migration TCP connection did not route to destination PID")

            summary = {
                "source_pid": src_pid,
                "dest_pid": dest_pid,
                "source_listen_port": backend_port,
                "dest_listen_port": new_port,
                "precopy_rounds": send_rec["precopy_rounds"],
                "round0_cow_mib": round(send_rec["round0_cow_bytes"] / (1024.0 * 1024.0), 2),
                "precopy_dirty_pages": send_rec["precopy_dirty_pages_sent"],
                "cutover_dirty_pages": send_rec["cutover_dirty_pages_sent"],
                "cutover_downtime_ms": send_rec["cutover_downtime_ms"],
                "total_elapsed_ms": send_rec["total_elapsed_ms"],
                "proxy_sessions_handed_off": send_rec["proxy_sessions_handed_off"],
                "disk_checkpoint_files": len(ckpt_files),
                "frames_verified": len(stream_frames),
                "committed": bool(send_rec["committed"] and recv_rec["committed"]),
            }
            if verbose:
                print(
                    f"diskless live migration committed  pid {src_pid} to {dest_pid}  "
                    f"rounds={summary['precopy_rounds']}  cutover_pages={summary['cutover_dirty_pages']}  "
                    f"cutover={summary['cutover_downtime_ms']}ms  disk_files=0"
                )
            return summary
        finally:
            if client is not None:
                try:
                    client.close()
                except OSError:
                    pass
            if recv_proc is not None and recv_proc.poll() is None:
                recv_proc.terminate()
            proxy_proc.terminate()
            try:
                proxy_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proxy_proc.kill()
            terminate_pid_quiet(src_pid)
            terminate_pid_quiet(dest_pid)


if __name__ == "__main__":
    res = run_live_network_migration(verbose=True)
    if not res["committed"] or res["disk_checkpoint_files"] != 0:
        raise SystemExit(1)
