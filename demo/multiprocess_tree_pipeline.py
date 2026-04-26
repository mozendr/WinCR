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


def run_multiprocess_tree_pipeline(verbose=True):
    ensure_built()
    shm_tag = f"NtCrDemoTree_{os.getpid()}_{int(time.time() * 1000)}"

    with tempfile.TemporaryDirectory(prefix="ntcr_tree_demo_") as raw_tmp:
        ws = pathlib.Path(raw_tmp)

        (ws / "stage_producer.py").write_text(
            "\n".join(
                [
                    "import ctypes, json, pathlib, socket, struct, sys, time",
                    "from multiprocessing import shared_memory",
                    "ws = pathlib.Path('.')",
                    "k32 = ctypes.WinDLL('kernel32')",
                    "k32.GetCurrentProcessId.restype = ctypes.c_uint32",
                    "vpid_0 = int(k32.GetCurrentProcessId())",
                    "shm = shared_memory.SharedMemory(name=sys.argv[1], create=False)",
                    "struct.pack_into('<QQ', shm.buf, 0, 0xCAFEBABE12345678, 100)",
                    "sock = socket.create_connection(('127.0.0.1', int(sys.argv[2])), timeout=5.0)",
                    "sys.stdout.buffer.write(b'PIPE_INFLIGHT_BATCH_01\\n')",
                    "sys.stdout.buffer.flush()",
                    "sock.sendall(b'TCP_INFLIGHT_CTRL_01\\n')",
                    "ws.joinpath('prod.ready').write_text(str(vpid_0))",
                    "while not ws.joinpath('resume.go').exists():",
                    "    time.sleep(0.01)",
                    "struct.pack_into('<Q', shm.buf, 64, 0x0DDC0FFEE0DDF00D)",
                    "sys.stdout.buffer.write(b'PIPE_POST_THAW_BATCH_02\\n')",
                    "sys.stdout.buffer.flush()",
                    "sock.sendall(b'TCP_POST_THAW_CTRL_02\\n')",
                    "ack = sock.recv(64).decode('utf-8').strip()",
                    "vpid_1 = int(k32.GetCurrentProcessId())",
                    "ws.joinpath('prod_report.json').write_text(json.dumps({'vpid_before': vpid_0, 'vpid_after': vpid_1, 'ack': ack}))",
                    "sock.close()",
                    "shm.close()",
                ]
            ),
            encoding="utf-8",
        )

        (ws / "stage_consumer.py").write_text(
            "\n".join(
                [
                    "import ctypes, json, pathlib, socket, struct, sys, time",
                    "from multiprocessing import shared_memory",
                    "ws = pathlib.Path('.')",
                    "k32 = ctypes.WinDLL('kernel32')",
                    "k32.GetCurrentProcessId.restype = ctypes.c_uint32",
                    "vpid_0 = int(k32.GetCurrentProcessId())",
                    "shm = shared_memory.SharedMemory(name=sys.argv[1], create=False)",
                    "ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
                    "ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
                    "ls.bind(('127.0.0.1', 0))",
                    "ws.joinpath('cons.port').write_text(str(ls.getsockname()[1]))",
                    "ls.listen(2)",
                    "peer, _ = ls.accept()",
                    "ls.close()",
                    "ws.joinpath('cons.ready').write_text(str(vpid_0))",
                    "while not ws.joinpath('resume.go').exists():",
                    "    time.sleep(0.01)",
                    "p1 = sys.stdin.buffer.readline().decode('utf-8').strip()",
                    "p2 = sys.stdin.buffer.readline().decode('utf-8').strip()",
                    "tbuf = b''",
                    "while tbuf.count(b'\\n') < 2:",
                    "    c = peer.recv(256)",
                    "    if not c:",
                    "        break",
                    "    tbuf += c",
                    "peer.sendall(b'PIPELINE_COMMITTED\\n')",
                    "deadline = time.time() + 5.0",
                    "while struct.unpack_from('<Q', shm.buf, 64)[0] != 0x0DDC0FFEE0DDF00D and time.time() < deadline:",
                    "    time.sleep(0.01)",
                    "magic0, counter0 = struct.unpack_from('<QQ', shm.buf, 0)",
                    "live_post = struct.unpack_from('<Q', shm.buf, 64)[0]",
                    "vpid_1 = int(k32.GetCurrentProcessId())",
                    "tlines = [x.strip() for x in tbuf.decode('utf-8').splitlines() if x.strip()]",
                    "ws.joinpath('cons_report.json').write_text(json.dumps({",
                    "    'vpid_before': vpid_0,",
                    "    'vpid_after': vpid_1,",
                    "    'pipe_frames': [p1, p2],",
                    "    'tcp_frames': tlines,",
                    "    'shm_magic': hex(magic0),",
                    "    'shm_live_mutation': hex(live_post),",
                    "}))",
                    "peer.close()",
                    "shm.close()",
                ]
            ),
            encoding="utf-8",
        )

        coord_script = ws / "coordinator.py"
        coord_script.write_text(
            "\n".join(
                [
                    "import ctypes, json, os, pathlib, subprocess, sys, time",
                    "from multiprocessing import shared_memory",
                    "ws = pathlib.Path('.')",
                    "shm_name = sys.argv[1]",
                    "k32 = ctypes.WinDLL('kernel32')",
                    "k32.GetCurrentProcessId.restype = ctypes.c_uint32",
                    "vpid_0 = int(k32.GetCurrentProcessId())",
                    "shm = shared_memory.SharedMemory(name=shm_name, create=True, size=65536)",
                    "r_fd, w_fd = os.pipe()",
                    "os.set_inheritable(r_fd, True)",
                    "os.set_inheritable(w_fd, True)",
                    "p_cons = subprocess.Popen([sys.executable, '-u', 'stage_consumer.py', shm_name], stdin=r_fd, close_fds=False)",
                    "os.close(r_fd)",
                    "while not ws.joinpath('cons.port').exists():",
                    "    time.sleep(0.01)",
                    "port = ws.joinpath('cons.port').read_text().strip()",
                    "p_prod = subprocess.Popen([sys.executable, '-u', 'stage_producer.py', shm_name, port], stdout=w_fd, close_fds=False)",
                    "os.close(w_fd)",
                    "while not (ws.joinpath('prod.ready').exists() and ws.joinpath('cons.ready').exists()):",
                    "    time.sleep(0.01)",
                    "ws.joinpath('tree.ready').write_text(json.dumps({'coord': vpid_0, 'prod': p_prod.pid, 'cons': p_cons.pid}))",
                    "rc_prod = p_prod.wait()",
                    "rc_cons = p_cons.wait()",
                    "vpid_1 = int(k32.GetCurrentProcessId())",
                    "shm.close()",
                    "try:",
                    "    shm.unlink()",
                    "except Exception:",
                    "    pass",
                    "ws.joinpath('coord_report.json').write_text(json.dumps({",
                    "    'vpid_before': vpid_0,",
                    "    'vpid_after': vpid_1,",
                    "    'rc_prod': rc_prod,",
                    "    'rc_cons': rc_cons,",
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
                str(coord_script),
                shm_tag,
            ],
            cwd=str(REPO_ROOT),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        t0 = time.perf_counter()
        while not (ws / "tree.ready").exists():
            if time.perf_counter() - t0 > 20.0:
                raise RuntimeError("3-process pipeline did not become ready")
            time.sleep(0.015)
        time.sleep(0.08)

        pids_meta = json.loads((ws / "tree.ready").read_text(encoding="utf-8"))
        orig_pids = [pids_meta["coord"], pids_meta["prod"], pids_meta["cons"]]
        if verbose:
            print(
                f"live 3-process tree online  coord={orig_pids[0]}  "
                f"producer={orig_pids[1]}  consumer={orig_pids[2]}"
            )

        tree_dir = ws / "tree_ckpt"
        ckpt_rec_path = ws / "ckpt_tree.json"
        t_ck = time.perf_counter()
        subprocess.run(
            [
                str(NTCR_EXE),
                "ckpt-tree",
                "--pid",
                str(orig_pids[0]),
                "--out-dir",
                str(tree_dir),
                "--receipt",
                str(ckpt_rec_path),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )
        ckpt_ms = round((time.perf_counter() - t_ck) * 1000.0, 1)
        ckpt_nodes = json.loads(ckpt_rec_path.read_text(encoding="utf-8"))

        for pid in orig_pids:
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
        time.sleep(0.05)

        (ws / "resume.go").write_text("1", encoding="utf-8")
        rest_rec_path = ws / "restore_tree.json"
        t_rest = time.perf_counter()
        subprocess.run(
            [
                str(NTCR_EXE),
                "restore-tree",
                str(tree_dir),
                "--virtualize-pid",
                "--receipt",
                str(rest_rec_path),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )
        restore_ms = round((time.perf_counter() - t_rest) * 1000.0, 1)
        rest_nodes = json.loads(rest_rec_path.read_text(encoding="utf-8"))
        rest_pids = [n["restored_pid"] for n in rest_nodes]

        t_done = time.perf_counter()
        while not (
            (ws / "coord_report.json").exists()
            and (ws / "cons_report.json").exists()
            and (ws / "prod_report.json").exists()
        ):
            if time.perf_counter() - t_done > 20.0:
                raise RuntimeError("Restored 3-process tree did not complete pipeline")
            time.sleep(0.02)

        coord_rep = json.loads((ws / "coord_report.json").read_text(encoding="utf-8"))
        prod_rep = json.loads((ws / "prod_report.json").read_text(encoding="utf-8"))
        cons_rep = json.loads((ws / "cons_report.json").read_text(encoding="utf-8"))

        if coord_rep["rc_prod"] != 0 or coord_rep["rc_cons"] != 0:
            raise AssertionError(f"Parent wait failed on restored children: {coord_rep}")
        if coord_rep["vpid_before"] != coord_rep["vpid_after"]:
            raise AssertionError("Virtual PID drifted across restore-tree")
        if cons_rep["pipe_frames"] != ["PIPE_INFLIGHT_BATCH_01", "PIPE_POST_THAW_BATCH_02"]:
            raise AssertionError(f"Pipe buffer loss: {cons_rep['pipe_frames']}")
        if cons_rep["tcp_frames"] != ["TCP_INFLIGHT_CTRL_01", "TCP_POST_THAW_CTRL_02"]:
            raise AssertionError(f"P2P TCP buffer loss: {cons_rep['tcp_frames']}")
        if cons_rep["shm_live_mutation"] != "0xddc0ffee0ddf00d":
            raise AssertionError(f"Shared section live page sharing failed: {cons_rep}")

        if verbose:
            print(f"  ckpt-tree ({len(ckpt_nodes)} nodes): {ckpt_ms:.1f} ms (terminated all 3 OS PIDs)")
            print(
                f"  restore-tree ({len(rest_nodes)} nodes): {restore_ms:.1f} ms "
                f"(new OS PIDs {rest_pids}, virtual PIDs preserved: {orig_pids})"
            )
            print(f"  CreatePipe frames   : {cons_rep['pipe_frames']}")
            print(f"  P2P TCP frames      : {cons_rep['tcp_frames']} (ack={prod_rep['ack']})")
            print(
                f"  Shared Section view : pre={cons_rep['shm_magic']}  "
                f"post_thaw_shared={cons_rep['shm_live_mutation']}"
            )
            print(
                f"  Parent child.wait() : producer={coord_rep['rc_prod']}  consumer={coord_rep['rc_cons']}"
            )

        return {
            "orig_pids": orig_pids,
            "restored_pids": rest_pids,
            "ckpt_tree_ms": ckpt_ms,
            "restore_tree_ms": restore_ms,
            "pipe_frames": cons_rep["pipe_frames"],
            "tcp_frames": cons_rep["tcp_frames"],
            "shared_section_verified": True,
        }


if __name__ == "__main__":
    run_multiprocess_tree_pipeline(verbose=True)
