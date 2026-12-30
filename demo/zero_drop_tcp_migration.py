import hashlib
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
NTCR_EXE = REPO_ROOT / "target" / "release" / "ntcr.exe"


def _resolve_node_exe() -> pathlib.Path:
    ov = os.environ.get("WINCR_NODE", "").strip()
    if ov and pathlib.Path(ov).is_file():
        return pathlib.Path(ov).resolve()
    found = shutil.which("node")
    if found and pathlib.Path(found).is_file() and pathlib.Path(found).stat().st_size > 0:
        return pathlib.Path(found).resolve()
    fb = pathlib.Path(r"C:\Program Files\nodejs\node.exe")
    if fb.is_file():
        return fb
    raise RuntimeError("node.exe not found on PATH")


NODE_EXE = _resolve_node_exe()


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
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def send_line_recv_json(sock, reader, text):
    t0 = time.perf_counter()
    sock.sendall((text + "\n").encode("utf-8"))
    raw = reader.readline()
    if not raw:
        raise RuntimeError("External TCP socket unexpectedly closed")
    ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return json.loads(raw.decode("utf-8")), ms


def run_zero_drop_tcp_migration(verbose=True):
    ensure_built()
    proxy_port = pick_free_port()
    backend_port = pick_free_port()
    while backend_port == proxy_port:
        backend_port = pick_free_port()

    ctl_pipe = f"ntcr_demo_proxy_{os.getpid()}_{int(time.time() * 1000)}"

    with tempfile.TemporaryDirectory(prefix="ntcr_zero_drop_tcp_") as raw_tmp:
        ws = pathlib.Path(raw_tmp)
        srv_js = ws / "session_engine.js"
        srv_js.write_text(
            "\n".join(
                [
                    "const net = require('net');",
                    "const crypto = require('crypto');",
                    "const fs = require('fs');",
                    "const table = new BigUint64Array(2 * 1024 * 1024);",
                    "for (let i = 0; i < table.length; i += 128) table[i] = BigInt(i * 2654435761);",
                    "let seq = 200;",
                    "let digest = '4c19e08a';",
                    "let cachedPid = process.pid;",
                    "let refreshedAfterRestore = false;",
                    "function osPid() {",
                    "  if (!refreshedAfterRestore && fs.existsSync('rewound.flag')) {",
                    "    refreshedAfterRestore = true;",
                    "    cachedPid = Number(process.report.getReport().header.processId);",
                    "  }",
                    "  return cachedPid;",
                    "}",
                    "const srv = net.createServer((sock) => {",
                    "  sock.setNoDelay(true);",
                    "  let buf = '';",
                    "  sock.on('data', (chunk) => {",
                    "    buf += chunk.toString('utf8');",
                    "    let idx;",
                    "    while ((idx = buf.indexOf('\\n')) !== -1) {",
                    "      const op = buf.slice(0, idx).trim();",
                    "      buf = buf.slice(idx + 1);",
                    "      if (!op) continue;",
                    "      seq += 1;",
                    "      if (op === 'POISON_STATE') {",
                    "        digest = 'corrupted_heap';",
                    "        sock.write(JSON.stringify({ pid: osPid(), seq, op, digest }) + '\\n');",
                    "        continue;",
                    "      }",
                    "      const salt = String(table[(seq * 64) % table.length]);",
                    "      if (op === 'COMMIT_BATCH_04' && global.gc) { global.gc(); }",
                    "      digest = crypto.createHash('sha256').update(digest + ':' + seq + ':' + op + ':' + salt).digest('hex').slice(0, 10);",
                    "      sock.write(JSON.stringify({ pid: osPid(), seq, op, digest }) + '\\n');",
                    "    }",
                    "  });",
                    "});",
                    f"srv.listen({backend_port}, '127.0.0.1', () => {{",
                    "  fs.writeFileSync('ready.flag', String(process.pid));",
                    "});",
                ]
            ),
            encoding="utf-8",
        )

        proxy_proc = subprocess.Popen(
            [
                str(NTCR_EXE),
                "proxy",
                "--listen",
                f"127.0.0.1:{proxy_port}",
                "--target",
                f"127.0.0.1:{backend_port}",
                "--ctl-pipe",
                ctl_pipe,
            ],
            cwd=str(REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        rest_pid = 0
        orig_pid = 0
        client = None
        try:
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
                    str(NODE_EXE),
                    "--expose-gc",
                    str(srv_js),
                ],
                cwd=str(REPO_ROOT),
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            t0 = time.perf_counter()
            while not (ws / "ready.flag").exists():
                if time.perf_counter() - t0 > 20.0:
                    raise RuntimeError("Node.js engine did not reach ready state")
                time.sleep(0.01)
            orig_pid = json.loads(launch_json.read_text(encoding="utf-8"))["launch"]["pid"]
            time.sleep(0.05)

            client = socket.create_connection(("127.0.0.1", proxy_port), timeout=10.0)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            reader = client.makefile("rb")
            fd_before = client.fileno()
            tuple_before = (client.getsockname(), client.getpeername())

            if verbose:
                print(
                    f"client socket connected once  fd={fd_before}  "
                    f"local={tuple_before[0][0]}:{tuple_before[0][1]}  peer={tuple_before[1][0]}:{tuple_before[1][1]}"
                )

            tx_log = []
            for op in ("AUTH_HANDSHAKE", "COMMIT_BATCH_01", "COMMIT_BATCH_02"):
                payload, ms = send_line_recv_json(client, reader, op)
                tx_log.append(
                    {
                        "seq": payload["seq"],
                        "pid": payload["pid"],
                        "digest": payload["digest"],
                        "op": payload["op"],
                        "ms": ms,
                    }
                )
                if verbose:
                    print(
                        f"  tx={payload['seq']}  backend_pid={payload['pid']}  "
                        f"state={payload['digest']}  op={payload['op']}  {ms:.1f}ms"
                    )

            clean_seq = payload["seq"]
            clean_digest = payload["digest"]

            ckpt_path = ws / "live_session.ntcr"
            ckpt_rec_path = ws / "ckpt.json"
            subprocess.run(
                [
                    str(NTCR_EXE),
                    "ckpt",
                    "--pid",
                    str(orig_pid),
                    "--out",
                    str(ckpt_path),
                    "--receipt",
                    str(ckpt_rec_path),
                ],
                cwd=str(REPO_ROOT),
                check=True,
                capture_output=True,
            )

            ckpt_rec = json.loads(ckpt_rec_path.read_text(encoding="utf-8"))
            ckpt_mib = round(ckpt_rec["file_bytes"] / (1024.0 * 1024.0), 1)
            ckpt_freeze_ms = round(ckpt_rec["suspend_freeze_us"] / 1000.0, 1)

            poison, poison_ms = send_line_recv_json(client, reader, "POISON_STATE")
            ms = poison_ms
            if verbose:
                print(
                    f"  tx={poison['seq']}  backend_pid={poison['pid']}  "
                    f"state={poison['digest']}  op={poison['op']}  {ms:.1f}ms"
                )

            subprocess.run(["taskkill", "/F", "/PID", str(orig_pid)], capture_output=True)
            time.sleep(0.05)

            client.sendall(b"QUEUED_DURING_BACKEND_OUTAGE\n")
            if verbose:
                print(
                    f"  [backend pid={orig_pid} terminated] client transmitted 29 bytes on live socket fd={client.fileno()}"
                )

            (ws / "rewound.flag").write_text("1", encoding="utf-8")
            rest_json = ws / "restore.json"
            t_rest = time.perf_counter()
            subprocess.run(
                [
                    str(NTCR_EXE),
                    "restore",
                    str(ckpt_path),
                    "--workspace",
                    str(ws),
                    "--strict-fidelity",
                    "--tcp-proxy-pipe",
                    ctl_pipe,
                    "--receipt",
                    str(rest_json),
                ],
                cwd=str(REPO_ROOT),
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            rewound_raw = reader.readline()
            handoff_ms = round((time.perf_counter() - t_rest) * 1000.0, 1)
            rewound = json.loads(rewound_raw.decode("utf-8"))
            rest_pid = rewound["pid"]
            if verbose:
                print(
                    f"  tx={rewound['seq']}  backend_pid={rewound['pid']}  "
                    f"state={rewound['digest']}  op={rewound['op']}  handoff={handoff_ms:.1f}ms"
                )

            cont, ms = send_line_recv_json(client, reader, "COMMIT_BATCH_04")
            if verbose:
                print(
                    f"  tx={cont['seq']}  backend_pid={cont['pid']}  "
                    f"state={cont['digest']}  op={cont['op']}  {ms:.1f}ms"
                )

            rest_receipt = json.loads(rest_json.read_text(encoding="utf-8"))["restore"]
            expected_seq = clean_seq + 1
            table_len = 2 * 1024 * 1024
            slot_idx = (expected_seq * 64) % table_len
            expected_salt = str(
                (slot_idx * 2654435761) if (slot_idx % 128 == 0) else 0
            )
            expected_digest = hashlib.sha256(
                f"{clean_digest}:{expected_seq}:QUEUED_DURING_BACKEND_OUTAGE:{expected_salt}".encode(
                    "utf-8"
                )
            ).hexdigest()[:10]

            fd_after = client.fileno()
            tuple_after = (client.getsockname(), client.getpeername())

            if fd_before != fd_after or tuple_before != tuple_after:
                raise AssertionError("External client socket descriptor or 4-tuple changed")
            if rest_pid == orig_pid:
                raise AssertionError("Expected new Windows PID after backend crash recovery")
            if rest_pid != rest_receipt["restored_pid"]:
                raise AssertionError(
                    f"Reported backend PID {rest_pid} did not match restore receipt PID {rest_receipt['restored_pid']}"
                )
            if rewound["seq"] != expected_seq:
                raise AssertionError(f"Expected rewound sequence {expected_seq}, got {rewound['seq']}")
            if rewound["digest"] != expected_digest or rewound["digest"] == poison["digest"]:
                raise AssertionError(
                    f"Expected rewound digest {expected_digest}, got {rewound['digest']}"
                )

            summary = {
                "client_fd": fd_after,
                "client_addr": f"{tuple_after[0][0]}:{tuple_after[0][1]}",
                "proxy_addr": f"{tuple_after[1][0]}:{tuple_after[1][1]}",
                "client_reconnects": 0,
                "orig_pid": orig_pid,
                "restored_pid": rest_pid,
                "ckpt_mib": ckpt_mib,
                "ckpt_freeze_ms": ckpt_freeze_ms,
                "cow_extents_mapped": rest_receipt["cow_extents_mapped"],
                "tx_log": tx_log,
                "poison_tx": {
                    "seq": poison["seq"],
                    "pid": poison["pid"],
                    "digest": poison["digest"],
                    "op": poison["op"],
                    "ms": poison_ms,
                },
                "rewound_tx": {
                    "seq": rewound["seq"],
                    "pid": rewound["pid"],
                    "digest": rewound["digest"],
                    "op": rewound["op"],
                    "ms": handoff_ms,
                },
                "cont_tx": {
                    "seq": cont["seq"],
                    "pid": cont["pid"],
                    "digest": cont["digest"],
                    "op": cont["op"],
                    "ms": ms,
                },
                "checkpoint_seq": clean_seq,
                "checkpoint_digest": clean_digest,
                "rewound_seq": rewound["seq"],
                "rewound_digest": rewound["digest"],
                "final_seq": cont["seq"],
                "handoff_ms": handoff_ms,
            }
            if verbose:
                print(
                    f"\nVerified zero-drop TCP migration | fd={fd_after} (0 reconnects) | "
                    f"old_pid={orig_pid} new_pid={rest_pid} | handoff={handoff_ms:.1f} ms | "
                    f"rewound seq={rewound['seq']} state={rewound['digest']}"
                )
            return summary
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
            if orig_pid:
                subprocess.run(["taskkill", "/F", "/PID", str(orig_pid)], capture_output=True)
            if rest_pid:
                subprocess.run(["taskkill", "/F", "/PID", str(rest_pid)], capture_output=True)
            proxy_proc.terminate()
            try:
                proxy_proc.wait(timeout=3.0)
            except Exception:
                proxy_proc.kill()


if __name__ == "__main__":
    run_zero_drop_tcp_migration(verbose=True)
