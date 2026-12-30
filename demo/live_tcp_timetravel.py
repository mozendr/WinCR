import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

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


def http_call(port, path, timeout=1.5):
    t0 = time.perf_counter()
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return resp.status, data, ms


def run_live_tcp_timetravel(verbose=True):
    ensure_built()
    port = pick_free_port()
    with tempfile.TemporaryDirectory(prefix="ntcr_tcp_tt_") as raw_tmp:
        ws = pathlib.Path(raw_tmp)
        srv_js = ws / "tx_engine.js"
        srv_js.write_text(
            "\n".join(
                [
                    "const http = require('http');",
                    "const crypto = require('crypto');",
                    "const fs = require('fs');",
                    "const table = new BigUint64Array(4 * 1024 * 1024);",
                    "for (let i = 0; i < table.length; i += 256) table[i] = BigInt(i * 2654435761);",
                    "const graph = Array.from({length: 60000}, (_, i) => ({id: i, w: (i * 31) & 1023}));",
                    "const keys = [];",
                    "for (let k = 0; k < 1600; k++) keys.push(crypto.pbkdf2Sync('k' + k, 'ntcr', 1800, 32, 'sha256'));",
                    "let seq = 100;",
                    "let state = '9f02a4b1';",
                    "let cachedPid = process.pid;",
                    "let checkedRestore = false;",
                    "function livePid() {",
                    "  if (!checkedRestore && fs.existsSync('restored.flag')) {",
                    "    checkedRestore = true;",
                    "    if (process.report && process.report.getReport) {",
                    "      cachedPid = Number(process.report.getReport().header.processId);",
                    "    }",
                    "  }",
                    "  return cachedPid;",
                    "}",
                    "const srv = http.createServer((req, res) => {",
                    "  if (req.url === '/poison') {",
                    "    seq += 1;",
                    "    state = 'corrupted';",
                    "    const out = JSON.stringify({pid: livePid(), tx: seq, state: state, fault: 'heap_fault'});",
                    "    res.writeHead(500, {'Content-Type': 'application/json', 'Connection': 'close'});",
                    "    res.end(out, () => setTimeout(() => process.exit(222), 15));",
                    "    return;",
                    "  }",
                    "  seq += 1;",
                    "  state = crypto.createHash('sha256').update(state + ':' + seq + ':' + String(table[seq * 64])).digest('hex').slice(0, 8);",
                    "  res.writeHead(200, {'Content-Type': 'application/json'});",
                    "  res.end(JSON.stringify({pid: livePid(), tx: seq, state: state}));",
                    "});",
                    f"srv.listen({port}, '127.0.0.1', () => {{",
                    "  fs.writeFileSync('ready.flag', String(process.pid));",
                    "});",
                ]
            ),
            encoding="utf-8",
        )

        launch_json = ws / "launch.json"
        t_boot = time.perf_counter()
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
                str(srv_js),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        while not (ws / "ready.flag").exists():
            if time.perf_counter() - t_boot > 20.0:
                raise RuntimeError("Timed out starting Node.js transaction engine")
            time.sleep(0.01)
        cold_boot_ms = int((time.perf_counter() - t_boot) * 1000)
        orig_pid = json.loads(launch_json.read_text(encoding="utf-8"))["launch"]["pid"]
        time.sleep(0.06)

        base_ntcr = ws / "base.ntcr"
        base_rec_file = ws / "base_ckpt.json"
        subprocess.run(
            [
                str(NTCR_EXE),
                "ckpt",
                "--pid",
                str(orig_pid),
                "--out",
                str(base_ntcr),
                "--receipt",
                str(base_rec_file),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )

        client_lines = []
        for _ in range(3):
            code, payload, ms = http_call(port, "/tx")
            line = f"{code}  pid={payload['pid']}  tx={payload['tx']}  state={payload['state']}  {ms:.1f}ms"
            client_lines.append(line)
            if verbose:
                print(line)

        delta_ntcr = ws / "tx103.ntcr"
        delta_rec_file = ws / "delta_ckpt.json"
        t_ck = time.perf_counter()
        subprocess.run(
            [
                str(NTCR_EXE),
                "ckpt",
                "--pid",
                str(orig_pid),
                "--parent",
                str(base_ntcr),
                "--out",
                str(delta_ntcr),
                "--receipt",
                str(delta_rec_file),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )
        delta_wall_ms = int((time.perf_counter() - t_ck) * 1000)
        delta_rec = json.loads(delta_rec_file.read_text(encoding="utf-8"))
        delta_bytes = delta_ntcr.stat().st_size
        base_bytes = base_ntcr.stat().st_size

        code, tx104_pre, ms = http_call(port, "/tx")
        line104 = f"{code}  pid={tx104_pre['pid']}  tx={tx104_pre['tx']}  state={tx104_pre['state']}  {ms:.1f}ms"
        client_lines.append(line104)
        if verbose:
            print(line104)

        try:
            http_call(port, "/poison")
        except urllib.error.HTTPError as exc:
            err_body = json.loads(exc.read().decode("utf-8"))
            pline = f"500  pid={err_body['pid']}  tx={err_body['tx']}  state={err_body['state']}  fault (exit 222)"
            client_lines.append(pline)
            if verbose:
                print(pline)

        time.sleep(0.08)
        subprocess.run(["taskkill", "/F", "/PID", str(orig_pid)], capture_output=True)

        try:
            http_call(port, "/tx", timeout=0.3)
        except Exception as exc:
            refused_line = f"err  connect 127.0.0.1:{port} failed ({exc})"
            client_lines.append(refused_line)
            if verbose:
                print(refused_line)

        (ws / "restored.flag").write_text("1", encoding="utf-8")
        rest_json = ws / "restore.json"
        t_rest = time.perf_counter()
        subprocess.run(
            [
                str(NTCR_EXE),
                "restore",
                str(delta_ntcr),
                "--workspace",
                str(ws),
                "--receipt",
                str(rest_json),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        post_lines = []
        tx104_post = None
        restore_to_http_ms = 0
        for _ in range(100):
            try:
                code, payload, ms = http_call(port, "/tx", timeout=0.4)
                restore_to_http_ms = int((time.perf_counter() - t_rest) * 1000)
                tx104_post = payload
                rline = f"{code}  pid={payload['pid']}  tx={payload['tx']}  state={payload['state']}  {ms:.1f}ms"
                post_lines.append(rline)
                if verbose:
                    print(rline)
                break
            except Exception:
                time.sleep(0.01)

        if tx104_post is None:
            raise RuntimeError("Restored Node.js server did not respond on TCP port")

        for _ in range(2):
            code, payload, ms = http_call(port, "/tx")
            rline = f"{code}  pid={payload['pid']}  tx={payload['tx']}  state={payload['state']}  {ms:.1f}ms"
            post_lines.append(rline)
            if verbose:
                print(rline)

        rest_rec = json.loads(rest_json.read_text(encoding="utf-8"))
        expected_rest_pid = rest_rec.get("restored_pid") or rest_rec.get("restore", {}).get("restored_pid", 0)
        rest_pid = tx104_post["pid"]
        subprocess.run(["taskkill", "/F", "/PID", str(rest_pid)], capture_output=True)

        if expected_rest_pid and rest_pid != expected_rest_pid:
            raise AssertionError(f"Restored PID mismatch: HTTP={rest_pid} vs receipt={expected_rest_pid}")
        if rest_pid == orig_pid:
            raise AssertionError("Restored PID unexpectedly matched terminated PID")
        if tx104_post["tx"] != tx104_pre["tx"] or tx104_post["state"] != tx104_pre["state"]:
            raise AssertionError("Time-travel state hash mismatch after delta restore")

        summary = {
            "port": port,
            "orig_pid": orig_pid,
            "restored_pid": rest_pid,
            "cold_boot_ms": cold_boot_ms,
            "restore_to_http_ms": restore_to_http_ms,
            "base_mib": round(base_bytes / (1024.0 * 1024.0), 2),
            "delta_mib": round(delta_bytes / (1024.0 * 1024.0), 2),
            "dirty_pages": int(delta_rec["dirty_pages"]),
            "delta_wall_ms": delta_wall_ms,
            "pre_crash_lines": client_lines,
            "post_restore_lines": post_lines,
            "verified_tx104_hash": tx104_post["state"],
        }
        if verbose:
            print(
                f"\nVerified TCP time-travel on :{port} | old_pid={orig_pid} new_pid={rest_pid} | "
                f"delta={summary['delta_mib']} MiB | restore={restore_to_http_ms} ms (cold={cold_boot_ms} ms) | "
                f"tx=104 hash={summary['verified_tx104_hash']}"
            )
        return summary


if __name__ == "__main__":
    run_live_tcp_timetravel(verbose=True)
