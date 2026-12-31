import json
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "python"))

import wincr


class WinCrPythonSdkTests(unittest.TestCase):
    def test_self_checkpoint_and_four_way_fork_from_plain_python(self):
        with tempfile.TemporaryDirectory() as td:
            ws = pathlib.Path(td)
            script = ws / "self_fork_job.py"
            out_dir = ws / "branch_outputs"
            out_dir.mkdir(parents=True, exist_ok=True)
            summary_file = ws / "parent_summary.json"
            pkg_root = str(ROOT / "python")

            script.write_text(
                "\n".join(
                    [
                        "import json, os, pathlib, sys",
                        f"sys.path.insert(0, {pkg_root!r})",
                        "import wincr",
                        "table = [i * 3 + 7 for i in range(50000)]",
                        "expected_sum = sum(table)",
                        f"ws = pathlib.Path({str(ws)!r})",
                        f"out_dir = pathlib.Path({str(out_dir)!r})",
                        "snap = wincr.checkpoint(ws / 'ready')",
                        "if not snap.restored:",
                        "    branches = wincr.fork(ws / 'ready', branches=4, out_dir=ws / 'forks', wait_ms=10000)",
                        "    info = {'parent_pid': os.getpid(), 'branches': [{'id': b.branch_id, 'pid': b.pid, 'rc': b.exit_code} for b in branches]}",
                        f"    pathlib.Path({str(summary_file)!r}).write_text(json.dumps(info), encoding='utf-8')",
                        "else:",
                        "    idx = wincr.fork_index()",
                        "    rec = {'pid': os.getpid(), 'index': idx, 'branch_id': wincr.branch_id(), 'sum_ok': sum(table) == expected_sum}",
                        "    (out_dir / f'worker_{idx}.json').write_text(json.dumps(rec), encoding='utf-8')",
                    ]
                ),
                encoding="utf-8",
            )

            proc = subprocess.run(
                [sys.executable, "-u", str(script)],
                cwd=str(ws),
                capture_output=True,
                text=True,
                timeout=45,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
            parent_info = json.loads(summary_file.read_text(encoding="utf-8"))
            self.assertEqual(len(parent_info["branches"]), 4)
            seen_pids = {parent_info["parent_pid"]}

            for idx in range(4):
                wfile = out_dir / f"worker_{idx}.json"
                self.assertTrue(wfile.is_file(), f"missing {wfile}")
                wrec = json.loads(wfile.read_text(encoding="utf-8"))
                self.assertEqual(wrec["index"], idx)
                self.assertTrue(wrec["sum_ok"])
                self.assertNotIn(wrec["pid"], seen_pids)
                seen_pids.add(wrec["pid"])

            meta = wincr.inspect(ws / "ready", verify_payloads=True)
            self.assertGreaterEqual(meta["version"], 4)

    def test_launch_incremental_checkpoint_and_restore(self):
        with tempfile.TemporaryDirectory() as td:
            ws = pathlib.Path(td)
            worker = ws / "launched_worker.py"
            worker.write_text(
                "\n".join(
                    [
                        "import json, os, pathlib, time",
                        "acc = sum(i * i for i in range(40000))",
                        "pathlib.Path('phase1.ready').write_text('1', encoding='utf-8')",
                        "while not pathlib.Path('advance.flag').is_file():",
                        "    time.sleep(0.015)",
                        "acc += 999",
                        "pathlib.Path('phase2.ready').write_text('1', encoding='utf-8')",
                        "while not pathlib.Path('finish.flag').is_file():",
                        "    time.sleep(0.015)",
                        "pathlib.Path('done.json').write_text(json.dumps({'pid': os.getpid(), 'acc': acc}), encoding='utf-8')",
                    ]
                ),
                encoding="utf-8",
            )

            launched = wincr.launch([sys.executable, "-u", str(worker)], cwd=ws)
            killed = False
            try:
                t0 = time.monotonic()
                while not (ws / "phase1.ready").is_file():
                    self.assertLess(time.monotonic() - t0, 15.0)
                    time.sleep(0.02)

                base_snap = wincr.checkpoint(ws / "base.ckpt", pid=launched.pid)
                self.assertFalse(base_snap.restored)
                self.assertGreater(base_snap.file_size, 0)

                (ws / "advance.flag").write_text("1", encoding="utf-8")
                t1 = time.monotonic()
                while not (ws / "phase2.ready").is_file():
                    self.assertLess(time.monotonic() - t1, 15.0)
                    time.sleep(0.02)

                inc_snap = wincr.checkpoint(
                    ws / "step2.ckpt",
                    pid=launched.pid,
                    parent=ws / "base.ckpt",
                    kill=True,
                )
                killed = True
                self.assertLess(inc_snap.file_size, base_snap.file_size)

                (ws / "finish.flag").write_text("1", encoding="utf-8")
                restored = wincr.restore(ws / "step2.ckpt", workspace=ws, wait_ms=10000)
                self.assertEqual(restored.exit_code, 0)
                self.assertNotEqual(restored.pid, launched.pid)

                done = json.loads((ws / "done.json").read_text(encoding="utf-8"))
                self.assertEqual(done["pid"], restored.pid)
                self.assertEqual(done["acc"], sum(i * i for i in range(40000)) + 999)
            finally:
                if not killed:
                    subprocess.run(
                        ["taskkill", "/F", "/PID", str(launched.pid)],
                        capture_output=True,
                    )


if __name__ == "__main__":
    unittest.main()
