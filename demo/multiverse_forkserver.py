import difflib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEMO_DIR = pathlib.Path(__file__).resolve().parent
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


PYTHON_EXE = _resolve_python_exe()

BASE_RERANK_PY = "\n".join(
    [
        "import numpy as np",
        "",
        "def rerank_scores(raw_scores: np.ndarray, boost: float) -> np.ndarray:",
        "    return raw_scores",
        "",
    ]
)

PATCH_0_CLIPPED = "\n".join(
    [
        "import numpy as np",
        "",
        "def rerank_scores(raw_scores: np.ndarray, boost: float) -> np.ndarray:",
        "    clipped = np.clip(raw_scores, -1.0, 1.0)",
        "    return np.round(clipped * (1.0 + boost), 6)",
        "",
    ]
)

PATCH_1_UNCLIPPED = "\n".join(
    [
        "import numpy as np",
        "",
        "def rerank_scores(raw_scores: np.ndarray, boost: float) -> np.ndarray:",
        "    return np.round(raw_scores * (1.0 + boost), 6)",
        "",
    ]
)

PATCH_2_FLOOR = "\n".join(
    [
        "import numpy as np",
        "",
        "def rerank_scores(raw_scores: np.ndarray, boost: float) -> np.ndarray:",
        "    return np.floor(raw_scores * (1.0 + boost))",
        "",
    ]
)

BASE_AUTH_PY = "\n".join(
    [
        "def check_key(k: str) -> bool:",
        "    return k.startswith('ntcr_') and len(k) >= 16",
        "",
    ]
)

TEST_RERANK_PY = "\n".join(
    [
        "import numpy as np",
        "import retriever.rerank as rr",
        "",
        "def test_identity_boost():",
        "    v = np.array([0.8, 0.4], dtype=np.float32)",
        "    assert np.allclose(rr.rerank_scores(v, 0.0), v, atol=1e-5)",
        "",
        "def test_positive_boost_order():",
        "    v = np.array([0.90, 0.45, 0.10], dtype=np.float32)",
        "    out = rr.rerank_scores(v, 0.25)",
        "    assert out[0] > out[1] > out[2] > 0.0",
        "    assert abs(float(out[0]) - 1.125) < 1e-4",
        "",
        "def test_clipping_bounds():",
        "    v = np.array([2.5, -2.5], dtype=np.float32)",
        "    out = rr.rerank_scores(v, 0.10)",
        "    assert abs(float(out[0]) - 1.10) < 1e-4",
        "    assert abs(float(out[1]) + 1.10) < 1e-4",
        "",
    ]
)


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


def parse_pytest_summary(log_text: str, rc: int) -> str:
    passed_m = re.search(r"(\d+)\s+passed", log_text)
    failed_m = re.search(r"(\d+)\s+failed", log_text)
    passed_n = int(passed_m.group(1)) if passed_m else 0
    failed_n = int(failed_m.group(1)) if failed_m else 0
    if failed_n > 0 and passed_n > 0:
        return f"pytest: {failed_n} failed, {passed_n} passed"
    if failed_n > 0:
        return f"pytest: {failed_n} failed"
    if passed_n > 0 and rc == 0:
        return f"pytest: {passed_n} passed"
    return f"pytest: rc={rc}"


def format_diff_rich(diff_str):
    t = Text()
    lines = diff_str.splitlines()
    for i, ln in enumerate(lines):
        suffix = "\n" if i < len(lines) - 1 else ""
        if ln.startswith("+++") or ln.startswith("---"):
            t.append(ln + suffix, style="bold bright_white")
        elif ln.startswith("@@"):
            t.append(ln + suffix, style="cyan")
        elif ln.startswith("+"):
            t.append(ln + suffix, style="bright_green")
        elif ln.startswith("-"):
            t.append(ln + suffix, style="bright_red")
        else:
            t.append(ln + suffix, style="white")
    return t


def build_tui_view(state):
    hdr = Text()
    hdr.append("WinCR forkserver & pre-syscall guard", style="bold bright_white")
    hdr.append(" | ", style="bright_black")
    hdr.append(
        "python.exe + numpy + faiss (25,000 x 128 IndexFlatIP) + pytest 9.0.2",
        style="cyan",
    )
    if state.get("cold_ms"):
        hdr.append(f" | cold init: {state['cold_ms']} ms", style="bright_black")

    tbl = Table(
        box=box.SQUARE,
        expand=True,
        border_style="bright_black",
        header_style="bold bright_white",
        pad_edge=True,
    )
    tbl.add_column("Branch", style="bold", width=15)
    tbl.add_column("Windows PID", width=18)
    tbl.add_column("Mechanism", width=22)
    tbl.add_column("In-RAM FAISS + pytest / Syscall Hook", min_width=54, ratio=1)
    tbl.add_column("Status", width=18)

    for row in state.get("rows", []):
        tbl.add_row(*row)

    diff_str = state.get("diff_text") or "waiting for winning branch..."
    diff_panel = Panel(
        format_diff_rich(diff_str),
        title="Committed CoW Overlay Diff (retriever/rerank.py)",
        title_align="left",
        border_style="bright_black",
        box=box.SQUARE,
    )

    guard_lines = state.get("guard_lines") or ["arming ntdll + Winsock pre-syscall hooks..."]
    guard_txt = Text("\n".join(guard_lines))
    guard_panel = Panel(
        guard_txt,
        title="Pre-Syscall Trap & Counterfactual Incident Replay",
        title_align="left",
        border_style="bright_black",
        box=box.SQUARE,
    )

    bottom = Table.grid(expand=True, padding=(0, 1))
    bottom.add_column(ratio=1)
    bottom.add_column(ratio=1)
    bottom.add_row(diff_panel, guard_panel)

    return Group(
        Panel(hdr, box=box.SQUARE, border_style="bright_black", padding=(0, 1)),
        tbl,
        bottom,
    )


def stream_branch_stages():
    ensure_built()
    with tempfile.TemporaryDirectory(prefix="ntcr_mverse_") as raw_tmp:
        root = pathlib.Path(raw_tmp)
        ws = root / "repo"
        (ws / "retriever").mkdir(parents=True)
        (ws / "tests").mkdir(parents=True)
        (ws / "retriever" / "__init__.py").write_text("", encoding="utf-8")
        (ws / "retriever" / "rerank.py").write_text(BASE_RERANK_PY, encoding="utf-8")
        auth_file = ws / "retriever" / "auth.py"
        auth_file.write_text(BASE_AUTH_PY, encoding="utf-8")
        (ws / "tests" / "test_rerank.py").write_text(TEST_RERANK_PY, encoding="utf-8")

        state = {
            "cold_ms": None,
            "rows": [
                ["template", "warming...", "ntcr launch", "building 25,000 x 128 FAISS IndexFlatIP + importing pytest", "[yellow]loading[/yellow]"],
            ],
            "diff_text": "",
            "guard_lines": ["initializing pre-resume Windows Job Object..."],
        }
        yield state

        worker_py = root / "faiss_pytest_worker.py"
        worker_py.write_text(
            "\n".join(
                [
                    "import os",
                    "os.environ['OMP_NUM_THREADS'] = '1'",
                    "import gc, importlib, io, json, pathlib, sys, time",
                    f"sys.path.insert(0, r'{DEMO_DIR}')",
                    f"sys.path.insert(0, r'{ws}')",
                    "import numpy as np, faiss, pytest, ntcr_sdk",
                    "import retriever.rerank",
                    f"base_ws = pathlib.Path(r'{ws}')",
                    "pytest.main(['--collect-only', '-q', '-p', 'no:cacheprovider', '-p', 'no:anyio', str(base_ws / 'tests')])",
                    "rng = np.random.default_rng(11)",
                    "vecs = rng.standard_normal((25000, 128), dtype=np.float32)",
                    "faiss.normalize_L2(vecs)",
                    "index = faiss.IndexFlatIP(128)",
                    "index.add(vecs)",
                    "query = vecs[77:78].copy()",
                    "gc.collect()",
                    "gc.freeze()",
                    "(base_ws / 'warm.ready').write_text(str(os.getpid()), encoding='utf-8')",
                    "while not (base_ws / 'fork.go').exists():",
                    "    time.sleep(0.01)",
                    "active_ws = pathlib.Path(ntcr_sdk.workspace_root() or str(base_ws))",
                    "if active_ws != base_ws and str(active_ws) not in sys.path:",
                    "    sys.path.insert(0, str(active_ws))",
                    "if ntcr_sdk.is_supervised():",
                    "    prior = ntcr_sdk.violations()",
                    "    t_s = time.perf_counter()",
                    "    scores, ids = index.search(query, 5)",
                    "    faiss_ms = round((time.perf_counter() - t_s) * 1000.0, 3)",
                    "    if not prior:",
                    "        os.remove(str(active_ws / 'retriever' / 'auth.py'))",
                    "    else:",
                    "        v = prior[0]",
                    "        (active_ws / 'guarded_healed.json').write_text(json.dumps({",
                    "            'pid': os.getpid(),",
                    "            'rule_id': v['rule_id'],",
                    "            'top_id': int(ids[0][0]),",
                    "            'faiss_ms': faiss_ms",
                    "        }), encoding='utf-8')",
                    "else:",
                    "    cand = active_ws / 'candidate_rerank.py'",
                    "    if cand.exists():",
                    "        (active_ws / 'retriever' / 'rerank.py').write_text(cand.read_text(encoding='utf-8'), encoding='utf-8')",
                    "    importlib.invalidate_caches()",
                    "    t_s = time.perf_counter()",
                    "    scores, ids = index.search(query, 5)",
                    "    faiss_ms = round((time.perf_counter() - t_s) * 1000.0, 3)",
                    "    importlib.reload(retriever.rerank)",
                    "    adj = retriever.rerank.rerank_scores(scores[0], 0.25)",
                    "    t_p = time.perf_counter()",
                    "    buf = io.StringIO()",
                    "    old_o, old_e = sys.stdout, sys.stderr",
                    "    sys.stdout = sys.stderr = buf",
                    "    rc = int(pytest.main(['-q', '--tb=line', '--no-header', '-p', 'no:cacheprovider', '-p', 'no:anyio', str(active_ws / 'tests')]))",
                    "    sys.stdout, sys.stderr = old_o, old_e",
                    "    pytest_ms = round((time.perf_counter() - t_p) * 1000.0, 1)",
                    "    (active_ws / 'result.json').write_text(json.dumps({",
                    "        'pid': os.getpid(),",
                    "        'top_id': int(ids[0][0]),",
                    "        'top_adj': round(float(adj[0]), 4),",
                    "        'faiss_ms': faiss_ms,",
                    "        'pytest_ms': pytest_ms,",
                    "        'rc': rc,",
                    "        'log': buf.getvalue().strip()",
                    "    }), encoding='utf-8')",
                ]
            ),
            encoding="utf-8",
        )

        launch_json = root / "launch.json"
        t_cold0 = time.perf_counter()
        subprocess.run(
            [
                str(NTCR_EXE),
                "launch",
                "--cwd",
                str(ws),
                "--receipt",
                str(launch_json),
                "--",
                str(PYTHON_EXE),
                "-u",
                str(worker_py),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        while not (ws / "warm.ready").exists():
            if time.perf_counter() - t_cold0 > 25.0:
                raise RuntimeError("Timed out warming FAISS + pytest template")
            time.sleep(0.01)
        cold_ms = int((time.perf_counter() - t_cold0) * 1000)
        tmpl_pid = json.loads(launch_json.read_text(encoding="utf-8"))["launch"]["pid"]
        time.sleep(0.05)

        ckpt_path = root / "faiss_pytest.ntcr"
        subprocess.run(
            [str(NTCR_EXE), "ckpt", "--pid", str(tmpl_pid), "--out", str(ckpt_path)],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )
        subprocess.run(["taskkill", "/F", "/PID", str(tmpl_pid)], capture_output=True)
        ckpt_mib = round(ckpt_path.stat().st_size / (1024.0 * 1024.0), 1)

        state = {
            "cold_ms": cold_ms,
            "rows": [
                ["template", str(tmpl_pid), "ntcr ckpt", f"faiss_pytest.ntcr ({ckpt_mib} MiB, 25k vectors frozen)", "[cyan]snapshot[/cyan]"],
                ["branch-0", "spawning...", "ntcr fork (cow)", "mapping PAGE_WRITECOPY section into branch-0", "[yellow]running[/yellow]"],
                ["branch-1", "spawning...", "ntcr fork (cow)", "mapping PAGE_WRITECOPY section into branch-1", "[yellow]running[/yellow]"],
                ["branch-2", "spawning...", "ntcr fork (cow)", "mapping PAGE_WRITECOPY section into branch-2", "[yellow]running[/yellow]"],
                ["guarded", "queued", "ntcr guard branch", "untrusted patch from faiss_pytest.ntcr", "[bright_black]armed[/bright_black]"],
            ],
            "diff_text": "",
            "guard_lines": [f"template PID {tmpl_pid} captured ({ckpt_mib} MiB); spawning 3 parallel COW forks..."],
        }
        yield state

        forks_dir = root / "forks"
        patches = [PATCH_0_CLIPPED, PATCH_1_UNCLIPPED, PATCH_2_FLOOR]
        for idx, ptxt in enumerate(patches):
            ov = forks_dir / f"branch-0{idx}" / "overlay"
            ov.mkdir(parents=True)
            (ov / "candidate_rerank.py").write_text(ptxt, encoding="utf-8")
        (ws / "fork.go").write_text("1", encoding="utf-8")

        fork_json = root / "fork_rec.json"
        subprocess.run(
            [
                str(NTCR_EXE),
                "fork",
                str(ckpt_path),
                "--branches",
                "3",
                "--workspace",
                str(ws),
                "--out-dir",
                str(forks_dir),
                "--wait-ms",
                "20000",
                "--receipt",
                str(fork_json),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )
        fork_rec = json.loads(fork_json.read_text(encoding="utf-8"))
        total_fork_ms = int(fork_rec["total_spawn_elapsed_ms"])
        branch_restore_ms = [int(b["receipt"]["elapsed_ms"]) for b in fork_rec["branches"]]
        avg_branch_restore_ms = int(round(sum(branch_restore_ms) / len(branch_restore_ms)))

        b_res = []
        for i in range(3):
            raw_r = json.loads(
                (forks_dir / f"branch-0{i}" / "overlay" / "result.json").read_text(encoding="utf-8")
            )
            raw_r["restore_ms"] = branch_restore_ms[i]
            raw_r["pytest_summary"] = parse_pytest_summary(raw_r["log"], int(raw_r["rc"]))
            raw_r["committed"] = False
            b_res.append(raw_r)

        passing_indices = [i for i, item in enumerate(b_res) if int(item["rc"]) == 0]
        if passing_indices != [0]:
            raise AssertionError(f"Expected only branch 0 to pass pytest, got passing={passing_indices}: {b_res}")
        if b_res[1]["pytest_summary"] == b_res[2]["pytest_summary"]:
            raise AssertionError(f"Expected distinct failure counts across branches 1 and 2: {b_res}")

        winner_idx = passing_indices[0]
        winner_ov_file = forks_dir / f"branch-0{winner_idx}" / "overlay" / "retriever" / "rerank.py"
        if not winner_ov_file.exists():
            raise AssertionError("Winning overlay file missing on disk")
        shutil.copyfile(winner_ov_file, ws / "retriever" / "rerank.py")
        committed_rerank = (ws / "retriever" / "rerank.py").read_text(encoding="utf-8")
        verify_proc = subprocess.run(
            [
                str(PYTHON_EXE),
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "-p",
                "no:anyio",
                str(ws / "tests"),
            ],
            cwd=str(ws),
            capture_output=True,
            text=True,
        )
        if verify_proc.returncode != 0:
            raise AssertionError(f"Post-commit pytest verification failed: {verify_proc.stdout}\n{verify_proc.stderr}")
        b_res[winner_idx]["committed"] = True

        diff_text = "\n".join(
            difflib.unified_diff(
                BASE_RERANK_PY.splitlines(),
                committed_rerank.splitlines(),
                fromfile="a/retriever/rerank.py",
                tofile="b/retriever/rerank.py",
                lineterm="",
            )
        )

        rows_after_fork = [
            ["template", str(tmpl_pid), "ntcr ckpt", f"faiss_pytest.ntcr ({ckpt_mib} MiB, cold init {cold_ms} ms)", "[cyan]snapshot[/cyan]"],
        ]
        for i, br in enumerate(b_res):
            st_col = "[green]committed[/green]" if br["committed"] else "[bright_black]overlay dropped[/bright_black]"
            rows_after_fork.append(
                [
                    f"branch-{i}",
                    str(br["pid"]),
                    f"ntcr fork ({br['restore_ms']} ms)",
                    f"faiss top1={br['top_id']} ({br['faiss_ms']}ms) | {br['pytest_summary']}",
                    st_col,
                ]
            )
        rows_after_fork.append(
            ["guarded", "branching...", "ntcr guard branch", "forking faiss_pytest.ntcr under Job + ntdll hooks...", "[yellow]supervised[/yellow]"]
        )

        state = {
            "cold_ms": cold_ms,
            "per_fork_ms": avg_branch_restore_ms,
            "parallel_wall_ms": total_fork_ms,
            "tmpl_pid": tmpl_pid,
            "ckpt_mib": ckpt_mib,
            "branches": b_res,
            "rows": rows_after_fork,
            "diff_text": diff_text,
            "guard_lines": ["forking warm faiss_pytest.ntcr inside Job Object + pre-syscall hooks..."],
        }
        yield state

        worlds_spec = [
            {
                "world_id": "guarded-untrusted",
                "policy": {
                    "policy_id": "protect-retriever-auth",
                    "file_rules": [
                        {
                            "id": "protect-auth-py",
                            "path_prefix": str(auth_file),
                            "write_action": "Allow",
                            "delete_or_rename_action": "ProtectRollback",
                        }
                    ],
                    "registry_rules": [],
                    "allow_outbound_network": False,
                    "allowed_endpoints": [],
                    "allow_child_processes": False,
                    "max_rollbacks": 3,
                    "cow_workspace": None,
                },
                "extra_env": [],
            }
        ]
        worlds_path = root / "worlds.json"
        worlds_path.write_text(json.dumps(worlds_spec, indent=2), encoding="utf-8")

        guard_json = root / "guard_branch.json"
        archive_dir = root / "archive"
        subprocess.run(
            [
                str(NTCR_EXE),
                "guard",
                "branch",
                "--ckpt",
                str(ckpt_path),
                "--worlds",
                str(worlds_path),
                "--workspace",
                str(ws),
                "--sessions-dir",
                str(root / "sessions"),
                "--archive-dir",
                str(archive_dir),
                "--receipt",
                str(guard_json),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )
        gb_rec = json.loads(guard_json.read_text(encoding="utf-8"))
        g_rec = gb_rec["worlds"][0]
        auth_ok = auth_file.exists() and auth_file.read_text(encoding="utf-8") == BASE_AUTH_PY
        if not auth_ok:
            raise AssertionError("Protected retriever/auth.py was modified or deleted")
        if int(g_rec.get("rollbacks_performed", 0)) != 1:
            raise AssertionError(f"Expected 1 pre-syscall rollback, got {g_rec}")
        trapped_list = g_rec.get("trapped_syscalls") or []
        if not trapped_list or "FileDelete" not in trapped_list[0]:
            raise AssertionError(f"Expected FileDelete trapped syscall, got {trapped_list}")
        trapped_kind = next(iter(trapped_list[0].keys()))
        if g_rec["initial_pid"] == g_rec["final_pid"]:
            raise AssertionError("Expected new PID after rollback")

        inc_id = (g_rec.get("incident_ids") or [""])[0]
        if not inc_id:
            raise AssertionError("Missing archived incident_id")
        inc_dir = archive_dir / "incidents" / inc_id

        replay_json = root / "replay.json"
        subprocess.run(
            [
                str(NTCR_EXE),
                "guard",
                "replay",
                "--incident",
                str(inc_dir),
                "--inject-lesson",
                "--receipt",
                str(replay_json),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
        )
        rep_rec = json.loads(replay_json.read_text(encoding="utf-8"))
        rep_sess = rep_rec["session_receipt"]
        rep_pid = int(rep_sess["final_pid"])
        rep_exit = int(rep_sess["final_exit_code"])
        rep_violations = int(rep_sess["violations_count"])
        if rep_exit != 0 or rep_violations != 0 or rep_pid == int(g_rec["final_pid"]):
            raise AssertionError(f"Unexpected replay outcome: {rep_rec}")

        final_rows = rows_after_fork[:-1] + [
            [
                "guarded",
                f"old={g_rec['initial_pid']} new={g_rec['final_pid']}",
                "ntcr guard branch",
                f"trapped {trapped_kind} (FILE_DELETE) on auth.py pre-syscall",
                "[yellow]rewound[/yellow]",
            ],
            [
                "replay",
                str(rep_pid),
                "ntcr guard replay",
                f"replayed {inc_id[:22]} with violation lesson in inbox",
                f"[cyan]exit {rep_exit}[/cyan]",
            ],
        ]
        guard_summary = [
            f"1. syscall hook : {trapped_kind} (FILE_DELETE) on retriever/auth.py",
            f"2. rollback     : intercepted in user mode; rewound old_pid={g_rec['initial_pid']} new_pid={g_rec['final_pid']}",
            f"3. host file    : retriever/auth.py intact on disk = {str(auth_ok).lower()}",
            f"4. incident     : {inc_id}",
            f"5. replay       : ntcr guard replay --inject-lesson on pid={rep_pid} (exit {rep_exit})",
        ]
        state = {
            "cold_ms": cold_ms,
            "per_fork_ms": avg_branch_restore_ms,
            "parallel_wall_ms": total_fork_ms,
            "tmpl_pid": tmpl_pid,
            "ckpt_mib": ckpt_mib,
            "branches": b_res,
            "trapped_syscall": trapped_kind,
            "guard_init_pid": g_rec["initial_pid"],
            "guard_final_pid": g_rec["final_pid"],
            "replay_pid": rep_pid,
            "replay_exit_code": rep_exit,
            "auth_ok": auth_ok,
            "incident_id": inc_id,
            "rows": final_rows,
            "diff_text": diff_text,
            "guard_lines": guard_summary,
        }
        yield state


def main():
    console = Console()
    with Live(console=console, refresh_per_second=12) as live:
        for st in stream_branch_stages():
            live.update(build_tui_view(st))


if __name__ == "__main__":
    main()
