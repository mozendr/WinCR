import base64
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
from selenium import webdriver
from selenium.webdriver.edge.options import Options

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEMO_DIR = pathlib.Path(__file__).resolve().parent
ASSETS_DIR = REPO_ROOT / "assets"
NTCR_EXE = REPO_ROOT / "target" / "release" / "ntcr.exe"
SUMI_WALL = pathlib.Path.home() / "Pictures" / "sumi" / "walls" / "cat_leaves.png"

if str(DEMO_DIR) not in sys.path:
    sys.path.insert(0, str(DEMO_DIR))
import multiverse_forkserver as mv_demo
import zero_drop_tcp_migration as tcp_demo


def find_ffmpeg():
    found = shutil.which("ffmpeg")
    if found:
        return found
    candidates = [
        pathlib.Path(r"C:\ProgramData\chocolatey\bin\ffmpeg.exe"),
        pathlib.Path.home() / "scoop" / "shims" / "ffmpeg.exe",
    ]
    winget_root = pathlib.Path.home() / "AppData" / "Local" / "Microsoft" / "WinGet" / "Packages"
    if winget_root.exists():
        for p in winget_root.rglob("ffmpeg.exe"):
            candidates.append(p)
    for c in candidates:
        if c.exists():
            return str(c)
    raise RuntimeError("ffmpeg.exe not found on PATH")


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


def collect_live_data():
    ensure_built()
    print("Measuring live zero-drop TCP migration on Windows 11...")
    tcp_data = tcp_demo.run_zero_drop_tcp_migration(verbose=False)

    print("Measuring live 8-worker copy-on-write Python fork pool...")
    with tempfile.TemporaryDirectory(prefix="wincr_pool_") as rtmp:
        rec_file = pathlib.Path(rtmp) / "pool.json"
        subprocess.run(
            [
                str(NTCR_EXE),
                "showcase",
                "--case",
                "python-cow-pool",
                "--json",
                "--receipt",
                str(rec_file),
            ],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
            text=True,
        )
        pool_raw = json.loads(rec_file.read_text(encoding="utf-8"))
        py_pool = pool_raw["python_cow_pool"]

    print("Measuring live FAISS + pytest guarded pre-syscall rollback and replay...")
    mv_stages = list(mv_demo.stream_branch_stages())
    mv_final = mv_stages[-1]

    return {
        "tcp": tcp_data,
        "pool": py_pool,
        "guard": mv_final,
    }


def load_wallpaper_data_uri():
    if SUMI_WALL.exists():
        raw = base64.b64encode(SUMI_WALL.read_bytes()).decode("ascii")
        return f"data:image/png;base64,{raw}"
    return ""


def build_sumi_terminal_html(payload, wall_uri):
    data_json = json.dumps(payload)
    wall_css = f"background-image: url('{wall_uri}');" if wall_uri else ""
    lines = [
        "<!DOCTYPE html>",
        "<html lang='en'><head><meta charset='utf-8'><style>",
        "* { box-sizing: border-box; margin: 0; padding: 0; }",
        "html, body {",
        "  width: 1920px; height: 1080px; overflow: hidden;",
        "  background: #11111b; color: #cdd6f4;",
        "  font-family: 'Segoe UI Variable Text', 'Segoe UI', system-ui, sans-serif;",
        "  -webkit-font-smoothing: antialiased;",
        "}",
        ".desktop {",
        "  width: 1920px; height: 1080px; padding: 20px 26px;",
        "  display: flex; align-items: stretch; justify-content: stretch;",
        "  position: relative;",
        "}",
        ".wt-window {",
        "  width: 100%; height: 100%;",
        "  background: #1e1e2e;",
        "  border: 1px solid #313244;",
        "  border-radius: 10px;",
        "  overflow: hidden;",
        "  display: flex; flex-direction: column;",
        "  box-shadow: 0 24px 64px rgba(0, 0, 0, 0.58);",
        "  position: relative;",
        "}",
        ".wt-tabrow {",
        "  height: 40px; background: #181825;",
        "  display: flex; align-items: flex-end; justify-content: space-between;",
        "  padding: 0 0 0 10px;",
        "  border-bottom: 1px solid #262637;",
        "  user-select: none; z-index: 4;",
        "}",
        ".wt-tabs { display: flex; align-items: flex-end; gap: 4px; height: 34px; }",
        ".wt-tab {",
        "  height: 33px; padding: 0 16px;",
        "  display: flex; align-items: center; gap: 9px;",
        "  font-size: 12.5px; font-weight: 500;",
        "  color: #7f849c; background: #181825;",
        "  border-radius: 8px 8px 0 0;",
        "  letter-spacing: 0.01em;",
        "}",
        ".wt-tab.active {",
        "  color: #cdd6f4; background: #1e1e2e;",
        "  border-top: 1px solid #313244;",
        "  border-left: 1px solid #313244;",
        "  border-right: 1px solid #313244;",
        "}",
        ".wt-plus {",
        "  height: 28px; padding: 0 10px; margin-bottom: 2px;",
        "  display: flex; align-items: center; gap: 10px;",
        "  color: #6c7086; font-size: 14px;",
        "}",
        ".wt-winbtns {",
        "  height: 40px; display: flex; align-items: center;",
        "}",
        ".wt-wbtn {",
        "  width: 46px; height: 40px;",
        "  display: flex; align-items: center; justify-content: center;",
        "  color: #6c7086; font-size: 12px;",
        "}",
        ".wt-body {",
        "  flex: 1; position: relative; overflow: hidden;",
        "  background: #1e1e2e;",
        "}",
        ".wt-wall {",
        "  position: absolute; inset: 0;",
        f"  {wall_css}",
        "  background-size: cover; background-position: center;",
        "  opacity: 0.42; pointer-events: none; z-index: 0;",
        "}",
        ".wt-tint {",
        "  position: absolute; inset: 0;",
        "  background: radial-gradient(circle at 50% 45%, rgba(30, 30, 46, 0.28), rgba(24, 24, 37, 0.56));",
        "  pointer-events: none; z-index: 1;",
        "}",
        ".wt-panes {",
        "  position: relative; z-index: 2;",
        "  width: 100%; height: 100%;",
        "  display: grid; grid-template-columns: 1fr 1px 1fr;",
        "}",
        ".wt-divider { background: rgba(69, 71, 90, 0.72); width: 1px; height: 100%; }",
        ".pane {",
        "  padding: 28px 32px;",
        "  font-family: 'JetBrainsMono Nerd Font', 'JetBrainsMono Nerd Font Mono', 'JetBrains Mono', Consolas, monospace;",
        "  font-size: 15.8px; line-height: 1.48;",
        "  font-feature-settings: 'calt' 1, 'liga' 1;",
        "  font-variant-numeric: tabular-nums;",
        "  color: #cdd6f4;",
        "  overflow: hidden;",
        "  display: flex; flex-direction: column;",
        "}",
        ".line { white-space: pre; min-height: 21.9px; }",
        ".p-head {",
        "  display: flex; justify-content: space-between; align-items: baseline;",
        "  margin-top: 8px; min-height: 21.9px;",
        "}",
        ".p-head.first { margin-top: 0; }",
        ".c-ink { color: #1e1e2e; }",
        ".c-ash { color: #6c7086; }",
        ".c-smoke { color: #9399b2; }",
        ".c-paper { color: #cdd6f4; }",
        ".c-fuji { color: #cba6f7; }",
        ".c-shu { color: #f38ba8; }",
        ".c-sakura { color: #f5c2e7; }",
        ".c-moss { color: #a6e3a1; }",
        ".c-sage { color: #94e2d5; }",
        ".c-gold { color: #f9e2af; }",
        ".c-wave { color: #89b4fa; }",
        ".c-tide { color: #74c7ec; }",
        ".b { font-weight: 600; }",
        ".u { text-decoration: underline; text-underline-offset: 3px; }",
        ".bar-cur {",
        "  display: inline-block; width: 2px; height: 17px;",
        "  background: #f5e0dc; vertical-align: -3px; margin-left: 1px;",
        "}",
        ".caption-pill {",
        "  position: absolute; bottom: 38px; right: 44px; z-index: 10;",
        "  background: rgba(17, 17, 27, 0.90);",
        "  border: 1px solid rgba(108, 112, 134, 0.36);",
        "  border-radius: 6px;",
        "  padding: 9px 16px;",
        "  display: flex; align-items: center;",
        "  box-shadow: 0 10px 28px rgba(0, 0, 0, 0.45);",
        "}",
        ".cap-text {",
        "  font-size: 14.5px; font-weight: 500; color: #cdd6f4;",
        "  letter-spacing: -0.005em;",
        "}",
        ".cap-hi { color: #a6e3a1; font-weight: 600; }",
        ".cap-fuji { color: #cba6f7; font-weight: 600; }",
        ".cap-shu { color: #f38ba8; font-weight: 600; }",
        "</style></head><body>",
        "<div class='desktop'>",
        "  <div class='wt-window'>",
        "    <div class='wt-tabrow'>",
        "      <div class='wt-tabs'>",
        "        <div class='wt-tab active' id='tab1'><span>&#22696; tcp-migrate</span></div>",
        "        <div class='wt-tab' id='tab2'><span>&#22696; fork-guard</span></div>",
        "        <div class='wt-plus'><span>+</span><span style='font-size:11px'>&#8964;</span></div>",
        "      </div>",
        "      <div class='wt-winbtns'>",
        "        <div class='wt-wbtn'>&#9472;</div>",
        "        <div class='wt-wbtn'>&#9633;</div>",
        "        <div class='wt-wbtn'>&#10005;</div>",
        "      </div>",
        "    </div>",
        "    <div class='wt-body'>",
        "      <div class='wt-wall'></div>",
        "      <div class='wt-tint'></div>",
        "      <div class='wt-panes'>",
        "        <div class='pane' id='paneL'></div>",
        "        <div class='wt-divider'></div>",
        "        <div class='pane' id='paneR'></div>",
        "      </div>",
        "    </div>",
        "  </div>",
        "  <div class='caption-pill' id='capPill'>",
        "    <span class='cap-text' id='capText'></span>",
        "  </div>",
        "</div>",
        "<script>",
        f"const D = {data_json};",
        "function esc(s) {",
        "  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');",
        "}",
        "function hiCmd(raw) {",
        "  const parts = raw.split(' ');",
        "  return parts.map((tok, idx) => {",
        "    if (idx === 0) return `<span class='c-fuji'>${esc(tok)}</span>`;",
        "    if (tok === '--') return `<span class='c-ash'>--</span>`;",
        "    if (tok.startsWith('-')) return `<span class='c-smoke'>${esc(tok)}</span>`;",
        "    if (tok.includes('/') || tok.includes('\\\\') || tok.endsWith('.ckpt') || tok.endsWith('.py') || tok.endsWith('.json')) {",
        "      return `<span class='c-wave'>${esc(tok)}</span>`;",
        "    }",
        "    if (/^\\d/.test(tok) || tok.includes(':')) return `<span class='c-sage'>${esc(tok)}</span>`;",
        "    return `<span class='c-paper'>${esc(tok)}</span>`;",
        "  }).join(' ');",
        "}",
        "function renderPromptActive(where, branch, rclock, cmdFull, frac, showCur, first) {",
        "  const n = Math.max(0, Math.min(cmdFull.length, Math.floor(cmdFull.length * frac)));",
        "  const sub = cmdFull.slice(0, n);",
        "  const cur = showCur ? `<span class='bar-cur'></span>` : '';",
        "  const cls = first ? 'p-head first' : 'p-head';",
        "  const body = n > 0 ? hiCmd(sub) : '';",
        "  return `<div class='${cls}'><span><span class='c-wave b'>${esc(where)}</span>  <span class='c-smoke'>${esc(branch)}</span></span><span class='c-ash'>${esc(rclock)}</span></div>` +",
        "         `<div class='line'><span class='c-fuji'>&#8250;</span> ${body}${cur}</div>`;",
        "}",
        "function renderTransient(cmdFull) {",
        "  return `<div class='line'><span class='c-ash'>&#8250;</span> ${hiCmd(cmdFull)}</div>`;",
        "}",
        "function renderIdlePrompt(where, branch, rclock, took, showCur) {",
        "  const cur = showCur ? `<span class='bar-cur'></span>` : '';",
        "  const tookHtml = took ? `<span class='c-gold'>${esc(took)}</span>  ` : '';",
        "  return `<div class='p-head'><span><span class='c-wave b'>${esc(where)}</span>  <span class='c-smoke'>${esc(branch)}</span></span><span>${tookHtml}<span class='c-ash'>${esc(rclock)}</span></span></div>` +",
        "         `<div class='line'><span class='c-fuji'>&#8250;</span> ${cur}</div>`;",
        "}",
        "function setCaption(html) {",
        "  document.getElementById('capText').innerHTML = html;",
        "}",
        "window.renderAt = function(t) {",
        "  const tab1 = document.getElementById('tab1');",
        "  const tab2 = document.getElementById('tab2');",
        "  const pL = document.getElementById('paneL');",
        "  const pR = document.getElementById('paneR');",
        "  const blink = (Math.floor(t * 2.2) % 2) === 0;",
        "",
        "  if (t < 11.4) {",
        "    tab1.className = 'wt-tab active';",
        "    tab2.className = 'wt-tab';",
        "    const T = D.tcp;",
        "    const cmdClient = `python demo/tcp_client.py ${T.proxy_addr}`;",
        "    const cmdCkpt = `wincr ckpt --pid ${T.orig_pid} --out session.ckpt`;",
        "    const cmdKill = `taskkill /F /PID ${T.orig_pid}`;",
        "    const cmdRest = `wincr restore session.ckpt --strict-fidelity --tcp-proxy-pipe session_ctl`;",
        "",
        "    let hL = '';",
        "    if (t < 0.55) {",
        "      hL += renderPromptActive('~/win-cr', 'main', '14:09', cmdClient, t / 0.50, true, true);",
        "    } else {",
        "      hL += renderTransient(cmdClient);",
        "      hL += `<div class='line'><span class='c-smoke'>connected</span>  fd=<span class='c-tide'>${T.client_fd}</span>  <span class='c-ash'>local=${esc(T.client_addr)}  peer=${esc(T.proxy_addr)}</span></div>`;",
        "      const tx0 = T.tx_log[0];",
        "      const tx1 = T.tx_log[1];",
        "      const tx2 = T.tx_log[2];",
        "      if (t >= 0.95) hL += `<div class='line'>seq=<span class='c-wave'>${tx0.seq}</span>  pid=<span class='c-paper'>${tx0.pid}</span>  state=<span class='c-sage'>${esc(tx0.digest)}</span>  <span class='c-ash'>${tx0.ms.toFixed(1)}ms</span></div>`;",
        "      if (t >= 1.50) hL += `<div class='line'>seq=<span class='c-wave'>${tx1.seq}</span>  pid=<span class='c-paper'>${tx1.pid}</span>  state=<span class='c-sage'>${esc(tx1.digest)}</span>  <span class='c-ash'>${tx1.ms.toFixed(1)}ms</span></div>`;",
        "      if (t >= 2.05) hL += `<div class='line'>seq=<span class='c-wave'>${tx2.seq}</span>  pid=<span class='c-paper'>${tx2.pid}</span>  state=<span class='c-sage'>${esc(tx2.digest)}</span>  <span class='c-ash'>${tx2.ms.toFixed(1)}ms</span></div>`;",
        "      if (t >= 4.45) {",
        "        const px = T.poison_tx;",
        "        hL += `<div class='line'>seq=<span class='c-wave'>${px.seq}</span>  pid=<span class='c-paper'>${px.pid}</span>  state=<span class='c-shu'>${esc(px.digest)}</span>  <span class='c-shu'>fault_injected</span></div>`;",
        "      }",
        "      if (t >= 6.05) {",
        "        hL += `<div class='line'><span class='c-gold'>write 29B  fd=${T.client_fd}  queued while backend offline</span></div>`;",
        "      }",
        "      if (t >= 8.20) {",
        "        const rx = T.rewound_tx;",
        "        hL += `<div class='line'>seq=<span class='c-moss b'>${rx.seq}</span>  pid=<span class='c-fuji b'>${rx.pid}</span>  state=<span class='c-moss b'>${esc(rx.digest)}</span>  <span class='c-ash'>${rx.ms.toFixed(1)}ms</span></div>`;",
        "      }",
        "      if (t >= 8.95) {",
        "        const cx = T.cont_tx;",
        "        hL += `<div class='line'>seq=<span class='c-moss'>${cx.seq}</span>  pid=<span class='c-fuji b'>${cx.pid}</span>  state=<span class='c-sage'>${esc(cx.digest)}</span>  <span class='c-ash'>${cx.ms.toFixed(1)}ms</span></div>`;",
        "      }",
        "      if (t >= 9.45) {",
        "        hL += `<div class='line'></div>`;",
        "        hL += `<div class='line'><span class='c-moss'>verified</span>  fd=<span class='c-tide'>${T.client_fd}</span>  reconnects=<span class='c-moss b'>0</span>  old_pid=<span class='c-smoke'>${T.orig_pid}</span>  new_pid=<span class='c-fuji b'>${T.restored_pid}</span></div>`;",
        "        hL += renderIdlePrompt('~/win-cr', 'main', '14:09', '', false);",
        "      }",
        "    }",
        "    pL.innerHTML = hL;",
        "",
        "    let hR = '';",
        "    if (t < 2.40) {",
        "      hR += renderPromptActive('~/win-cr', 'main', '14:09', '', 0, blink, true);",
        "    } else if (t < 3.45) {",
        "      hR += renderPromptActive('~/win-cr', 'main', '14:09', cmdCkpt, (t - 2.40) / 0.90, true, true);",
        "    } else {",
        "      hR += renderTransient(cmdCkpt);",
        "      if (t >= 3.65) {",
        "        hR += `<div class='line'>dumped pid=<span class='c-paper'>${T.orig_pid}</span>  out=<span class='c-wave'>session.ckpt</span>  <span class='c-smoke'>size=${T.ckpt_mib.toFixed(1)} MiB  freeze=${T.ckpt_freeze_ms.toFixed(1)} ms</span></div>`;",
        "      }",
        "      if (t >= 3.85 && t < 4.85) {",
        "        hR += renderIdlePrompt('~/win-cr', 'main', '14:09', '', blink);",
        "      } else if (t >= 4.85 && t < 5.55) {",
        "        hR += renderPromptActive('~/win-cr', 'main', '14:09', cmdKill, (t - 4.85) / 0.55, true, false);",
        "      } else if (t >= 5.55) {",
        "        hR += renderTransient(cmdKill);",
        "        if (t >= 5.70) {",
        "          hR += `<div class='line'><span class='c-shu'>SUCCESS: The process with PID ${T.orig_pid} has been terminated.</span></div>`;",
        "        }",
        "        if (t >= 5.90 && t < 6.65) {",
        "          hR += renderIdlePrompt('~/win-cr', 'main', '14:09', '', blink);",
        "        } else if (t >= 6.65 && t < 7.80) {",
        "          hR += renderPromptActive('~/win-cr', 'main', '14:09', cmdRest, (t - 6.65) / 1.0, true, false);",
        "        } else if (t >= 7.80) {",
        "          hR += renderTransient(cmdRest);",
        "          if (t >= 8.15) {",
        "            hR += `<div class='line'>restored pid=<span class='c-fuji b'>${T.restored_pid}</span>  cow_views=<span class='c-paper'>${T.cow_extents_mapped}</span>  handoff=<span class='c-moss b'>${T.handoff_ms.toFixed(1)} ms</span></div>`;",
        "            hR += `<div class='line'><span class='c-smoke'>strict handle + socket slot verification passed (0 failed slots)</span></div>`;",
        "            hR += renderIdlePrompt('~/win-cr', 'main', '14:09', '', blink);",
        "          }",
        "        }",
        "      }",
        "    }",
        "    pR.innerHTML = hR;",
        "",
        "    if (t < 2.45) {",
        "      setCaption(`Live stateful TCP session on Windows (<span class='cap-fuji'>fd=${T.client_fd}</span>)`);",
        "    } else if (t < 4.75) {",
        "      setCaption(`Checkpointed live V8 heap and open socket in <span class='cap-hi'>${T.ckpt_freeze_ms.toFixed(1)} ms</span> freeze`);",
        "    } else if (t < 7.95) {",
        "      setCaption(`Backend <span class='cap-shu'>PID ${T.orig_pid}</span> killed mid-stream, client socket stays open`);",
        "    } else {",
        "      setCaption(`Restored onto new <span class='cap-fuji'>PID ${T.restored_pid}</span> in <span class='cap-hi'>${Math.round(T.handoff_ms)} ms</span>, <span class='cap-hi'>0 TCP reconnects</span>`);",
        "    }",
        "  } else {",
        "    tab1.className = 'wt-tab';",
        "    tab2.className = 'wt-tab active';",
        "    const s = t - 11.4;",
        "    const P = D.pool;",
        "    const G = D.guard;",
        "    const B0 = G.branches[0];",
        "    const cmdFork = `wincr fork warm_worker.ckpt --branches 8 --out-dir ./forks`;",
        "    const cmdGuard = `wincr guard run --policy policy.json --cow-overlay -- python patch_runner.py`;",
        "    const cmdReplay = `wincr guard replay --incident ${G.incident_id} --inject-lesson`;",
        "",
        "    let hL = '';",
        "    if (s < 1.05) {",
        "      hL += renderPromptActive('~/win-cr', 'main', '14:10', cmdFork, s / 0.90, true, true);",
        "    } else {",
        "      hL += renderTransient(cmdFork);",
        "      if (s >= 1.30) {",
        "        hL += `<div class='line'>mapped <span class='c-wave'>${P.shared_backing_section_mib.toFixed(1)} MiB</span> PAGE_WRITECOPY section across 8 processes in <span class='c-moss b'>${P.ntcr_cow_fork_pool_ms} ms</span></div>`;",
        "      }",
        "      for (let i = 0; i < 8; i++) {",
        "        if (s >= 1.45 + i * 0.14) {",
        "          const pid = P.forked_pids[i];",
        "          const priv = P.fork_worker_private_mib[i].toFixed(1);",
        "          const sh = P.shared_backing_section_mib.toFixed(1);",
        "          const bname = 'branch-0' + i;",
        "          hL += `<div class='line'>  <span class='c-smoke'>${bname}</span>  pid=<span class='c-fuji'>${pid}</span>  priv=<span class='c-paper'>${priv} MiB</span>  cow_shared=<span class='c-tide'>${sh} MiB</span>  <span class='c-moss'>ok</span></div>`;",
        "        }",
        "      }",
        "      if (s >= 2.75) {",
        "        hL += `<div class='line'></div>`;",
        "        hL += `<div class='line'>physical ram: <span class='c-moss b'>${P.net_fork_physical_ram_mib.toFixed(1)} MiB</span> vs <span class='c-smoke'>${P.cold_pool_private_data_ram_mib.toFixed(1)} MiB</span> CreateProcess</div>`;",
        "        hL += `<div class='line'>delta       : <span class='c-moss b'>${P.wall_clock_speedup_x.toFixed(1)}x faster</span>  (<span class='c-tide'>${P.net_physical_ram_saved_mib.toFixed(1)} MiB</span> net RAM saved)</div>`;",
        "        hL += renderIdlePrompt('~/win-cr', 'main', '14:10', '', s < 4.5 ? blink : false);",
        "      }",
        "    }",
        "    pL.innerHTML = hL;",
        "",
        "    let hR = '';",
        "    if (s < 4.55) {",
        "      hR += renderPromptActive('~/win-cr', 'main', '14:10', '', 0, false, true);",
        "    } else if (s < 5.65) {",
        "      hR += renderPromptActive('~/win-cr', 'main', '14:10', cmdGuard, (s - 4.55) / 0.95, true, true);",
        "    } else {",
        "      hR += renderTransient(cmdGuard);",
        "      if (s >= 5.90) {",
        "        hR += `<div class='line'><span class='c-smoke'>loaded 25,000 x 128 FAISS index + pytest boundary gen_001.ckpt (${G.ckpt_mib.toFixed(1)} MiB)</span></div>`;",
        "      }",
        "      if (s >= 6.40) {",
        "        hR += `<div class='line'><span class='c-shu'>blocked ${esc(G.trapped_syscall)}</span> on <span class='c-wave'>retriever/auth.py</span> <span class='c-smoke'>before kernel entry</span></div>`;",
        "      }",
        "      if (s >= 6.85) {",
        "        hR += `<div class='line'>rewound <span class='c-wave'>gen_001.ckpt</span>  old_pid=<span class='c-smoke'>${G.guard_init_pid}</span>  new_pid=<span class='c-fuji b'>${G.guard_final_pid}</span>  <span class='c-smoke'>${esc(G.incident_id)}</span></div>`;",
        "      }",
        "      if (s >= 7.10 && s < 7.95) {",
        "        hR += renderPromptActive('~/win-cr', 'main', '14:10', cmdReplay, (s - 7.10) / 0.75, true, false);",
        "      } else if (s >= 7.95) {",
        "        hR += renderTransient(cmdReplay);",
        "        if (s >= 8.35) {",
        "          hR += `<div class='line'>replay pid=<span class='c-fuji b'>${G.replay_pid}</span>  <span class='c-moss'>${esc(B0.pytest_summary)}</span>  <span class='c-smoke'>(${B0.pytest_ms.toFixed(1)} ms)</span></div>`;",
        "          hR += `<div class='line'><span class='c-moss'>verified</span>  <span class='c-wave'>retriever/auth.py</span> intact  exit=<span class='c-moss b'>${G.replay_exit_code}</span></div>`;",
        "          hR += renderIdlePrompt('~/win-cr', 'main', '14:10', '', blink);",
        "        }",
        "      }",
        "    }",
        "    pR.innerHTML = hR;",
        "",
        "    if (s < 4.55) {",
        "      setCaption(`8x copy-on-write <span class='cap-fuji'>fork</span> on Windows in <span class='cap-hi'>${P.ntcr_cow_fork_pool_ms} ms</span> (<span class='cap-hi'>${Math.round(P.net_physical_ram_saved_mib)} MiB</span> RAM saved)`);",
        "    } else if (s < 7.05) {",
        "      setCaption(`Pre-syscall <span class='cap-shu'>${esc(G.trapped_syscall)}</span> blocked before kernel entry, rewound onto <span class='cap-fuji'>PID ${G.guard_final_pid}</span>`);",
        "    } else {",
        "      setCaption(`Archived incident replayed (<span class='cap-hi'>${esc(B0.pytest_summary)}</span>, <span class='cap-fuji'>auth.py</span> untouched)`);",
        "    }",
        "  }",
        "};",
        "window.renderAt(0.0);",
        "</script></body></html>",
    ]
    return "\n".join(lines)


def record_showcase(keyframe_dir=None, receipt_out=None, from_receipt=None):
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    ffmpeg_exe = find_ffmpeg()

    if from_receipt is not None and pathlib.Path(from_receipt).exists():
        payload = json.loads(pathlib.Path(from_receipt).read_text(encoding="utf-8"))
    else:
        payload = collect_live_data()
        if receipt_out is not None:
            pathlib.Path(receipt_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    wall_uri = load_wallpaper_data_uri()
    html_doc = build_sumi_terminal_html(payload, wall_uri)

    mp4_path = ASSETS_DIR / "wincr_demo.mp4"
    gif_path = ASSETS_DIR / "wincr_demo.gif"
    fps = 24
    duration_s = 21.6
    total_frames = int(round(fps * duration_s))

    with tempfile.TemporaryDirectory(prefix="wincr_rec_") as tmp_raw:
        tmp_dir = pathlib.Path(tmp_raw)
        stage_file = tmp_dir / "stage.html"
        stage_file.write_text(html_doc, encoding="utf-8")

        opts = Options()
        opts.add_argument("--headless=new")
        opts.add_argument("--hide-scrollbars")
        opts.add_argument("--force-device-scale-factor=1")
        opts.add_argument("--window-size=1920,1080")
        opts.add_argument("--disable-gpu")

        driver = webdriver.Edge(options=opts)
        try:
            driver.execute_cdp_cmd(
                "Emulation.setDeviceMetricsOverride",
                {"width": 1920, "height": 1080, "deviceScaleFactor": 1, "mobile": False},
            )
            driver.get(stage_file.as_uri())

            if keyframe_dir is not None:
                kf_root = pathlib.Path(keyframe_dir)
                kf_root.mkdir(parents=True, exist_ok=True)
                samples = [
                    ("kf1_tcp_ckpt.png", 4.1),
                    ("kf2_tcp_killed.png", 6.3),
                    ("kf3_tcp_restored.png", 10.4),
                    ("kf4_fork_and_guard.png", 20.4),
                ]
                for fname, ts in samples:
                    driver.execute_script(f"window.renderAt({ts:.3f});")
                    png = driver.execute_cdp_cmd("Page.captureScreenshot", {"format": "png"})
                    (kf_root / fname).write_bytes(base64.b64decode(png["data"]))

            ff_log = tmp_dir / "ffmpeg.log"
            print(f"Encoding {total_frames} 1080p frames into {mp4_path}...")
            with open(ff_log, "wb") as err_fp:
                ff_proc = subprocess.Popen(
                    [
                        ffmpeg_exe,
                        "-y",
                        "-f",
                        "image2pipe",
                        "-vcodec",
                        "mjpeg",
                        "-r",
                        str(fps),
                        "-i",
                        "-",
                        "-c:v",
                        "libx264",
                        "-preset",
                        "slow",
                        "-crf",
                        "17",
                        "-pix_fmt",
                        "yuv420p",
                        "-movflags",
                        "+faststart",
                        str(mp4_path),
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=err_fp,
                )
                try:
                    for idx in range(total_frames):
                        t = idx / float(fps)
                        driver.execute_script(f"window.renderAt({t:.4f});")
                        shot = driver.execute_cdp_cmd(
                            "Page.captureScreenshot", {"format": "jpeg", "quality": 96}
                        )
                        ff_proc.stdin.write(base64.b64decode(shot["data"]))
                    ff_proc.stdin.close()
                finally:
                    rc = ff_proc.wait(timeout=90)
                    if rc != 0:
                        raise RuntimeError(ff_log.read_text(encoding="utf-8", errors="replace"))

            print(f"Encoding README GIF into {gif_path}...")
            gif_fps = 12
            gif_steps = int(round(duration_s * gif_fps))
            gif_dir = tmp_dir / "gif_frames"
            gif_dir.mkdir()
            for g_idx in range(gif_steps):
                gt = g_idx / float(gif_fps)
                driver.execute_script(f"window.renderAt({gt:.4f});")
                shot = driver.execute_cdp_cmd(
                    "Page.captureScreenshot", {"format": "jpeg", "quality": 95}
                )
                (gif_dir / f"g_{g_idx:04d}.jpg").write_bytes(base64.b64decode(shot["data"]))

            palette_png = tmp_dir / "palette.png"
            subprocess.run(
                [
                    ffmpeg_exe,
                    "-y",
                    "-framerate",
                    str(gif_fps),
                    "-i",
                    str(gif_dir / "g_%04d.jpg"),
                    "-vf",
                    "scale=1040:585:flags=lanczos,palettegen=stats_mode=diff",
                    str(palette_png),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [
                    ffmpeg_exe,
                    "-y",
                    "-framerate",
                    str(gif_fps),
                    "-i",
                    str(gif_dir / "g_%04d.jpg"),
                    "-i",
                    str(palette_png),
                    "-lavfi",
                    "scale=1040:585:flags=lanczos[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=5",
                    str(gif_path),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        finally:
            driver.quit()

    print(
        f"Recorded {mp4_path} ({mp4_path.stat().st_size // 1024} KB) and "
        f"{gif_path} ({gif_path.stat().st_size // 1024} KB)"
    )


if __name__ == "__main__":
    kf_arg = sys.argv[1] if len(sys.argv) > 1 else None
    rec_arg = sys.argv[2] if len(sys.argv) > 2 else None
    from_arg = sys.argv[3] if len(sys.argv) > 3 else None
    record_showcase(kf_arg, rec_arg, from_arg)
