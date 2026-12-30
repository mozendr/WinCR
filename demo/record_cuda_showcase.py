import base64
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
from selenium import webdriver
from selenium.webdriver.edge.options import Options

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEMO_DIR = pathlib.Path(__file__).resolve().parent
ASSETS_DIR = REPO_ROOT / "assets"
SUMI_WALL = pathlib.Path.home() / "Pictures" / "sumi" / "walls" / "cat_leaves.png"

if str(DEMO_DIR) not in sys.path:
    sys.path.insert(0, str(DEMO_DIR))
import cuda_vmm_showcase as cuda_demo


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


def load_wallpaper_data_uri():
    if SUMI_WALL.exists():
        raw = base64.b64encode(SUMI_WALL.read_bytes()).decode("ascii")
        return f"data:image/png;base64,{raw}"
    return ""


def validate_receipt(payload: dict):
    if "fork" not in payload or "hibernate" not in payload or "captured_clock" not in payload:
        raise RuntimeError("incomplete CUDA showcase receipt")
    f = payload["fork"]
    h = payload["hibernate"]
    branches = f.get("branches", [])
    if len(branches) != 4:
        raise RuntimeError("expected 4 branches in fork receipt")
    dptrs = {b["weights_dptr_hex"] for b in branches}
    if len(dptrs) != 1 or f["weights_dptr_hex"] not in dptrs:
        raise RuntimeError("fork branch weights_dptr values did not match")
    if len({b["pid"] for b in branches}) != 4:
        raise RuntimeError("fork branch PIDs were not distinct")
    if any(int(b["max_ulp"]) != 0 for b in branches):
        raise RuntimeError("fork branch had non-zero FP32 ULP error")
    if float(f["vram_saved_mib"]) <= 0:
        raise RuntimeError("fork receipt reported non-positive VRAM savings")
    if int(h["skipped_bytes"]) <= 0 or float(h["released_vram_mib"]) <= 0:
        raise RuntimeError("hibernate receipt missing skipped or released VRAM bytes")
    if int(h["server_socket_slot"]) != int(h["restored_socket_slot"]):
        raise RuntimeError("hibernate server socket slot was not preserved")
    if int(h["orig_pid"]) == int(h["restored_pid"]):
        raise RuntimeError("hibernate restored PID matched original PID")
    if int(h["reconnects"]) != 0 or len(h.get("steps", [])) != 4:
        raise RuntimeError("hibernate TCP continuity validation failed")


def build_sumi_cuda_html(payload: dict, wall_uri: str) -> str:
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
        "  display: grid; grid-template-columns: 0.92fr 1px 1.08fr;",
        "}",
        ".wt-divider { background: rgba(69, 71, 90, 0.72); width: 1px; height: 100%; }",
        ".pane {",
        "  padding: 28px 30px;",
        "  font-family: 'JetBrainsMono Nerd Font', 'JetBrainsMono Nerd Font Mono', 'JetBrains Mono', Consolas, monospace;",
        "  font-size: 16.0px; line-height: 1.50;",
        "  font-feature-settings: 'calt' 1, 'liga' 1;",
        "  font-variant-numeric: tabular-nums;",
        "  color: #cdd6f4;",
        "  overflow: hidden;",
        "  display: flex; flex-direction: column;",
        "}",
        ".line { white-space: pre; min-height: 22.4px; }",
        ".p-head {",
        "  display: flex; justify-content: space-between; align-items: baseline;",
        "  margin-top: 8px; min-height: 22.4px;",
        "}",
        ".p-head.first { margin-top: 0; }",
        ".c-ash { color: #6c7086; }",
        ".c-smoke { color: #9399b2; }",
        ".c-paper { color: #cdd6f4; }",
        ".c-fuji { color: #cba6f7; }",
        ".c-shu { color: #f38ba8; }",
        ".c-moss { color: #a6e3a1; }",
        ".c-sage { color: #94e2d5; }",
        ".c-gold { color: #f9e2af; }",
        ".c-wave { color: #89b4fa; }",
        ".c-tide { color: #74c7ec; }",
        ".b { font-weight: 600; }",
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
        "        <div class='wt-tab active' id='tab1'><span>&#22696; cuda-fork</span></div>",
        "        <div class='wt-tab' id='tab2'><span>&#22696; vram-hibernate</span></div>",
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
        "function padR(s, n) {",
        "  const str = String(s);",
        "  return str.length >= n ? str : str + ' '.repeat(n - str.length);",
        "}",
        "function hiCmd(raw) {",
        "  const parts = raw.split(' ');",
        "  return parts.map((tok, idx) => {",
        "    if (idx === 0) return `<span class='c-fuji'>${esc(tok)}</span>`;",
        "    if (tok === '--') return `<span class='c-ash'>--</span>`;",
        "    if (tok.startsWith('-')) return `<span class='c-smoke'>${esc(tok)}</span>`;",
        "    if (tok.includes('/') || tok.includes('\\\\') || tok.endsWith('.ckpt') || tok.endsWith('.py') || tok.endsWith('.exe')) {",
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
        "function renderIdlePrompt(where, branch, rclock, showCur) {",
        "  const cur = showCur ? `<span class='bar-cur'></span>` : '';",
        "  return `<div class='p-head'><span><span class='c-wave b'>${esc(where)}</span>  <span class='c-smoke'>${esc(branch)}</span></span><span class='c-ash'>${esc(rclock)}</span></div>` +",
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
        "  const clk = D.captured_clock;",
        "",
        "  if (t < 7.8) {",
        "    tab1.className = 'wt-tab active';",
        "    tab2.className = 'wt-tab';",
        "    const F = D.fork;",
        "    const cmdWarm = `wincr launch -- target/release/wincr-cuda-rollout.exe .`;",
        "    const cmdBaseCkpt = `wincr ckpt --pid ${F.source_pid} --out gpu_warm.ckpt`;",
        "    const cmdFork = `wincr fork gpu_warm.ckpt --branches 4 --out-dir ./gpu_forks`;",
        "",
        "    let hL = '';",
        "    hL += renderTransient(cmdWarm);",
        "    hL += `<div class='line'><span class='c-smoke'>cuda context</span>  pid=<span class='c-paper'>${F.source_pid}</span>  fp32_gemv=<span class='c-sage'>${F.rows}x${F.cols}</span></div>`;",
        "    hL += `<div class='line'><span class='c-smoke'>weights     </span>  <span class='c-wave'>${F.shared_weights_mib.toFixed(1)} MiB</span>  dptr=<span class='c-tide b'>${esc(F.weights_dptr_hex)}</span>  <span class='c-moss'>sealed ro</span></div>`;",
        "    hL += `<div class='line'><span class='c-smoke'>state       </span>  <span class='c-paper'>${F.state_mib.toFixed(1)} MiB</span>   dptr=<span class='c-sage'>${esc(F.state_dptr_hex)}</span>  <span class='c-smoke'>private rw</span></div>`;",
        "    hL += `<div class='line'></div>`;",
        "    hL += renderTransient(cmdBaseCkpt);",
        "    hL += `<div class='line'>dumped <span class='c-wave'>gpu_warm.ckpt</span>  <span class='c-smoke'>size=${F.warm_ckpt_mib.toFixed(1)} MiB  freeze=${F.warm_freeze_ms.toFixed(1)} ms</span></div>`;",
        "    hL += renderIdlePrompt('~/win-cr', 'main', clk, false);",
        "    pL.innerHTML = hL;",
        "",
        "    let hR = '';",
        "    if (t < 0.85) {",
        "      hR += renderPromptActive('~/win-cr', 'main', clk, cmdFork, t / 0.75, true, true);",
        "    } else {",
        "      hR += renderTransient(cmdFork);",
        "      if (t >= 1.10) {",
        "        hR += `<div class='line'>mapped <span class='c-wave'>${F.shared_weights_mib.toFixed(1)} MiB</span> WIN32_KMT weights across 4 PIDs in <span class='c-moss b'>${F.fork_spawn_ms} ms</span></div>`;",
        "      }",
        "      for (let i = 0; i < 4; i++) {",
        "        if (t >= 1.35 + i * 0.20) {",
        "          const b = F.branches[i];",
        "          const pstr = padR(b.pid, 6);",
        "          const astr = b.alpha.toFixed(2);",
        "          const nstr = b.l2_norm.toFixed(4);",
        "          hR += `<div class='line'>  <span class='c-smoke'>${esc(b.branch_id)}</span>  pid=<span class='c-fuji b'>${esc(pstr)}</span> dptr=<span class='c-tide b'>${esc(b.weights_dptr_hex)}</span>  alpha=<span class='c-paper'>${astr}</span>  norm=<span class='c-sage'>${nstr}</span></div>`;",
        "        }",
        "      }",
        "      if (t >= 2.85) {",
        "        hR += `<div class='line'></div>`;",
        "        hR += `<div class='line'><span class='c-smoke'>post_seal_write</span>  cuMemcpyHtoD(<span class='c-tide'>${esc(F.weights_dptr_hex)}</span>) <span class='c-moss'>rejected (immutable)</span></div>`;",
        "        hR += `<div class='line'><span class='c-moss'>verified</span>         fp32 gemv matched cpu reference (<span class='c-moss b'>max_ulp=0</span>)</div>`;",
        "      }",
        "      if (t >= 3.85) {",
        "        hR += `<div class='line'><span class='c-smoke'>physical vram</span>    <span class='c-moss b'>${F.vram_4shared_mib.toFixed(1)} MiB</span> shared vs <span class='c-paper'>${F.vram_4priv_mib.toFixed(1)} MiB</span> private (<span class='c-moss b'>${F.vram_saved_mib.toFixed(1)} MiB</span> saved)</div>`;",
        "        hR += renderIdlePrompt('~/win-cr', 'main', clk, blink);",
        "      }",
        "    }",
        "    pR.innerHTML = hR;",
        "",
        "    if (t < 2.05) {",
        "      setCaption(`Fork a <span class='cap-fuji'>CUDA</span> process across 4 Windows PIDs`);",
        "    } else if (t < 3.85) {",
        "      setCaption(`Same <span class='cap-fuji'>${esc(F.weights_dptr_hex)}</span> GPU address in every process`);",
        "    } else {",
        "      setCaption(`One physical weight tensor in VRAM (<span class='cap-hi'>${Math.round(F.vram_saved_mib)} MiB</span> saved via <span class='cap-fuji'>WIN32_KMT</span>)`);",
        "    }",
        "  } else {",
        "    tab1.className = 'wt-tab';",
        "    tab2.className = 'wt-tab active';",
        "    const s = t - 7.8;",
        "    const H = D.hibernate;",
        "    const S0 = H.steps[0];",
        "    const S1 = H.steps[1];",
        "    const S2 = H.steps[2];",
        "    const S3 = H.steps[3];",
        "    const cmdCli = `python demo/cuda_vmm_showcase.py --client ${H.endpoint}`;",
        "    const cmdDelta = `wincr ckpt --pid ${H.orig_pid} --parent gpu_base.ckpt --out gpu_step2.ckpt`;",
        "    const cmdKill = `taskkill /F /PID ${H.orig_pid}`;",
        "    const cmdRest = `wincr restore gpu_step2.ckpt --tcp-escrow-pipe ${H.escrow_pipe} --strict-fidelity`;",
        "",
        "    let hL = '';",
        "    hL += renderTransient(cmdCli);",
        "    hL += `<div class='line'><span class='c-smoke'>connected</span>  fd=<span class='c-tide'>${H.client_fd}</span>  server_slot=<span class='c-tide'>${H.server_socket_slot}</span>  weights=<span class='c-tide'>${esc(H.weights_dptr_hex)}</span></div>`;",
        "    if (s >= 0.40) {",
        "      hL += `<div class='line'>recv  seq=<span class='c-wave'>${S0.seq}</span>  step=<span class='c-paper'>${S0.step}</span>  pid=<span class='c-paper'>${S0.pid}</span>  norm=<span class='c-sage'>${S0.l2_norm.toFixed(4)}</span>  <span class='c-ash'>${S0.ms.toFixed(1)}ms</span></div>`;",
        "    }",
        "    if (s >= 0.95) {",
        "      hL += `<div class='line'>recv  seq=<span class='c-wave'>${S1.seq}</span>  step=<span class='c-paper'>${S1.step}</span>  pid=<span class='c-paper'>${S1.pid}</span>  norm=<span class='c-sage'>${S1.l2_norm.toFixed(4)}</span>  <span class='c-ash'>${S1.ms.toFixed(1)}ms</span></div>`;",
        "    }",
        "    if (s >= 4.95) {",
        "      hL += `<div class='line'><span class='c-gold'>send  seq=${S2.seq}  ${H.offline_wire_bytes}B written to fd=${H.client_fd} while GPU process offline</span></div>`;",
        "    }",
        "    if (s >= 7.55) {",
        "      hL += `<div class='line'>recv  seq=<span class='c-moss b'>${S2.seq}</span>  step=<span class='c-paper'>${S2.step}</span>  pid=<span class='c-fuji b'>${S2.pid}</span>  norm=<span class='c-moss b'>${S2.l2_norm.toFixed(4)}</span>  <span class='c-ash'>${S2.ms.toFixed(1)}ms</span></div>`;",
        "    }",
        "    if (s >= 8.15) {",
        "      hL += `<div class='line'>recv  seq=<span class='c-moss'>${S3.seq}</span>  step=<span class='c-paper'>${S3.step}</span>  pid=<span class='c-fuji b'>${S3.pid}</span>  norm=<span class='c-sage'>${S3.l2_norm.toFixed(4)}</span>  <span class='c-ash'>${S3.ms.toFixed(1)}ms</span></div>`;",
        "    }",
        "    if (s >= 8.65) {",
        "      hL += `<div class='line'></div>`;",
        "      hL += `<div class='line'><span class='c-moss'>verified</span>  fd=<span class='c-tide'>${H.client_fd}</span>  socket_slot=<span class='c-tide'>${H.restored_socket_slot}</span>  reconnects=<span class='c-moss b'>${H.reconnects}</span>  new_pid=<span class='c-fuji b'>${H.restored_pid}</span></div>`;",
        "      hL += renderIdlePrompt('~/win-cr', 'main', clk, false);",
        "    }",
        "    pL.innerHTML = hL;",
        "",
        "    let hR = '';",
        "    if (s < 1.30) {",
        "      hR += renderPromptActive('~/win-cr', 'main', clk, '', 0, blink, true);",
        "    } else if (s < 2.25) {",
        "      hR += renderPromptActive('~/win-cr', 'main', clk, cmdDelta, (s - 1.30) / 0.85, true, true);",
        "    } else {",
        "      hR += renderTransient(cmdDelta);",
        "      if (s >= 2.45) {",
        "        hR += `<div class='line'>dumped pid=<span class='c-paper'>${H.orig_pid}</span>  file=<span class='c-wave'>${H.delta_ckpt_mib.toFixed(1)} MiB</span>  <span class='c-smoke'>freeze=${H.delta_freeze_ms.toFixed(1)} ms</span></div>`;",
        "        hR += `<div class='line'>gpu dtoh=<span class='c-paper'>${H.dtoh_mib.toFixed(1)} MiB</span>  weights_skipped=<span class='c-moss b'>${H.skipped_mib.toFixed(1)} MiB</span>  <span class='c-smoke'>(sealed)</span></div>`;",
        "      }",
        "      if (s >= 2.75 && s < 3.45) {",
        "        hR += renderIdlePrompt('~/win-cr', 'main', clk, blink);",
        "      } else if (s >= 3.45 && s < 4.15) {",
        "        hR += renderPromptActive('~/win-cr', 'main', clk, cmdKill, (s - 3.45) / 0.60, true, false);",
        "      } else if (s >= 4.15) {",
        "        hR += renderTransient(cmdKill);",
        "        if (s >= 4.35) {",
        "          hR += `<div class='line'><span class='c-shu'>SUCCESS: The process with PID ${H.orig_pid} has been terminated.</span></div>`;",
        "        }",
        "        if (s >= 4.60 && s < 5.75) {",
        "          hR += renderIdlePrompt('~/win-cr', 'main', clk, blink);",
        "        } else if (s >= 5.75 && s < 6.95) {",
        "          hR += renderPromptActive('~/win-cr', 'main', clk, cmdRest, (s - 5.75) / 1.05, true, false);",
        "        } else if (s >= 6.95) {",
        "          hR += renderTransient(cmdRest);",
        "          if (s >= 7.40) {",
        "            hR += `<div class='line'>restored pid=<span class='c-fuji b'>${H.restored_pid}</span>  weights=<span class='c-tide b'>${esc(H.weights_dptr_hex)}</span>  in <span class='c-moss b'>${H.restore_ms} ms</span></div>`;",
        "            hR += `<div class='line'>escrow adopted socket slot=<span class='c-tide b'>${H.restored_socket_slot}</span>  <span class='c-smoke'>(${H.failed_slots} failed slots)</span></div>`;",
        "            hR += renderIdlePrompt('~/win-cr', 'main', clk, blink);",
        "          }",
        "        }",
        "      }",
        "    }",
        "    pR.innerHTML = hR;",
        "",
        "    if (s < 2.25) {",
        "      setCaption(`Live <span class='cap-fuji'>CUDA</span> server on escrowed TCP socket (<span class='cap-fuji'>fd=${H.client_fd}</span>)`);",
        "    } else if (s < 4.30) {",
        "      setCaption(`Incremental dump skips <span class='cap-hi'>${Math.round(H.skipped_mib)} MiB</span> sealed weights`);",
        "    } else if (s < 7.35) {",
        "      setCaption(`<span class='cap-shu'>PID ${H.orig_pid}</span> evicted, <span class='cap-hi'>${Math.round(H.released_vram_mib)} MiB</span> VRAM freed while client stays connected`);",
        "    } else {",
        "      setCaption(`Restored onto <span class='cap-fuji'>PID ${H.restored_pid}</span> in <span class='cap-hi'>${H.restore_ms} ms</span> on original socket slot`);",
        "    }",
        "  }",
        "};",
        "window.renderAt(0.0);",
        "</script></body></html>",
    ]
    return "\n".join(lines)


def record_cuda_showcase(keyframe_dir=None, receipt_out=None, from_receipt=None):
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    ffmpeg_exe = find_ffmpeg()

    if from_receipt is not None and pathlib.Path(from_receipt).exists():
        payload = json.loads(pathlib.Path(from_receipt).read_text(encoding="utf-8"))
    else:
        payload = cuda_demo.run_cuda_vmm_showcase(weight_mib=256, verbose=True)
        if receipt_out is not None:
            out_p = pathlib.Path(receipt_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    validate_receipt(payload)
    wall_uri = load_wallpaper_data_uri()
    html_doc = build_sumi_cuda_html(payload, wall_uri)

    mp4_path = ASSETS_DIR / "wincr_cuda_demo.mp4"
    gif_path = ASSETS_DIR / "wincr_cuda_demo.gif"
    fps = 24
    duration_s = 19.2
    total_frames = int(round(fps * duration_s))

    with tempfile.TemporaryDirectory(prefix="wincr_cuda_rec_") as tmp_raw:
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
                    ("kf1_cuda_fork_spawn.png", 2.2),
                    ("kf2_cuda_fork_vram_saved.png", 5.5),
                    ("kf3_cuda_delta_skip.png", 10.7),
                    ("kf4_cuda_evicted_offline_tcp.png", 13.1),
                    ("kf5_cuda_escrow_restored.png", 17.8),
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
    record_cuda_showcase(kf_arg, rec_arg, from_arg)
