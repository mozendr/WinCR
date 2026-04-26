# WinCR

Process checkpoint, restore, fast branching, and syscall rollback for x64 Windows in unprivileged user mode.

Unlike Linux, Windows has no fork syscall. Copying raw memory from one Windows process into another faults inside ntdll because each PID initializes its own heap cookies, loader structures, and worker pools, while sockets, pipes, and I/O completion ports remain bound to kernel handles. When a stateful Windows process crashes or needs isolated worker copies, the usual answer is a cold restart through CreateProcess.

WinCR avoids a kernel driver by separating application memory from per PID Windows system state. Targets started under WinCR place application heaps and VirtualAlloc reservations (including Node.js V8 cages and CPython arenas) inside fixed virtual address ranges tracked with MEM_WRITE_WATCH, while Windows system DLLs and OS loader structures stay native to each PID. WinCR can also attach directly to an already running x64 process by PID, freeze and catalog its native heaps, CRT descriptors, TLS bitmaps, and kernel handles through a temporary probe, and restore or branch it onto new PIDs with the WinCR runtime active for subsequent incremental dumps. Across both paths, WinCR maps saved memory as shared PAGE_WRITECOPY views, migrates process trees and live TCP sessions, and rolls back destructive file, registry, or network calls prior to kernel entry.

[![WinCR demo](assets/wincr_demo.gif)](assets/wincr_demo.mp4)

## Design

```text
0x0000_0180_0000_0000 .. 0x0000_0184_0000_0000   Application Heap Arena (16 GiB, 64 KB aligned, MEM_WRITE_WATCH)
0x0000_0190_0000_0000 .. 0x0000_01D0_0000_0000   VirtualAlloc / V8 Arena (256 GiB, 64 KB aligned, MEM_WRITE_WATCH)
0x0000_02F0_0000_0000                            Pinned WinCR Runtime DLL (/DYNAMICBASE:NO)
0x0000_0300_0000_0000 .. 0x0000_0301_0000_0000   Runtime Private Allocator (4 GiB, excluded from dumps)
Native PEB.ProcessHeap & Win32 system DLLs       Windows OS substrate (preserved per PID)
```

During a checkpoint, tracked threads park at restartable wait hooks while PssCaptureSnapshot clones the virtual address space and records thread contexts (including AVX2 register state), letting the live target resume while pages serialize to disk. Incremental dumps query dirty 4 KB pages from the Windows MMU through GetWriteWatch, falling back to BLAKE3 page diffing if an arena range was decommitted, reset, or reallocated at the same address.

Images also record kernel object state needed on wakeup: drained IoCompletion packet queues, WaitCompletionPacket bindings, WaitableTimer deadlines and intervals, overlapped file descriptors, Winsock listeners and established TCP sockets (including unread receive data via MSG_PEEK), named and anonymous pipe channels with unread kernel buffers, and shared memory sections.

On restore or branch creation, WinCR spawns suspended processes, maps saved extents as shared PAGE_WRITECOPY views, reconstructs handles and exact numeric socket slots, pairs pipes and restores queued bytes, rewrites child process handles across trees, updates stack cookies via .pdata unwinding, and releases all threads at a shared barrier. External TCP clients connected through the WinCR stream proxy stay open while the backend dies and resumes on a new PID.

For an already running process started outside WinCR, checkpointing injects a temporary probe DLL that walks all native process heaps without using the target heap, calibrates ucrtbase and msvcrt descriptor tables, drains queued completion packets, and unloads itself once PssCaptureSnapshot completes. On restore or branch creation, the frozen native heaps map at their original virtual addresses as PAGE_WRITECOPY sections while the WinCR runtime intercepts future frees and reallocations and routes new allocations into the tracked arena.

Under guarded execution, targets run inside a Windows Job Object with user mode detours on file mutation, registry writes, process creation, and outbound socket connections. Policy violations block the calling thread prior to kernel entry, rewind memory and workspace files to the last checkpoint boundary, and save an incident archive for deterministic replay or parallel policy testing.

## Benchmarks

Measured on Windows 11 x64 with CPython 3.13, Node.js 22.18, and native threaded workloads. Physical memory figures query K32QueryWorkingSetEx and count both private resident pages and the shared PAGE_WRITECOPY section.

| Workload | Cold / Full Baseline | WinCR | Difference |
| :--- | :--- | :--- | :--- |
| 8x CPython 3.13 workers (64 MiB buffer + 100k index) | 3,448 ms (CreateProcess x 8), 795.0 MiB RAM | 286 ms (8 parallel branches), 241.4 MiB net RAM | 12.1x faster, 553.6 MiB RAM saved |
| 512 MiB iterative dump (133,136 pages, 3 delta rounds) | 133,136 pages scanned, 521.5 MiB image, 946 ms | 137 pages scanned at cutover, 2.0 MiB delta, 64 ms (33 ms freeze) | 972x fewer pages scanned, 14.7x faster cutover |
| Node.js 22 HTTP server (32 MiB V8 state + 80k graph) | 1,574 ms cold boot to first HTTP 200 | 277 ms restore to first HTTP 200 on same port | 5.7x faster startup |
| Relaxation solver crash at epoch 15 (32 MiB state) | 1,034 ms restart from epoch 0, 33.6 MiB full image | 237 ms resume from 1.8 MiB dirty page delta | 4.4x faster recovery, 18.3x smaller image |

## Usage

Build and run tests:

```powershell
$env:RUSTFLAGS="-D warnings"
cargo build --release --workspace
cargo test --release --workspace
```

Launch a target, take a base and incremental checkpoint, restore after termination, and spawn four shared memory branches:

```powershell
New-Item -ItemType Directory -Force .\work | Out-Null
.\target\release\ntcr.exe launch --cwd .\work --receipt .\work\launch.json -- .\target\release\ntcr-recursive-stepper.exe . 2
$pid_target = (Get-Content .\work\launch.json | ConvertFrom-Json).launch.pid

.\target\release\ntcr.exe ckpt --pid $pid_target --out .\work\base.ckpt
Set-Content .\work\gen_00.go 1
.\target\release\ntcr.exe ckpt --pid $pid_target --parent .\work\base.ckpt --out .\work\delta.ckpt
Stop-Process -Id $pid_target -Force

Set-Content .\work\gen_01.go 1
.\target\release\ntcr.exe restore .\work\delta.ckpt --workspace .\work --strict-fidelity --wait-ms 5000
.\target\release\ntcr.exe fork .\work\delta.ckpt --branches 4 --workspace .\work --out-dir .\work\forks --wait-ms 5000
```

Attach to an already running process without the launcher, restore it after termination, and branch from it:

```powershell
$proc = Start-Process C:\Python313\python.exe -ArgumentList "-c `"import time; time.sleep(60)`"" -PassThru
.\target\release\ntcr.exe ckpt --pid $proc.Id --out .\work\attached.ckpt
Stop-Process -Id $proc.Id -Force
.\target\release\ntcr.exe restore .\work\attached.ckpt --workspace .\work
```

Iterative dirty page dump, process tree migration with PID virtualization, and proxied TCP session handoff across backend restarts:

```powershell
.\target\release\ntcr.exe predump --pid $pid_target --out-dir .\work\predump --rounds 3 --interval-ms 100

.\target\release\ntcr.exe ckpt-tree --pid $root_pid --out-dir .\work\tree_ckpt
.\target\release\ntcr.exe restore-tree .\work\tree_ckpt --strict-fidelity --virtualize-pid

Start-Process .\target\release\ntcr.exe -ArgumentList "proxy --listen 127.0.0.1:9000 --target 127.0.0.1:9001 --ctl-pipe app_proxy"
.\target\release\ntcr.exe restore .\work\session.ckpt --strict-fidelity --tcp-proxy-pipe app_proxy
```

Syscall rollback, incident replay, and parallel policy branching:

```powershell
.\target\release\ntcr.exe guard run --policy policy.json --workspace .\work --cow-overlay -- .\target\release\ntcr-stateful-agent.exe .\work file_overwrite
.\target\release\ntcr.exe guard replay --incident .\incidents_archive\incidents\inc-... --inject-lesson
.\target\release\ntcr.exe guard branch --ckpt .\sessions\...\checkpoints\gen_002.ntcr --worlds worlds.json --workspace .\work --commit-winner
```

Run the standalone Python demos:

```powershell
pip install -r demo/requirements.txt
C:\Python313\python.exe demo\zero_drop_tcp_migration.py
C:\Python313\python.exe demo\multiprocess_tree_pipeline.py
C:\Python313\python.exe demo\multiverse_forkserver.py
C:\Python313\python.exe demo\iterative_predump_1gib.py
C:\Python313\python.exe demo\live_tcp_timetravel.py
C:\Python313\python.exe demo\fork_python_pool.py
C:\Python313\python.exe demo\snapstart_node_service.py
C:\Python313\python.exe demo\spot_crash_recovery.py
```

## Limitations

Targets must run on Windows 10 or 11 x64 and restore on the same host OS build because saved call stacks reference exact system DLL offsets. Attaching to an already running process supports native binaries, FFmpeg, and CPython workloads, while active overlapped IOCP completion bindings, external proxied TCP handoff, hardware MEM_WRITE_WATCH dirty tracking on the first dump, and syscall rollback require starting the target under the WinCR launcher or guard supervisor.

WinCR reconstructs listening sockets, loopback TCP sockets within a process or tree, and external client TCP sessions routed through the WinCR stream proxy (with a 16 MiB outage buffer per session). Direct external TCP connections without the proxy cannot have kernel TCP sequence numbers synthesized from user mode, and Windows Tp thread pool callbacks are not captured.

Desktop GUI handles (win32k.sys window handles) and DirectX GPU contexts (dxgkrnl.sys) cannot be reconstructed from user mode. Guarded rollback is built for fault recovery and policy isolation of cooperative workloads; untrusted code that unhooks user mode detours or executes raw syscall instructions requires a VM boundary.
