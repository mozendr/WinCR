# WinCR

Process checkpoint, restore, fast branching, and syscall rollback for x64 Windows in unprivileged user mode.

Unlike Linux, Windows got no fork syscall. Copying raw memory from one Windows process into another faults inside ntdll because each PID initializes its own heap cookies, loader structures, and worker pools, while sockets, pipes, I/O completion ports, and WDDM GPU contexts remain bound to kernel handles. When a stateful Windows process crashes or needs isolated worker copies, the usual answer is a cold restart through CreateProcess.

WinCR avoids a kernel driver by separating application memory and device allocations from per PID Windows system state. Targets started under WinCR place application heaps and VirtualAlloc reservations (including Node.js V8 cages and CPython arenas) inside fixed virtual address ranges tracked with MEM_WRITE_WATCH, map CUDA Driver API allocations at deterministic virtual addresses through Virtual Memory Management, and keep Windows system DLLs and OS loader structures native to each PID. WinCR can also attach directly to an already running x64 process by PID, freeze and catalog its native heaps, CRT descriptors, TLS bitmaps, and kernel handles through a temporary probe, and restore or branch it onto new PIDs with the WinCR runtime active for subsequent incremental dumps. Across CPU and CUDA workloads, WinCR maps saved memory as shared PAGE_WRITECOPY views, shares read only VRAM weight tensors across parallel branches, streams live processes over TCP to a remote receiver without disk checkpoints, migrates process trees and live TCP sessions, and rolls back destructive file, registry, or network calls prior to kernel entry.

[![WinCR demo](assets/wincr_demo.gif)](assets/wincr_demo.mp4)

## Design

```text
0x0000_000C_0000_0000 .. 0x0000_0010_0000_0000   CUDA VMM Arena (16 GiB, 2 MiB extents & slabs)
0x0000_0180_0000_0000 .. 0x0000_0184_0000_0000   Application Heap Arena (16 GiB, 64 KB aligned, MEM_WRITE_WATCH)
0x0000_0190_0000_0000 .. 0x0000_01D0_0000_0000   VirtualAlloc / V8 Arena (256 GiB, 64 KB aligned, MEM_WRITE_WATCH)
0x0000_02F0_0000_0000                            Pinned WinCR Runtime DLL (/DYNAMICBASE:NO)
0x0000_0300_0000_0000 .. 0x0000_0301_0000_0000   Runtime Private Allocator (4 GiB, excluded from dumps)
Native PEB.ProcessHeap & Win32 system DLLs       Windows OS substrate (preserved per PID)
```

During a checkpoint, tracked threads park at restartable wait hooks while PssCaptureSnapshot clones the virtual address space and records thread contexts (including AVX2 register state), letting the live target resume while pages serialize to disk. Incremental dumps query dirty 4 KB pages from the Windows MMU through GetWriteWatch, falling back to BLAKE3 page diffing if an arena range was decommitted, reset, or reallocated at the same address.

On Windows WDDM, where the CUDA driver does not support process checkpointing, WinCR intercepts nvcuda.dll on load and routes cuMemAlloc and cuMemAllocPitch into deterministic cuMemAddressReserve and cuMemCreate mappings at 0xC00000000, suballocating small buffers inside 2 MiB slabs so 64 bit device pointers stored in VRAM stay valid across processes. Contexts, PTX and cubin modules, kernel functions, streams, and events use virtualized handles while module device globals are discovered at load time and tracked via cuModuleGetGlobal, and driver internal host allocations stay outside CPU snapshots. Read only weight allocations sealed immutable through ntcr_cuda_seal_immutable reject post seal writes, skip device to host copies during incremental dumps across verified allocation lineages, stream multi gigabyte VRAM snapshots directly to disk, release all VRAM on process exit, and share one physical allocation across forked branches through WIN32_KMT handles.

[![WinCR CUDA demo](assets/wincr_cuda_demo.gif)](assets/wincr_cuda_demo.mp4)

Images also record kernel object state needed on wakeup: drained IoCompletion packet queues, WaitCompletionPacket bindings, WaitableTimer deadlines and intervals, overlapped file descriptors, Winsock listeners and established TCP sockets (including unread receive data via MSG_PEEK), named and anonymous pipe channels with unread kernel buffers, and shared memory sections.

On restore or branch creation, WinCR spawns suspended processes, maps saved extents as shared PAGE_WRITECOPY views, reconstructs handles and exact numeric socket slots, pairs pipes and restores queued bytes, rewrites child process handles across trees, updates stack cookies via .pdata unwinding, restores CUDA contexts and VMM mappings, and releases all threads at a shared barrier. External TCP connections survive backend crashes either through the WinCR stream proxy or directly through the WinCR socket escrow process, which holds a duplicated AFD socket open by registration ID while the server PID is dead so tcpip.sys buffers incoming client frames sent after the checkpoint boundary, then places the socket back onto its original numeric SOCKET slot and swaps its completion port via NtSetInformationFile class 61.

For single PID diskless live migration over TCP, Round 0 verifies preflight identity, streams MEM_WRITE_WATCH arenas directly into pagefile backed SEC_COMMIT sections on the destination receiver, and preloads sealed CUDA VRAM weights into the destination broker while the source process keeps running. Iterative precopy rounds ship dirty 4 KB pages until the working set converges, after which a two phase cutover suspends the source, drains buffered backend socket bytes, transfers final dirty pages and thread contexts in bounded slices, preserves destination PE import tables, relocates shifted system DLL return addresses and exported function pointers through .pdata stack unwinding, verifies proxy handoff readiness before fencing commit, and releases an activation barrier prior to NtContinue. If any destination fidelity check or proxy handoff fails before commit is fenced, the destination candidate terminates and the suspended source resumes.

For an already running CPU process started outside WinCR, checkpointing injects a temporary probe DLL that walks all native process heaps without using the target heap, calibrates ucrtbase and msvcrt descriptor tables, drains queued completion packets, and unloads itself once PssCaptureSnapshot completes. On restore or branch creation, the frozen native heaps map at their original virtual addresses as PAGE_WRITECOPY sections while the WinCR runtime intercepts future frees and reallocations and routes new allocations into the tracked arena.

Under guarded execution, targets run inside a Windows Job Object with user mode detours on file mutation, registry writes, process creation, and outbound socket connections. Policy violations block the calling thread prior to kernel entry, rewind memory and workspace files to the last checkpoint boundary, and save an incident archive for deterministic replay or parallel policy testing.

## Benchmarks

Measured on Windows 11 x64 across CPython 3.13, Node.js 22.18, CUDA Driver API, and native threaded workloads. Host memory figures query K32QueryWorkingSetEx and count both private resident pages and the shared PAGE_WRITECOPY section; GPU memory figures query NVML.

| Workload | Cold / Full Baseline | WinCR | Difference |
| :--- | :--- | :--- | :--- |
| 8x CPython 3.13 workers (64 MiB buffer + 100k index) | 3,448 ms (CreateProcess x 8), 795.0 MiB RAM | 286 ms (8 parallel branches), 241.4 MiB net RAM | 12.1x faster, 553.6 MiB RAM saved |
| 4x CUDA branches (shared 128 MiB weight tensor) | 962.7 MiB VRAM across 4 concurrent PIDs | 578.7 MiB VRAM via shared WIN32_KMT mapping | 384.0 MiB VRAM saved |
| 512 MiB iterative dump (133,136 pages, 3 delta rounds) | 133,136 pages scanned, 521.5 MiB image, 946 ms | 137 pages scanned at cutover, 2.0 MiB delta, 64 ms (33 ms freeze) | 972x fewer pages scanned, 14.7x faster cutover |
| Node.js 22 HTTP server (32 MiB V8 state + 80k graph) | 1,574 ms cold boot to first HTTP 200 | 277 ms restore to first HTTP 200 on same port | 5.7x faster startup |
| Direct TCP crash recovery via socket escrow | Connection reset on TerminateProcess | 79 ms restore onto original SOCKET slot (97 ms to buffered reply) | No dropped bytes or client reconnect |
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

Checkpoint and fork a CUDA Driver API workload with shared VRAM weights, or recover an unproxied TCP server across termination via socket escrow:

```powershell
Set-Content .\work\phase2.go 1
.\target\release\ntcr.exe launch --cwd .\work --env NTCR_CUDA_WEIGHT_MIB=128 --receipt .\work\gpu.json -- .\target\release\ntcr-cuda-worker.exe .
$gpu_pid = (Get-Content .\work\gpu.json | ConvertFrom-Json).launch.pid
while (!(Test-Path .\work\phase2.ready)) { Start-Sleep -Milliseconds 20 }
.\target\release\ntcr.exe ckpt --pid $gpu_pid --out .\work\gpu_base.ckpt
Stop-Process -Id $gpu_pid -Force
Set-Content .\work\finish.go 1
.\target\release\ntcr.exe fork .\work\gpu_base.ckpt --branches 4 --workspace .\work --out-dir .\work\gpu_forks --wait-ms 15000

Start-Process .\target\release\ntcr.exe -ArgumentList "escrow --ctl-pipe app_escrow"
.\target\release\ntcr.exe launch --cwd .\work --env NTCR_TCP_ESCROW_PIPE=app_escrow --receipt .\work\tcp.json -- .\target\release\ntcr-tcp-escrow-worker.exe .
$srv_pid = (Get-Content .\work\tcp.json | ConvertFrom-Json).launch.pid
.\target\release\ntcr.exe ckpt --pid $srv_pid --out .\work\tcp_srv.ckpt
Stop-Process -Id $srv_pid -Force
.\target\release\ntcr.exe restore .\work\tcp_srv.ckpt --workspace .\work --tcp-escrow-pipe app_escrow --strict-fidelity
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

Stream a running CPU or CUDA process over TCP to a migration receiver without writing checkpoint files to disk, including live TCP session cutover:

```powershell
Start-Process .\target\release\ntcr.exe -ArgumentList "proxy --listen 0.0.0.0:9000 --target 127.0.0.1:9001 --ctl-tcp 0.0.0.0:9002 --ctl-token proxy_secret --handoff-bind 0.0.0.0 --handoff-advertise 127.0.0.1"
Start-Process .\target\release\ntcr.exe -ArgumentList "migrate-recv --listen 0.0.0.0:9400 --token mig_secret --workspace .\work_dst --rebind-listen 127.0.0.1:0 --strict-fidelity --once"
.\target\release\ntcr.exe migrate --pid $srv_pid --to 127.0.0.1:9400 --token mig_secret --max-rounds 4 --interval-ms 25 --tcp-proxy-ctl 127.0.0.1:9002 --tcp-proxy-token proxy_secret
```

Syscall rollback, incident replay, and parallel policy branching:

```powershell
.\target\release\ntcr.exe guard run --policy policy.json --workspace .\work --cow-overlay -- .\target\release\ntcr-stateful-agent.exe .\work file_overwrite
.\target\release\ntcr.exe guard replay --incident .\incidents_archive\incidents\inc-... --inject-lesson
.\target\release\ntcr.exe guard branch --ckpt .\sessions\...\checkpoints\gen_002.ntcr --worlds worlds.json --workspace .\work --commit-winner
```

Run the standalone Python demos (additional research prototypes live in [experimental/README.md](experimental/README.md)):

```powershell
pip install -r demo/requirements.txt
C:\Python313\python.exe demo\live_network_migration.py
C:\Python313\python.exe demo\cuda_vmm_showcase.py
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

Targets must run on Windows 10 or 11 x64 and restore or migrate onto a matching host OS build and WinCR image v5 format (with backward compatible decoding for v4 images). Across reboots or machines running the same OS build where KnownDlls base addresses shift, WinCR verifies normalized PE code digests before relocating recognized system DLL return addresses, exported function pointers, and delay load thunks via .pdata stack unwinding, and rejects differing OS builds during preflight because internal system DLL frame layouts can diverge across builds. Migration and proxy control traffic run over token authenticated TCP and should sit inside a private network or encrypted tunnel across untrusted links. Restored and launched child processes spawn with Control Flow Guard and hardware CET shadow stacks disabled so saved user mode call stacks and thread contexts can resume. Attaching to an already running process supports native CPU binaries, FFmpeg, and CPython workloads, while single PID diskless TCP live migration, CUDA checkpointing, active overlapped IOCP completion bindings, external TCP escrow or proxy handoff, hardware MEM_WRITE_WATCH dirty tracking on the first dump, and syscall rollback require starting the target under the WinCR launcher or guard supervisor.

CUDA checkpointing and live migration target a single VMM capable NVIDIA GPU via cuMemAlloc and cuMemAllocPitch, PTX and cubin modules, device globals, streams, and events (with cross GPU architecture migration requiring PTX modules), and fail closed if a target uses unified managed memory, stream ordered pools, pinned host memory registrations, host stream callbacks, or instantiated CUDA graphs. Direct TCP socket escrow preserves base Winsock AFD sockets on the same host at a quiesced protocol boundary, while cross host live TCP cutover routes external clients through the WinCR stream proxy; layered Winsock service providers are not supported. DirectX graphics contexts (dxgkrnl.sys) and Windows Tp thread pool callbacks are not captured in core WinCR, while Win32 GUI window reconstruction lives in the experimental workspace. Guarded rollback is built for fault recovery and policy isolation of cooperative workloads; untrusted code that unhooks user mode detours or executes raw syscall instructions requires a VM boundary.
