# WinCR Experimental

Standalone research workspace exploring user mode Windows checkpoint, restore, and process branching across boundaries outside standard process snapshots: CUDA device memory on WDDM, unproxied external TCP sockets bound to live I/O completion ports, lazy postcopy memory paging, hardware watchpoint time travel bisection, live Win32 desktop windows, and call stacks resumed across shifted DLL base addresses.

Every crate in this workspace runs unprivileged on Windows 11 x64 against real OS kernel objects, Winsock endpoints, user32 and gdi32 handles, and nvcuda driver allocations. Process migration pipelines terminate the source process via TerminateProcess and confirm process exit (while postcopy streams pages from a live server and rewind diagnoses an intentional access violation), verify negative integrity and collision gates, and emit a JSON receipt.

## Architecture

```text
0x0000_000A_0000_0000   CUDA VMM Immutable Weights Mapping (CU_MEM_HANDLE_TYPE_WIN32_KMT, PROT_READ)
0x0000_000A_4000_0000   CUDA VMM Mutable State & Embedded Device Pointer Table (PROT_READWRITE)
0x0000_0240_0000_0000   Postcopy Application View (1 GiB section alias, initial PAGE_NOACCESS)
0x0000_0260_0000_0000   Time Travel WriteWatch Arena (4 MiB, MEM_WRITE_WATCH, 4 KB delta pages)
0x0000_0290_0000_0000   Relocatable Execution Stack & Shared Frame State (pdata unwind target)
0x0000_0310_0000_0000   Postcopy Shadow Population View (1 GiB section alias, PAGE_READWRITE)
```

### CUDA VMM Checkpoint and Shared Weight Fork

On Windows WDDM, where the CUDA driver does not support process checkpointing, WinCR uses the CUDA Virtual Memory Management API to decouple device virtual addresses from physical allocations. Weights and mutable state reserve deterministic virtual addresses inside the Windows UVA window (0xA00000000 and 0xA40000000) via cuMemAddressReserve, map physical allocations created with cuMemCreate, and synchronize DMA transfers prior to sealing immutable weight pages read only through cuMemSetAccess. Because device virtual addresses stay identical across processes, 64 bit GPU pointers stored inside VRAM descriptor tables and PTX module globals remain valid after TerminateProcess reclaims all VRAM and a new PID restores from BLAKE3 deduplicated 64 KB chunks. For parallel GPU branching, a broker exports one physical weight allocation as a D3DKMT shareable handle (CU_MEM_HANDLE_TYPE_WIN32_KMT) that child processes import via cuMemImportFromShareableHandle at 0xA00000000 alongside private mutable state mappings.

### Unproxied Live TCP Kernel Handoff and Crash Escrow

Transferring an established external TCP connection across processes without a user mode stream proxy requires preserving both the kernel Transmission Control Block and the exact numeric SOCKET value inside application structures, even when the socket is already bound to an active I/O Completion Port. Destination workers reserve their target handle slot at process entry prior to Winsock initialization, accept WSADuplicateSocketW metadata from the source or an idle socket escrow holder, relocate the underlying AFD handle onto the exact original numeric slot via intra process DuplicateHandle before calling WSASocketW, and swap the live kernel completion binding onto a fresh IOCP through NtSetInformationFile with FileReplaceCompletionInformation (information class 61). Unread TCP bytes buffered by tcpip.sys while the server process is dead drain directly into the replacement PID over overlapped WSARecv without altering the client four tuple.

### User Mode Dual View Postcopy Lazy Migration

Windows lacks Linux userfaultfd, and populating a single virtual buffer inside a vectored exception handler exposes concurrent threads to partially written pages if protection flips to PAGE_READWRITE prior to completion. WinCR maps one pagefile backed section twice: a writable shadow view at 0x31000000000 and a PAGE_NOACCESS application view at 0x24000000000. When application threads fault on the application view, a first chance vectored exception handler coalesces concurrent faults on the same 64 KB chunk with RtlWaitOnAddress, fetches and BLAKE3 verifies the chunk over TCP into the writable shadow view, issues a memory fence, and flips only that 64 KB slice of the application view to PAGE_READWRITE. Ranges passed directly to kernel syscalls such as WriteFile are prefaulted across their span through a pager helper prior to kernel entry.

### Hardware Watchpoint Time Travel Bisection and Live Repair

Targets execute against a deterministic input tape inside a MEM_WRITE_WATCH arena while committing rolling 4 KB dirty page overlays through GetWriteWatch. After an access violation (0xC0000005) caused by a latent wild pointer corruption epochs earlier, WinCR locates the first checkpoint interval where the target field diverges via logarithmic static inspection of the saved page overlays without running target code. It then restores the last clean checkpoint onto a suspended worker thread armed through SetThreadContext with an 8 byte x64 hardware data write watchpoint in debug registers Dr0 and Dr7 (0x00090001). The first chance exception handler skips benign intermediate stores to that address by clearing Dr6 and setting the EFlags resume bit, traps the post store continuation instruction pointer and RtlVirtualUnwind call stack of the wild store, and branches a repaired execution that intercepts the bad store in memory and completes all remaining epochs.

### Win32 Desktop GUI Resurrection and Multi Window Fork

Kernel win32k window handles die with their owning process and receive new numeric values upon recreation. WinCR virtualizes window handles in cooperative GUI targets between stable canonical identifiers stored in application state and live physical HWNDs. On restore or parallel branching, windows and child controls (EDIT and BUTTON) are constructed under a no op stub WndProc so synchronous WM_NCCREATE and WM_CREATE dispatches do not reinitialize application state. WinCR restores window geometry, 32 bpp DIBSection backing pixels verified via GetDIBits, child EDIT text and EM_GETSEL selection ranges, SetTimer interval and tick counters, and unprocessed WM_APP messages drained from the pre kill queue before swapping GWLP_WNDPROC to the live translating procedure. Multiple forked GUI processes run side by side on the desktop from one checkpoint and diverge independently.

### Base Shifted Substrate Unwind Relocation

When a DLL mapped at Base A during checkpointing is forced to load at Base B in a new process (simulated deterministically by locking Base A as PAGE_NOACCESS before calling LoadLibraryW), WinCR validates binary compatibility by comparing the relocation normalized PE text section BLAKE3 digest. Rather than scanning raw stack memory heuristically and corrupting integer locals that happen to fall within the old module range, WinCR walks the captured thread CONTEXT and stack frames strictly through PE pdata unwind metadata via RtlLookupFunctionEntry and RtlVirtualUnwind. Across the controlled substrate DLL, it relocates Rip, exact stack return address slots, marked per boot stack frame security canaries, and RtlEncodePointer callbacks rekeyed across per process kernel ProcessCookie values (NtQueryInformationProcess class 36) before resuming execution via SetThreadContext while Base A remains PAGE_NOACCESS.

### Combined CUDA Speculative Fork and Live TCP Handoff

The combined pipeline composes CUDA VMM checkpointing, shared weight WIN32_KMT GPU branching, socket escrow, and IOCP class 61 socket handoff. An origin server running PTX kernels over a live unproxied TCP connection checkpoints at a frame boundary and terminates via TerminateProcess to release worker VRAM. While no GPU server process exists, the external TCP client continues transmitting request frames into the kernel buffer held open by socket escrow. Three concurrent GPU processes fork from the checkpoint sharing one physical WIN32_KMT weight mapping at 0xA00000000, run parallel speculative PTX rollouts, and rank their resulting VRAM digest prefixes. Pruned branches exit immediately, while the selected GPU process adopts the escrowed kernel TCP socket onto the original numeric SOCKET handle, rebinds its IOCP via FileReplaceCompletionInformation, processes the buffered frames sent while the server was dead, and completes the session without dropping the TCP connection.

## Measured Results

Measured on Windows 11 x64 across CUDA Driver API, Winsock IOCP, Win32 GUI, and native x64 workloads (GPU memory measured via NVML).

| Track | Workload | Measured Result |
| :--- | :--- | :--- |
| CUDA VMM checkpoint & delta | 64 MiB weights + 66 MiB mutable state across 3 PIDs | 238.7 MiB VRAM reclaimed on kill, 0xA00000000 GPUVAs preserved, 1,055 chunks reused on delta |
| CUDA 4 way WIN32_KMT fork | 4 concurrent GPU processes sharing 128 MiB weights at 0xA00000000 | 1,082.7 MiB VRAM vs 1,466.7 MiB across 4 concurrent unshared PIDs (384.0 MiB VRAM saved) |
| Unproxied TCP handoff (IOCP 61) | Live IOCP socket (slot 4536) with unread kernel frame across source kill | 135 ms pipeline, slot 4536 preserved, unread frame delivered on new PID, unbroken client four tuple |
| Socket crash escrow | Server killed mid session while external client sends frames 4 and 5 | 218 ms end to end pipeline, original slot preserved, buffered frames served cleanly |
| Dual view 1 GiB postcopy over TCP | 1 GiB virtual arena (262,144 pages), 4 worker threads, kernel WriteFile | 8.31 ms install, 2.67 ms to first query at 56 KiB application view working set (14 pages) |
| Hardware watchpoint crash bisector | Wild pointer store at epoch 11 causing 0xC0000005 crash at epoch 15 | 4 static probes isolate (10, 11), Dr0/Dr7 skips 2 benign writes, traps RVA +4 bytes, repair reaches epoch 20 |
| Win32 GUI resurrection & 4 way fork | Live HWND + EDIT selection + BUTTON + timer + 320x200 DIB + 2 queued msgs | Pixel identical GetDIBits restore, queued strokes replayed, 4 simultaneous live desktop GUI clones in 416 ms |
| Base shifted pdata stack relocation | 5 deep DLL frames parked at Base A, Base A locked PAGE_NOACCESS in new PID | 65 ms resume across 125.5 TiB base shift, 4 return slots and 3 canaries relocated, stack decoy untouched |
| Combined GPU fork + TCP handoff | GPU server killed, 2 frames sent while dead, 3 way KMT fork, TCB handoff | 1,186 ms total pipeline, selected GPU branch adopts slot 4836 and serves buffered + live frames |

## Usage

Build and run the experimental test suite from the repository root:

```powershell
$env:RUSTFLAGS="-D warnings"
cargo build --release --manifest-path experimental/Cargo.toml
cargo test --release --manifest-path experimental/Cargo.toml -- --test-threads=1
```

Run individual experimental pipelines or the full suite:

```powershell
.\experimental\target\release\wincr-exp.exe cuda-hibernate
.\experimental\target\release\wincr-exp.exe cuda-fork --branches 4
.\experimental\target\release\wincr-exp.exe tcp-handoff
.\experimental\target\release\wincr-exp.exe tcp-escrow
.\experimental\target\release\wincr-exp.exe postcopy1gib
.\experimental\target\release\wincr-exp.exe rewind-bisect
.\experimental\target\release\wincr-exp.exe gui-fork
.\experimental\target\release\wincr-exp.exe reloc-unwind
.\experimental\target\release\wincr-exp.exe combined-pipeline
.\experimental\target\release\wincr-exp.exe run-all
```
