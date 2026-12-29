pub mod driver;

use anyhow::{bail, Context, Result};
use driver::{
    cu_check, query_nvml_global_vram_by_uuid, CuMemAccessDesc, CuMemAllocationPropRaw,
    CuMemLocation, CudaDriverApi, CUDA_SUCCESS, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR,
    CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR,
    CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_KMT_HANDLE_SUPPORTED,
    CU_DEVICE_ATTRIBUTE_VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED, CU_MEM_ACCESS_FLAGS_PROT_READ,
    CU_MEM_ACCESS_FLAGS_PROT_READWRITE, CU_MEM_ALLOC_GRANULARITY_MINIMUM,
    CU_MEM_HANDLE_TYPE_NONE, CU_MEM_HANDLE_TYPE_WIN32_KMT, CU_MEM_LOCATION_TYPE_DEVICE,
};
use exp_common::{
    hex_encode, terminate_and_confirm_dead, unix_ms, CapabilityReceipt, ChunkRef, ChunkStore,
    FidelityStatus,
};
use serde::{Deserialize, Serialize};
use std::ffi::{c_char, c_int, c_void, CString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};

pub const GPU_VA_WEIGHTS_BASE: u64 = 0x0000_000A_0000_0000;
pub const GPU_VA_STATE_BASE: u64 = 0x0000_000A_4000_0000;
pub const STATE_DESC_OFFSET: u64 = 0x0;
pub const STATE_META_OFFSET: u64 = 0x100;
pub const STATE_VEC_OFFSET: u64 = 0x1000;

pub const PTX_STATEFUL_INFERENCE_MODULE: &[u8] = b"\
.version 7.0
.target sm_75
.address_size 64

.visible .global .align 8 .u64 g_kernel_invocations = 0;

.visible .entry gpu_pointer_table_step(
    .param .u64 desc_table_dptr,
    .param .u32 branch_bias,
    .param .u32 n_elems
)
{
    .reg .pred %p<3>;
    .reg .u32 %r<14>;
    .reg .u64 %rd<14>;

    ld.param.u64 %rd1, [desc_table_dptr];
    ld.param.u32 %r1, [branch_bias];
    ld.param.u32 %r2, [n_elems];

    mov.u32 %r3, %ctaid.x;
    mov.u32 %r4, %ntid.x;
    mov.u32 %r5, %tid.x;
    mad.lo.u32 %r6, %r3, %r4, %r5;

    setp.ge.u32 %p1, %r6, %r2;
    @%p1 bra DONE;

    ld.global.u64 %rd2, [%rd1];
    ld.global.u64 %rd3, [%rd1+8];
    ld.global.u64 %rd4, [%rd1+16];

    mul.wide.u32 %rd5, %r6, 4;
    add.u64 %rd6, %rd2, %rd5;
    add.u64 %rd7, %rd3, %rd5;

    ld.global.u32 %r7, [%rd6];
    ld.global.u32 %r8, [%rd7];

    shl.b32 %r9, %r7, 7;
    shr.u32 %r10, %r7, 25;
    or.b32 %r11, %r9, %r10;
    xor.b32 %r12, %r8, %r11;
    mad.lo.u32 %r13, %r12, 1664525, %r7;
    add.u32 %r13, %r13, %r1;
    st.global.u32 [%rd7], %r13;

    setp.ne.u32 %p2, %r6, 0;
    @%p2 bra DONE;

    ld.global.u32 %r9, [%rd4];
    add.u32 %r9, %r9, 1;
    st.global.u32 [%rd4], %r9;
    st.global.u32 [%rd4+4], %r1;

    mov.u64 %rd8, g_kernel_invocations;
    ld.global.u64 %rd9, [%rd8];
    add.u64 %rd9, %rd9, 1;
    st.global.u64 [%rd8], %rd9;

DONE:
    ret;
}
\0";

#[repr(C)]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct GpuDescriptorTable {
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub meta_dptr: u64,
    pub magic: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct GpuMetaHeader {
    pub epoch_counter: u32,
    pub last_bias: u32,
    pub sentinel: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GpuAllocKind {
    ImmutableSharedWeights,
    MutableState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuAllocationRecord {
    pub alloc_id: u32,
    pub dptr: u64,
    pub size: u64,
    pub kind: GpuAllocKind,
    pub chunks: Vec<ChunkRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuGlobalSymbolRecord {
    pub symbol_name: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuModuleRecord {
    pub module_id: u32,
    pub ptx_bytes: Vec<u8>,
    pub globals: Vec<GpuGlobalSymbolRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuStreamRecord {
    pub stream_id: u32,
    pub flags: u32,
    pub priority: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CudaDeviceIdentity {
    pub device_name: String,
    pub device_uuid: [u8; 16],
    pub compute_major: i32,
    pub compute_minor: i32,
    pub driver_version: i32,
    pub total_vram_bytes: u64,
    pub vmm_granularity: u64,
    pub win32_kmt_shareable: bool,
    pub nvidia_cu_checkpoint_rc: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CudaCheckpointManifest {
    pub checkpoint_id: [u8; 32],
    pub parent_checkpoint_id: Option<[u8; 32]>,
    pub captured_pid: u32,
    pub captured_unix_ms: u64,
    pub device: CudaDeviceIdentity,
    pub allocations: Vec<GpuAllocationRecord>,
    pub modules: Vec<GpuModuleRecord>,
    pub streams: Vec<GpuStreamRecord>,
    pub dirty_chunks_written: usize,
    pub unchanged_chunks_reused: usize,
    pub num_elements: u32,
}

pub struct LiveVmmMapping {
    pub alloc_id: u32,
    pub dptr: u64,
    pub size: usize,
    pub phys_handle: u64,
    pub kind: GpuAllocKind,
    pub exported_kmt_handle: Option<u32>,
}

pub struct LiveCudaSession {
    pub api: CudaDriverApi,
    pub dev: c_int,
    pub ctx: *mut c_void,
    pub identity: CudaDeviceIdentity,
    pub mappings: Vec<LiveVmmMapping>,
    pub modules: Vec<(u32, *mut c_void, Vec<u8>)>,
    pub streams: Vec<(u32, *mut c_void, u32, i32)>,
}

impl LiveCudaSession {
    pub fn create() -> Result<Option<Self>> {
        let Some(api) = CudaDriverApi::load()? else {
            return Ok(None);
        };
        unsafe {
            let mut dev: c_int = 0;
            if (api.cu_device_get)(&mut dev, 0) != CUDA_SUCCESS {
                return Ok(None);
            }
            let mut vmm_sup = 0;
            (api.cu_device_get_attribute)(
                &mut vmm_sup,
                CU_DEVICE_ATTRIBUTE_VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED,
                dev,
            );
            if vmm_sup == 0 {
                return Ok(None);
            }
            let mut kmt_sup = 0;
            (api.cu_device_get_attribute)(
                &mut kmt_sup,
                CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_KMT_HANDLE_SUPPORTED,
                dev,
            );
            let mut maj = 0;
            let mut min = 0;
            (api.cu_device_get_attribute)(
                &mut maj,
                CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR,
                dev,
            );
            (api.cu_device_get_attribute)(
                &mut min,
                CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR,
                dev,
            );
            let mut drv_ver = 0;
            (api.cu_driver_get_version)(&mut drv_ver);
            let mut total_mem = 0usize;
            (api.cu_device_total_mem)(&mut total_mem, dev);
            let mut name_buf = [0u8; 128];
            (api.cu_device_get_name)(name_buf.as_mut_ptr() as *mut c_char, 128, dev);
            let nul = name_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_buf.len());
            let device_name = String::from_utf8_lossy(&name_buf[..nul]).to_string();
            let mut uuid = [0u8; 16];
            (api.cu_device_get_uuid)(&mut uuid, dev);

            let nvidia_cu_checkpoint_rc = if let Some(f) = api.cu_checkpoint_get_state {
                let mut st = 0;
                f(std::process::id(), &mut st)
            } else {
                -1
            };

            let mut ctx: *mut c_void = null_mut();
            cu_check((api.cu_ctx_create)(&mut ctx, 0, dev), "cuCtxCreate_v2")?;

            let prop = CuMemAllocationPropRaw::device_pinned(dev, CU_MEM_HANDLE_TYPE_NONE);
            let mut gran = 0usize;
            if let Err(e) = cu_check(
                (api.cu_mem_get_granularity)(
                    &mut gran,
                    &prop,
                    CU_MEM_ALLOC_GRANULARITY_MINIMUM,
                ),
                "cuMemGetAllocationGranularity",
            ) {
                let _ = (api.cu_ctx_destroy)(ctx);
                return Err(e);
            }

            let identity = CudaDeviceIdentity {
                device_name,
                device_uuid: uuid,
                compute_major: maj,
                compute_minor: min,
                driver_version: drv_ver,
                total_vram_bytes: total_mem as u64,
                vmm_granularity: gran as u64,
                win32_kmt_shareable: kmt_sup != 0,
                nvidia_cu_checkpoint_rc,
            };

            Ok(Some(Self {
                api,
                dev,
                ctx,
                identity,
                mappings: Vec::new(),
                modules: Vec::new(),
                streams: Vec::new(),
            }))
        }
    }

    fn bind_ctx(&self) -> Result<()> {
        unsafe { cu_check((self.api.cu_ctx_set_current)(self.ctx), "cuCtxSetCurrent") }
    }

    pub fn align_to_granularity(&self, bytes: usize) -> usize {
        let g = self.identity.vmm_granularity as usize;
        bytes.div_ceil(g) * g
    }

    pub fn query_free_and_total_vram(&self) -> Result<(u64, u64)> {
        if let Some(pair) = query_nvml_global_vram_by_uuid(&self.identity.device_uuid, self.dev as u32) {
            return Ok(pair);
        }
        self.bind_ctx()?;
        let mut free_b = 0usize;
        let mut total_b = 0usize;
        unsafe {
            cu_check(
                (self.api.cu_mem_get_info)(&mut free_b, &mut total_b),
                "cuMemGetInfo_v2",
            )?;
        }
        Ok((free_b as u64, total_b as u64))
    }

    pub fn alloc_exact_vmm(
        &mut self,
        alloc_id: u32,
        requested_dptr: u64,
        requested_size: usize,
        kind: GpuAllocKind,
        export_kmt: bool,
    ) -> Result<u64> {
        self.bind_ctx()?;
        let htype = if export_kmt {
            CU_MEM_HANDLE_TYPE_WIN32_KMT
        } else {
            CU_MEM_HANDLE_TYPE_NONE
        };
        let prop = CuMemAllocationPropRaw::device_pinned(self.dev, htype);
        let mut gran = 0usize;
        unsafe {
            cu_check(
                (self.api.cu_mem_get_granularity)(
                    &mut gran,
                    &prop,
                    CU_MEM_ALLOC_GRANULARITY_MINIMUM,
                ),
                "cuMemGetAllocationGranularity(alloc)",
            )?;
        }
        let size = requested_size.div_ceil(gran) * gran;
        let mut got_dptr = 0u64;
        unsafe {
            cu_check(
                (self.api.cu_mem_address_reserve)(
                    &mut got_dptr,
                    size,
                    gran,
                    requested_dptr,
                    0,
                ),
                "cuMemAddressReserve",
            )?;
            if got_dptr != requested_dptr {
                let _ = (self.api.cu_mem_address_free)(got_dptr, size);
                bail!(
                    "exact GPUVA reservation collision: requested 0x{:x}, driver offered 0x{:x}",
                    requested_dptr,
                    got_dptr
                );
            }

            let mut phys = 0u64;
            if let Err(e) = cu_check(
                (self.api.cu_mem_create)(&mut phys, size, &prop, 0),
                "cuMemCreate",
            ) {
                let _ = (self.api.cu_mem_address_free)(got_dptr, size);
                return Err(e);
            }

            if let Err(e) = cu_check(
                (self.api.cu_mem_map)(got_dptr, size, 0, phys, 0),
                "cuMemMap",
            ) {
                let _ = (self.api.cu_mem_release)(phys);
                let _ = (self.api.cu_mem_address_free)(got_dptr, size);
                return Err(e);
            }

            let acc = CuMemAccessDesc {
                location: CuMemLocation {
                    loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
                    id: self.dev,
                },
                flags: CU_MEM_ACCESS_FLAGS_PROT_READWRITE,
            };
            if let Err(e) = cu_check(
                (self.api.cu_mem_set_access)(got_dptr, size, &acc, 1),
                "cuMemSetAccess",
            ) {
                let _ = (self.api.cu_mem_unmap)(got_dptr, size);
                let _ = (self.api.cu_mem_release)(phys);
                let _ = (self.api.cu_mem_address_free)(got_dptr, size);
                return Err(e);
            }

            let exported_kmt_handle = if export_kmt {
                let mut kmt: u32 = 0;
                if let Err(e) = cu_check(
                    (self.api.cu_mem_export_shareable)(
                        &mut kmt as *mut u32 as *mut c_void,
                        phys,
                        CU_MEM_HANDLE_TYPE_WIN32_KMT,
                        0,
                    ),
                    "cuMemExportToShareableHandle(WIN32_KMT)",
                ) {
                    let _ = (self.api.cu_mem_unmap)(got_dptr, size);
                    let _ = (self.api.cu_mem_release)(phys);
                    let _ = (self.api.cu_mem_address_free)(got_dptr, size);
                    return Err(e);
                }
                Some(kmt)
            } else {
                None
            };

            self.mappings.push(LiveVmmMapping {
                alloc_id,
                dptr: got_dptr,
                size,
                phys_handle: phys,
                kind,
                exported_kmt_handle,
            });
            Ok(got_dptr)
        }
    }

    pub fn import_shared_kmt_at_exact_vmm(
        &mut self,
        alloc_id: u32,
        requested_dptr: u64,
        requested_size: usize,
        kmt_handle: u32,
    ) -> Result<u64> {
        self.bind_ctx()?;
        let prop = CuMemAllocationPropRaw::device_pinned(self.dev, CU_MEM_HANDLE_TYPE_WIN32_KMT);
        let mut gran = 0usize;
        unsafe {
            cu_check(
                (self.api.cu_mem_get_granularity)(
                    &mut gran,
                    &prop,
                    CU_MEM_ALLOC_GRANULARITY_MINIMUM,
                ),
                "cuMemGetAllocationGranularity(import)",
            )?;
        }
        let size = requested_size.div_ceil(gran) * gran;
        unsafe {
            let mut got_dptr = 0u64;
            cu_check(
                (self.api.cu_mem_address_reserve)(
                    &mut got_dptr,
                    size,
                    gran,
                    requested_dptr,
                    0,
                ),
                "cuMemAddressReserve(import)",
            )?;
            if got_dptr != requested_dptr {
                let _ = (self.api.cu_mem_address_free)(got_dptr, size);
                bail!(
                    "exact shared GPUVA collision: requested 0x{:x}, got 0x{:x}",
                    requested_dptr,
                    got_dptr
                );
            }
            let mut phys = 0u64;
            if let Err(e) = cu_check(
                (self.api.cu_mem_import_shareable)(
                    &mut phys,
                    kmt_handle as usize as *mut c_void,
                    CU_MEM_HANDLE_TYPE_WIN32_KMT,
                ),
                "cuMemImportFromShareableHandle(WIN32_KMT)",
            ) {
                let _ = (self.api.cu_mem_address_free)(got_dptr, size);
                return Err(e);
            }
            if let Err(e) = cu_check(
                (self.api.cu_mem_map)(got_dptr, size, 0, phys, 0),
                "cuMemMap(import)",
            ) {
                let _ = (self.api.cu_mem_release)(phys);
                let _ = (self.api.cu_mem_address_free)(got_dptr, size);
                return Err(e);
            }
            let acc = CuMemAccessDesc {
                location: CuMemLocation {
                    loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
                    id: self.dev,
                },
                flags: CU_MEM_ACCESS_FLAGS_PROT_READ,
            };
            if let Err(e) = cu_check(
                (self.api.cu_mem_set_access)(got_dptr, size, &acc, 1),
                "cuMemSetAccess(PROT_READ)",
            ) {
                let _ = (self.api.cu_mem_unmap)(got_dptr, size);
                let _ = (self.api.cu_mem_release)(phys);
                let _ = (self.api.cu_mem_address_free)(got_dptr, size);
                return Err(e);
            }
            self.mappings.push(LiveVmmMapping {
                alloc_id,
                dptr: got_dptr,
                size,
                phys_handle: phys,
                kind: GpuAllocKind::ImmutableSharedWeights,
                exported_kmt_handle: Some(kmt_handle),
            });
            Ok(got_dptr)
        }
    }

    pub fn seal_weights_readonly(&self, dptr: u64) -> Result<()> {
        self.bind_ctx()?;
        let m = self
            .mappings
            .iter()
            .find(|m| m.dptr == dptr)
            .ok_or_else(|| anyhow::anyhow!("unknown GPU mapping 0x{dptr:x}"))?;
        let acc = CuMemAccessDesc {
            location: CuMemLocation {
                loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
                id: self.dev,
            },
            flags: CU_MEM_ACCESS_FLAGS_PROT_READ,
        };
        unsafe {
            cu_check((self.api.cu_ctx_synchronize)(), "cuCtxSynchronize(pre_seal_ro)")?;
            cu_check(
                (self.api.cu_mem_set_access)(m.dptr, m.size, &acc, 1),
                "cuMemSetAccess(seal_readonly)",
            )?;
            cu_check((self.api.cu_ctx_synchronize)(), "cuCtxSynchronize(post_seal_ro)")
        }
    }

    pub fn load_ptx_module(&mut self, module_id: u32, ptx_nul_terminated: &[u8]) -> Result<*mut c_void> {
        if !ptx_nul_terminated.contains(&0) {
            bail!("PTX module buffer must be NUL-terminated");
        }
        self.bind_ctx()?;
        let mut hmod: *mut c_void = null_mut();
        unsafe {
            cu_check(
                (self.api.cu_module_load_data)(&mut hmod, ptx_nul_terminated.as_ptr() as *const c_void),
                "cuModuleLoadData",
            )?;
        }
        self.modules
            .push((module_id, hmod, ptx_nul_terminated.to_vec()));
        Ok(hmod)
    }

    pub fn get_function(&self, module_id: u32, symbol: &str) -> Result<*mut c_void> {
        self.bind_ctx()?;
        let &(_, hmod, _) = self
            .modules
            .iter()
            .find(|&&(id, _, _)| id == module_id)
            .ok_or_else(|| anyhow::anyhow!("missing module_id {module_id}"))?;
        let cs = CString::new(symbol)?;
        let mut hfn: *mut c_void = null_mut();
        unsafe {
            cu_check(
                (self.api.cu_module_get_function)(&mut hfn, hmod, cs.as_ptr()),
                "cuModuleGetFunction",
            )?;
        }
        Ok(hfn)
    }

    pub fn read_module_global_u64(&self, module_id: u32, symbol: &str) -> Result<u64> {
        self.bind_ctx()?;
        let &(_, hmod, _) = self
            .modules
            .iter()
            .find(|&&(id, _, _)| id == module_id)
            .ok_or_else(|| anyhow::anyhow!("missing module_id {module_id}"))?;
        let cs = CString::new(symbol)?;
        let mut gptr = 0u64;
        let mut gsize = 0usize;
        let mut val = 0u64;
        unsafe {
            cu_check(
                (self.api.cu_module_get_global)(&mut gptr, &mut gsize, hmod, cs.as_ptr()),
                "cuModuleGetGlobal_v2",
            )?;
            if gsize != 8 {
                bail!("expected 8-byte u64 device global {symbol}, got {gsize} bytes");
            }
            cu_check(
                (self.api.cu_memcpy_dtoh)(&mut val as *mut u64 as *mut c_void, gptr, 8),
                "cuMemcpyDtoH(global)",
            )?;
        }
        Ok(val)
    }

    pub fn write_module_global_bytes(&self, module_id: u32, symbol: &str, bytes: &[u8]) -> Result<()> {
        self.bind_ctx()?;
        let &(_, hmod, _) = self
            .modules
            .iter()
            .find(|&&(id, _, _)| id == module_id)
            .ok_or_else(|| anyhow::anyhow!("missing module_id {module_id}"))?;
        let cs = CString::new(symbol)?;
        let mut gptr = 0u64;
        let mut gsize = 0usize;
        unsafe {
            cu_check(
                (self.api.cu_module_get_global)(&mut gptr, &mut gsize, hmod, cs.as_ptr()),
                "cuModuleGetGlobal_v2",
            )?;
            if bytes.len() > gsize {
                bail!("global {symbol} size mismatch: {} > {}", bytes.len(), gsize);
            }
            cu_check(
                (self.api.cu_memcpy_htod)(gptr, bytes.as_ptr() as *const c_void, bytes.len()),
                "cuMemcpyHtoD(global)",
            )?;
        }
        Ok(())
    }

    pub fn create_stream(&mut self, stream_id: u32, flags: u32, priority: i32) -> Result<*mut c_void> {
        self.bind_ctx()?;
        let mut hst: *mut c_void = null_mut();
        unsafe {
            cu_check(
                (self.api.cu_stream_create_with_priority)(&mut hst, flags, priority),
                "cuStreamCreateWithPriority",
            )?;
        }
        self.streams.push((stream_id, hst, flags, priority));
        Ok(hst)
    }

    pub fn upload_bytes(&self, dst_dptr: u64, data: &[u8]) -> Result<()> {
        self.bind_ctx()?;
        unsafe {
            cu_check(
                (self.api.cu_memcpy_htod)(dst_dptr, data.as_ptr() as *const c_void, data.len()),
                &format!(
                    "cuMemcpyHtoD_v2(dst=0x{dst_dptr:x}, host=0x{:x}, len={})",
                    data.as_ptr() as usize,
                    data.len()
                ),
            )
        }
    }

    pub fn download_bytes(&self, src_dptr: u64, len: usize) -> Result<Vec<u8>> {
        self.bind_ctx()?;
        let mut out = vec![0u8; len];
        unsafe {
            cu_check(
                (self.api.cu_memcpy_dtoh)(out.as_mut_ptr() as *mut c_void, src_dptr, len),
                "cuMemcpyDtoH_v2",
            )?;
        }
        Ok(out)
    }

    pub fn launch_pointer_table_step(
        &self,
        stream_id: u32,
        desc_table_dptr: u64,
        branch_bias: u32,
        n_elems: u32,
    ) -> Result<()> {
        let hfn = self.get_function(1, "gpu_pointer_table_step")?;
        let &(_, hst, _, _) = self
            .streams
            .iter()
            .find(|&&(id, _, _, _)| id == stream_id)
            .ok_or_else(|| anyhow::anyhow!("missing stream_id {stream_id}"))?;
        let mut arg_desc = desc_table_dptr;
        let mut arg_bias = branch_bias;
        let mut arg_n = n_elems;
        let mut params: [*mut c_void; 3] = [
            &mut arg_desc as *mut u64 as *mut c_void,
            &mut arg_bias as *mut u32 as *mut c_void,
            &mut arg_n as *mut u32 as *mut c_void,
        ];
        let block = 256u32;
        let grid = n_elems.div_ceil(block);
        unsafe {
            cu_check(
                (self.api.cu_launch_kernel)(
                    hfn,
                    grid,
                    1,
                    1,
                    block,
                    1,
                    1,
                    0,
                    hst,
                    params.as_mut_ptr(),
                    null_mut(),
                ),
                "cuLaunchKernel(gpu_pointer_table_step)",
            )?;
            cu_check(
                (self.api.cu_stream_synchronize)(hst),
                "cuStreamSynchronize",
            )?;
        }
        Ok(())
    }

    pub fn checkpoint_to_store(
        &self,
        store: &ChunkStore,
        manifest_out: &Path,
        parent_manifest: Option<&CudaCheckpointManifest>,
        num_elements: u32,
    ) -> Result<CudaCheckpointManifest> {
        for &(sid, hst, _, _) in &self.streams {
            unsafe {
                cu_check(
                    (self.api.cu_stream_synchronize)(hst),
                    &format!("quiesce stream {sid}"),
                )?;
                let q = (self.api.cu_stream_query)(hst);
                if q != CUDA_SUCCESS {
                    bail!("stream {sid} not quiescent after synchronize: {q}");
                }
            }
        }
        unsafe {
            cu_check((self.api.cu_ctx_synchronize)(), "cuCtxSynchronize")?;
        }

        let mut alloc_records = Vec::with_capacity(self.mappings.len());
        let mut total_dirty = 0usize;
        let mut total_reused = 0usize;

        for m in &self.mappings {
            let raw = self.download_bytes(m.dptr, m.size)?;
            let parent_chunks = parent_manifest.and_then(|pm| {
                pm.allocations
                    .iter()
                    .find(|pa| pa.alloc_id == m.alloc_id && pa.dptr == m.dptr && pa.size == m.size as u64)
                    .map(|pa| pa.chunks.as_slice())
            });
            let (chunks, newly_written, reused) = store.put_slice_dedup(&raw, parent_chunks)?;
            total_dirty += newly_written;
            total_reused += reused;
            alloc_records.push(GpuAllocationRecord {
                alloc_id: m.alloc_id,
                dptr: m.dptr,
                size: m.size as u64,
                kind: m.kind,
                chunks,
            });
        }

        let mut mod_records = Vec::with_capacity(self.modules.len());
        for &(mid, _, ref ptx) in &self.modules {
            let inv_val = self.read_module_global_u64(mid, "g_kernel_invocations")?;
            mod_records.push(GpuModuleRecord {
                module_id: mid,
                ptx_bytes: ptx.clone(),
                globals: vec![GpuGlobalSymbolRecord {
                    symbol_name: "g_kernel_invocations".into(),
                    bytes: inv_val.to_le_bytes().to_vec(),
                }],
            });
        }

        let stream_records: Vec<GpuStreamRecord> = self
            .streams
            .iter()
            .map(|&(sid, _, flags, prio)| GpuStreamRecord {
                stream_id: sid,
                flags,
                priority: prio,
            })
            .collect();

        let mut manifest = CudaCheckpointManifest {
            checkpoint_id: [0u8; 32],
            parent_checkpoint_id: parent_manifest.map(|p| p.checkpoint_id),
            captured_pid: std::process::id(),
            captured_unix_ms: unix_ms(),
            device: self.identity.clone(),
            allocations: alloc_records,
            modules: mod_records,
            streams: stream_records,
            dirty_chunks_written: total_dirty,
            unchanged_chunks_reused: total_reused,
            num_elements,
        };
        manifest.checkpoint_id = compute_cuda_manifest_digest(&manifest);
        fs::write(manifest_out, serde_json::to_vec_pretty(&manifest)?)?;
        Ok(manifest)
    }

    pub fn restore_from_store(
        &mut self,
        store: &ChunkStore,
        manifest: &CudaCheckpointManifest,
        shared_weights_kmt: Option<u32>,
    ) -> Result<()> {
        self.bind_ctx()?;
        let expected_id = compute_cuda_manifest_digest(manifest);
        if manifest.checkpoint_id != expected_id {
            bail!("CUDA checkpoint manifest integrity digest mismatch");
        }
        if self.identity.device_uuid != manifest.device.device_uuid {
            bail!("GPU device UUID mismatch on restore");
        }
        if self.identity.compute_major != manifest.device.compute_major
            || self.identity.compute_minor != manifest.device.compute_minor
        {
            bail!("GPU compute capability mismatch on restore");
        }
        let immutable_count = manifest
            .allocations
            .iter()
            .filter(|a| a.kind == GpuAllocKind::ImmutableSharedWeights)
            .count();
        if shared_weights_kmt.is_some() && immutable_count > 1 {
            bail!("single KMT handle supplied for multi-weight manifest");
        }

        for ar in &manifest.allocations {
            match (ar.kind, shared_weights_kmt) {
                (GpuAllocKind::ImmutableSharedWeights, Some(kmt)) => {
                    self.import_shared_kmt_at_exact_vmm(
                        ar.alloc_id,
                        ar.dptr,
                        ar.size as usize,
                        kmt,
                    )?;
                }
                _ => {
                    let dptr = self.alloc_exact_vmm(
                        ar.alloc_id,
                        ar.dptr,
                        ar.size as usize,
                        ar.kind,
                        false,
                    )?;
                    let payload = store.materialize_verified(&ar.chunks, ar.size as usize)?;
                    self.upload_bytes(dptr, &payload)?;
                    if ar.kind == GpuAllocKind::ImmutableSharedWeights {
                        self.seal_weights_readonly(dptr)?;
                    }
                }
            }
        }

        for mr in &manifest.modules {
            self.load_ptx_module(mr.module_id, &mr.ptx_bytes)?;
            for g in &mr.globals {
                self.write_module_global_bytes(mr.module_id, &g.symbol_name, &g.bytes)?;
            }
        }

        for sr in &manifest.streams {
            self.create_stream(sr.stream_id, sr.flags, sr.priority)?;
        }
        Ok(())
    }
}

impl Drop for LiveCudaSession {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.api.cu_ctx_set_current)(self.ctx);
            for &(_, hst, _, _) in &self.streams {
                let _ = (self.api.cu_stream_destroy)(hst);
            }
            for &(_, hmod, _) in &self.modules {
                let _ = (self.api.cu_module_unload)(hmod);
            }
            for m in &self.mappings {
                let _ = (self.api.cu_mem_unmap)(m.dptr, m.size);
                let _ = (self.api.cu_mem_release)(m.phys_handle);
                let _ = (self.api.cu_mem_address_free)(m.dptr, m.size);
            }
            if !self.ctx.is_null() {
                let _ = (self.api.cu_ctx_destroy)(self.ctx);
            }
        }
    }
}

pub fn compute_cuda_manifest_digest(m: &CudaCheckpointManifest) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&m.captured_pid.to_le_bytes());
    h.update(&m.captured_unix_ms.to_le_bytes());
    h.update(&m.device.device_uuid);
    h.update(&m.device.compute_major.to_le_bytes());
    h.update(&m.device.compute_minor.to_le_bytes());
    h.update(&m.num_elements.to_le_bytes());
    if let Some(p) = &m.parent_checkpoint_id {
        h.update(&[1]);
        h.update(p);
    } else {
        h.update(&[0]);
    }
    for ar in &m.allocations {
        h.update(&ar.alloc_id.to_le_bytes());
        h.update(&ar.dptr.to_le_bytes());
        h.update(&ar.size.to_le_bytes());
        let k: u8 = match ar.kind {
            GpuAllocKind::ImmutableSharedWeights => 1,
            GpuAllocKind::MutableState => 2,
        };
        h.update(&[k]);
        for c in &ar.chunks {
            h.update(&c.offset.to_le_bytes());
            h.update(&c.len.to_le_bytes());
            h.update(&c.blake3);
        }
    }
    for mr in &m.modules {
        h.update(&mr.module_id.to_le_bytes());
        h.update(&mr.ptx_bytes);
        for g in &mr.globals {
            h.update(g.symbol_name.as_bytes());
            h.update(&g.bytes);
        }
    }
    for sr in &m.streams {
        h.update(&sr.stream_id.to_le_bytes());
        h.update(&sr.flags.to_le_bytes());
        h.update(&sr.priority.to_le_bytes());
    }
    *h.finalize().as_bytes()
}

pub fn deterministic_weights(n_elems: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(n_elems);
    let mut s = 0x9E37_79B9u32;
    for i in 0..n_elems {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223) ^ (i as u32);
        out.push(s);
    }
    out
}

pub fn deterministic_initial_state(n_elems: usize) -> Vec<u32> {
    (0..n_elems)
        .map(|i| (i as u32).wrapping_mul(2654435761) ^ 0xA5A5_5A5A)
        .collect()
}

pub fn cpu_reference_step(weights: &[u32], state: &mut [u32], branch_bias: u32) {
    for (s, &w) in state.iter_mut().zip(weights.iter()) {
        let rot = w.rotate_left(7);
        let x = (*s ^ rot).wrapping_mul(1664525).wrapping_add(w).wrapping_add(branch_bias);
        *s = x;
    }
}

pub fn locate_exp_binary(bin_name: &str) -> Result<PathBuf> {
    let self_exe = std::env::current_exe()?;
    let mut candidates = Vec::new();
    if let Some(dir) = self_exe.parent() {
        candidates.push(dir.join(format!("{bin_name}.exe")));
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join(format!("{bin_name}.exe")));
        }
    }
    for c in candidates {
        if c.exists() {
            return Ok(c);
        }
    }
    bail!("unable to locate experimental binary {bin_name}.exe near {}", self_exe.display())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerStageReport {
    pub pid: u32,
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub embedded_weights_ptr_in_vram: u64,
    pub embedded_state_ptr_in_vram: u64,
    pub epoch_counter: u32,
    pub module_global_invocations: u64,
    pub state_blake3: String,
    pub dirty_chunks_written: usize,
    pub unchanged_chunks_reused: usize,
    pub nvidia_cu_checkpoint_rc: i32,
    pub device_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CudaHibernationReport {
    pub device_name: String,
    pub nvidia_native_cu_checkpoint_rc: i32,
    pub weights_bytes: u64,
    pub state_bytes: u64,
    pub free_vram_while_active_bytes: u64,
    pub free_vram_during_hibernation_bytes: u64,
    pub vram_recovered_on_kill_bytes: i64,
    pub gen0_pid: u32,
    pub gen1_pid: u32,
    pub gen2_pid: u32,
    pub exact_device_pointers_preserved: bool,
    pub delta_dirty_chunks: usize,
    pub delta_reused_weight_and_clean_chunks: usize,
    pub final_module_global_invocations: u64,
    pub cpu_reference_digest_matched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CudaSharedForkBranchResult {
    pub branch_id: usize,
    pub pid: u32,
    pub branch_bias: u32,
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub epoch_counter: u32,
    pub module_global_invocations: u64,
    pub state_blake3: String,
    pub cpu_reference_matched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CudaSharedForkReport {
    pub device_name: String,
    pub shared_kmt_handle: u32,
    pub shared_weights_bytes_per_branch: u64,
    pub branch_count: usize,
    pub single_unshared_process_vram_bytes: u64,
    pub measured_unshared_4_branches_vram_bytes: u64,
    pub vram_used_for_4_shared_branches_bytes: u64,
    pub theoretical_unshared_total_vram_bytes: u64,
    pub physical_vram_saved_bytes: u64,
    pub branches: Vec<CudaSharedForkBranchResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CudaCollisionTestReport {
    pub occupied_dptr: u64,
    pub rejected_cleanly: bool,
    pub error_message: String,
}

pub fn run_cuda_hibernation_and_delta_pipeline(
    work_dir: &Path,
) -> Result<CapabilityReceipt<Option<CudaHibernationReport>>> {
    let t0 = Instant::now();
    let Some(probe_sess) = LiveCudaSession::create()? else {
        return Ok(CapabilityReceipt {
            capability: "cuda-vmm-hibernation-and-delta-cr".into(),
            status: FidelityStatus::Skipped,
            source_pid: 0,
            source_terminated: false,
            destination_pids: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            unsupported_reasons: vec!["no VMM-capable NVIDIA CUDA GPU detected".into()],
            fallbacks: Vec::new(),
            details: None,
        });
    };
    let dev_name = probe_sess.identity.device_name.clone();
    let nv_rc = probe_sess.identity.nvidia_cu_checkpoint_rc;
    drop(probe_sess);

    fs::create_dir_all(work_dir)?;
    let store_dir = work_dir.join("gpu_store");
    let _ = ChunkStore::open(&store_dir)?;
    let worker_exe = locate_exp_binary("exp-cuda-worker")?;

    let observer = LiveCudaSession::create()?.unwrap();
    let n_elems: u32 = 16_777_216;
    let base_manifest_path = work_dir.join("gpu_gen0.json");
    let gen0_ready = work_dir.join("gen0_ckpt.done");
    let gen0_report_path = work_dir.join("gen0_report.json");

    let mut child0 = Command::new(&worker_exe)
        .args([
            "init-and-park",
            store_dir.to_str().unwrap(),
            base_manifest_path.to_str().unwrap(),
            gen0_report_path.to_str().unwrap(),
            gen0_ready.to_str().unwrap(),
            &n_elems.to_string(),
            "4",
            "11",
        ])
        .spawn()
        .context("spawning exp-cuda-worker gen0")?;
    let gen0_pid = child0.id();

    let wait_t = Instant::now();
    while !gen0_ready.exists() {
        if let Some(st) = child0.try_wait()? {
            bail!("exp-cuda-worker gen0 exited prematurely: {st}");
        }
        if wait_t.elapsed() > Duration::from_secs(20) {
            let _ = child0.kill();
            bail!("timed out waiting for gen0 CUDA checkpoint");
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let free_while_active = observer.query_free_and_total_vram()?.0;

    let h0 = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, gen0_pid)? };
    terminate_and_confirm_dead(gen0_pid, h0, 0, 5_000)?;
    unsafe {
        let _ = CloseHandle(h0);
    }
    let _ = child0.wait();
    std::thread::sleep(Duration::from_millis(250));

    let free_during_hibernation = observer.query_free_and_total_vram()?.0;
    drop(observer);

    let r0: WorkerStageReport = serde_json::from_slice(&fs::read(&gen0_report_path)?)?;

    let delta_manifest_path = work_dir.join("gpu_gen1_delta.json");
    let gen1_ready = work_dir.join("gen1_ckpt.done");
    let gen1_report_path = work_dir.join("gen1_report.json");

    let mut child1 = Command::new(&worker_exe)
        .args([
            "restore-step-and-park",
            store_dir.to_str().unwrap(),
            base_manifest_path.to_str().unwrap(),
            delta_manifest_path.to_str().unwrap(),
            gen1_report_path.to_str().unwrap(),
            gen1_ready.to_str().unwrap(),
            "4",
            "23",
        ])
        .spawn()
        .context("spawning exp-cuda-worker gen1")?;
    let gen1_pid = child1.id();

    let wait_t1 = Instant::now();
    while !gen1_ready.exists() {
        if let Some(st) = child1.try_wait()? {
            bail!("exp-cuda-worker gen1 exited prematurely: {st}");
        }
        if wait_t1.elapsed() > Duration::from_secs(20) {
            let _ = child1.kill();
            bail!("timed out waiting for gen1 CUDA delta checkpoint");
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let h1 = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, gen1_pid)? };
    terminate_and_confirm_dead(gen1_pid, h1, 0, 5_000)?;
    unsafe {
        let _ = CloseHandle(h1);
    }
    let _ = child1.wait();

    let r1: WorkerStageReport = serde_json::from_slice(&fs::read(&gen1_report_path)?)?;

    let gen2_report_path = work_dir.join("gen2_report.json");
    let status2 = Command::new(&worker_exe)
        .args([
            "restore-and-finish",
            store_dir.to_str().unwrap(),
            delta_manifest_path.to_str().unwrap(),
            gen2_report_path.to_str().unwrap(),
            "4",
            "37",
            "0",
        ])
        .status()
        .context("running exp-cuda-worker gen2")?;
    if !status2.success() {
        bail!("exp-cuda-worker gen2 failed: {status2}");
    }
    let r2: WorkerStageReport = serde_json::from_slice(&fs::read(&gen2_report_path)?)?;

    let weights = deterministic_weights(n_elems as usize);
    let mut ref_state = deterministic_initial_state(n_elems as usize);
    for _ in 0..4 {
        cpu_reference_step(&weights, &mut ref_state, 11);
    }
    for _ in 0..4 {
        cpu_reference_step(&weights, &mut ref_state, 23);
    }
    for _ in 0..4 {
        cpu_reference_step(&weights, &mut ref_state, 37);
    }
    let ref_bytes: Vec<u8> = ref_state.iter().flat_map(|v| v.to_le_bytes()).collect();
    let expected_hex = hex_encode(blake3::hash(&ref_bytes).as_bytes());

    let exact_ptrs = r0.weights_dptr == GPU_VA_WEIGHTS_BASE
        && r1.weights_dptr == GPU_VA_WEIGHTS_BASE
        && r2.weights_dptr == GPU_VA_WEIGHTS_BASE
        && r0.state_dptr == GPU_VA_STATE_BASE
        && r1.state_dptr == GPU_VA_STATE_BASE
        && r2.state_dptr == GPU_VA_STATE_BASE
        && r2.embedded_weights_ptr_in_vram == GPU_VA_WEIGHTS_BASE
        && r2.embedded_state_ptr_in_vram == GPU_VA_STATE_BASE + STATE_VEC_OFFSET;

    let digest_ok = r2.state_blake3 == expected_hex;
    let pids_distinct = gen0_pid != gen1_pid && gen1_pid != r2.pid && gen0_pid != r2.pid;
    if !exact_ptrs || !digest_ok || !pids_distinct || r2.module_global_invocations != 12 {
        bail!(
            "CUDA hibernation invariant mismatch: exact_ptrs={exact_ptrs}, digest_ok={digest_ok}, pids=({gen0_pid},{gen1_pid},{}), global_inv={}",
            r2.pid,
            r2.module_global_invocations
        );
    }

    let base_m: CudaCheckpointManifest = serde_json::from_slice(&fs::read(&base_manifest_path)?)?;
    let w_bytes = base_m
        .allocations
        .iter()
        .find(|a| a.kind == GpuAllocKind::ImmutableSharedWeights)
        .map(|a| a.size)
        .unwrap_or(0);
    let s_bytes = base_m
        .allocations
        .iter()
        .find(|a| a.kind == GpuAllocKind::MutableState)
        .map(|a| a.size)
        .unwrap_or(0);

    Ok(CapabilityReceipt {
        capability: "cuda-vmm-hibernation-and-delta-cr".into(),
        status: FidelityStatus::Verified,
        source_pid: gen0_pid,
        source_terminated: true,
        destination_pids: vec![gen1_pid, r2.pid],
        elapsed_ms: t0.elapsed().as_millis() as u64,
        unsupported_reasons: Vec::new(),
        fallbacks: Vec::new(),
        details: Some(CudaHibernationReport {
            device_name: dev_name,
            nvidia_native_cu_checkpoint_rc: nv_rc,
            weights_bytes: w_bytes,
            state_bytes: s_bytes,
            free_vram_while_active_bytes: free_while_active,
            free_vram_during_hibernation_bytes: free_during_hibernation,
            vram_recovered_on_kill_bytes: free_during_hibernation as i64 - free_while_active as i64,
            gen0_pid,
            gen1_pid,
            gen2_pid: r2.pid,
            exact_device_pointers_preserved: exact_ptrs,
            delta_dirty_chunks: r1.dirty_chunks_written,
            delta_reused_weight_and_clean_chunks: r1.unchanged_chunks_reused,
            final_module_global_invocations: r2.module_global_invocations,
            cpu_reference_digest_matched: digest_ok,
        }),
    })
}

pub fn run_cuda_shared_weight_fork_pipeline(
    work_dir: &Path,
    branch_count: usize,
) -> Result<CapabilityReceipt<Option<CudaSharedForkReport>>> {
    if branch_count == 0 || branch_count > 16 {
        bail!("branch_count must be in 1..=16, got {branch_count}");
    }
    let t0 = Instant::now();
    let Some(mut broker) = LiveCudaSession::create()? else {
        return Ok(CapabilityReceipt {
            capability: "cuda-vmm-shared-weight-fork".into(),
            status: FidelityStatus::Skipped,
            source_pid: 0,
            source_terminated: false,
            destination_pids: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            unsupported_reasons: vec!["no VMM-capable NVIDIA CUDA GPU detected".into()],
            fallbacks: Vec::new(),
            details: None,
        });
    };
    if !broker.identity.win32_kmt_shareable {
        return Ok(CapabilityReceipt {
            capability: "cuda-vmm-shared-weight-fork".into(),
            status: FidelityStatus::Unsupported,
            source_pid: 0,
            source_terminated: false,
            destination_pids: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            unsupported_reasons: vec!["GPU driver lacks CU_MEM_HANDLE_TYPE_WIN32_KMT".into()],
            fallbacks: Vec::new(),
            details: None,
        });
    }

    fs::create_dir_all(work_dir)?;
    let store_dir = work_dir.join("fork_gpu_store");
    let store = ChunkStore::open(&store_dir)?;
    let worker_exe = locate_exp_binary("exp-cuda-worker")?;

    let n_elems: u32 = 33_554_432;
    let base_manifest_path = work_dir.join("fork_base.json");
    let base_ready = work_dir.join("fork_base.done");
    let base_rep = work_dir.join("fork_base_rep.json");

    let free_baseline_before_base = broker.query_free_and_total_vram()?.0;
    let mut base_child = Command::new(&worker_exe)
        .args([
            "init-and-park",
            store_dir.to_str().unwrap(),
            base_manifest_path.to_str().unwrap(),
            base_rep.to_str().unwrap(),
            base_ready.to_str().unwrap(),
            &n_elems.to_string(),
            "3",
            "7",
        ])
        .spawn()?;
    let base_pid = base_child.id();
    let wt = Instant::now();
    while !base_ready.exists() {
        if wt.elapsed() > Duration::from_secs(30) {
            let _ = base_child.kill();
            bail!("timed out waiting for fork_base CUDA checkpoint");
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let free_while_single_base_alive = broker.query_free_and_total_vram()?.0;
    let single_unshared_vram =
        free_baseline_before_base.saturating_sub(free_while_single_base_alive);

    let hb = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, base_pid)? };
    terminate_and_confirm_dead(base_pid, hb, 0, 5_000)?;
    unsafe {
        let _ = CloseHandle(hb);
    }
    let _ = base_child.wait();
    std::thread::sleep(Duration::from_millis(250));

    let manifest: CudaCheckpointManifest = serde_json::from_slice(&fs::read(&base_manifest_path)?)?;
    let weight_rec = manifest
        .allocations
        .iter()
        .find(|a| a.kind == GpuAllocKind::ImmutableSharedWeights)
        .ok_or_else(|| anyhow::anyhow!("missing ImmutableSharedWeights in manifest"))?;

    struct ChildListKillGuard(Vec<(usize, u32, PathBuf, PathBuf, std::process::Child)>);
    impl Drop for ChildListKillGuard {
        fn drop(&mut self) {
            for (_, _, _, _, ch) in &mut self.0 {
                let _ = ch.kill();
                let _ = ch.wait();
            }
        }
    }

    let free_before_private_branches = broker.query_free_and_total_vram()?.0;
    let priv_barrier_go = work_dir.join("priv_branches.go");
    let mut priv_guard = ChildListKillGuard(Vec::with_capacity(branch_count));
    for bi in 0..branch_count {
        let bias = 100 + (bi as u32) * 53;
        let rep_p = work_dir.join(format!("priv_branch_{bi}.json"));
        let rdy_p = work_dir.join(format!("priv_branch_{bi}.ready"));
        let ch = Command::new(&worker_exe)
            .args([
                "shared-fork-branch",
                store_dir.to_str().unwrap(),
                base_manifest_path.to_str().unwrap(),
                rep_p.to_str().unwrap(),
                rdy_p.to_str().unwrap(),
                priv_barrier_go.to_str().unwrap(),
                "1",
                &bias.to_string(),
                "0",
            ])
            .spawn()?;
        priv_guard.0.push((bi, bias, rep_p, rdy_p, ch));
    }
    let wt_priv = Instant::now();
    for (_, _, _, rdy_p, ch) in &mut priv_guard.0 {
        while !rdy_p.exists() {
            if let Some(st) = ch.try_wait()? {
                bail!("private GPU baseline branch exited before barrier: {st}");
            }
            if wt_priv.elapsed() > Duration::from_secs(40) {
                bail!("timed out waiting for private GPU baseline branches");
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }
    let free_all_4_private_concurrent = broker.query_free_and_total_vram()?.0;
    let measured_unshared_total =
        free_before_private_branches.saturating_sub(free_all_4_private_concurrent);
    fs::write(&priv_barrier_go, b"1")?;
    for (_, _, _, _, mut ch) in std::mem::take(&mut priv_guard.0) {
        let st = ch.wait()?;
        if !st.success() {
            bail!("private GPU baseline branch failed with {st}");
        }
    }
    std::thread::sleep(Duration::from_millis(250));

    let free_before_broker = broker.query_free_and_total_vram()?.0;
    let broker_dptr = broker.alloc_exact_vmm(
        weight_rec.alloc_id,
        0x0000_000A_8000_0000,
        weight_rec.size as usize,
        GpuAllocKind::ImmutableSharedWeights,
        true,
    )?;
    let weight_bytes = store.materialize_verified(&weight_rec.chunks, weight_rec.size as usize)?;
    broker.upload_bytes(broker_dptr, &weight_bytes)?;
    broker.seal_weights_readonly(broker_dptr)?;
    let kmt_handle = broker
        .mappings
        .last()
        .and_then(|m| m.exported_kmt_handle)
        .ok_or_else(|| anyhow::anyhow!("missing exported WIN32_KMT handle"))?;

    let barrier_go = work_dir.join("branches.go");
    let mut children_guard = ChildListKillGuard(Vec::with_capacity(branch_count));
    for bi in 0..branch_count {
        let bias = 100 + (bi as u32) * 53;
        let rep_p = work_dir.join(format!("branch_{bi}.json"));
        let rdy_p = work_dir.join(format!("branch_{bi}.ready"));
        let ch = Command::new(&worker_exe)
            .args([
                "shared-fork-branch",
                store_dir.to_str().unwrap(),
                base_manifest_path.to_str().unwrap(),
                rep_p.to_str().unwrap(),
                rdy_p.to_str().unwrap(),
                barrier_go.to_str().unwrap(),
                "5",
                &bias.to_string(),
                &kmt_handle.to_string(),
            ])
            .spawn()?;
        children_guard.0.push((bi, bias, rep_p, rdy_p, ch));
    }

    let wt_all = Instant::now();
    for (_, _, _, rdy_p, ch) in &mut children_guard.0 {
        while !rdy_p.exists() {
            if let Some(st) = ch.try_wait()? {
                bail!("shared GPU fork branch exited before barrier: {st}");
            }
            if wt_all.elapsed() > Duration::from_secs(25) {
                bail!("timed out waiting for GPU fork branches to map shared VRAM");
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    let free_all_4_concurrent = broker.query_free_and_total_vram()?.0;
    fs::write(&barrier_go, b"1")?;

    let weights = deterministic_weights(n_elems as usize);
    let mut base_ref = deterministic_initial_state(n_elems as usize);
    for _ in 0..3 {
        cpu_reference_step(&weights, &mut base_ref, 7);
    }

    let taken_children = std::mem::take(&mut children_guard.0);
    let mut branch_results = Vec::with_capacity(branch_count);
    let mut dest_pids = Vec::with_capacity(branch_count);
    for (bi, bias, rep_p, _, mut ch) in taken_children {
        let st = ch.wait()?;
        if !st.success() {
            bail!("shared GPU fork branch {bi} failed with {st}");
        }
        let rep: WorkerStageReport = serde_json::from_slice(&fs::read(&rep_p)?)?;
        let mut expected_vec = base_ref.clone();
        for _ in 0..5 {
            cpu_reference_step(&weights, &mut expected_vec, bias);
        }
        let exp_bytes: Vec<u8> = expected_vec.iter().flat_map(|v| v.to_le_bytes()).collect();
        let exp_hex = hex_encode(blake3::hash(&exp_bytes).as_bytes());
        let matched = rep.state_blake3 == exp_hex
            && rep.weights_dptr == GPU_VA_WEIGHTS_BASE
            && rep.state_dptr == GPU_VA_STATE_BASE
            && rep.epoch_counter == 8
            && rep.module_global_invocations == 8;
        if !matched {
            bail!("GPU fork branch {bi} failed verification");
        }
        dest_pids.push(rep.pid);
        branch_results.push(CudaSharedForkBranchResult {
            branch_id: bi,
            pid: rep.pid,
            branch_bias: bias,
            weights_dptr: rep.weights_dptr,
            state_dptr: rep.state_dptr,
            epoch_counter: rep.epoch_counter,
            module_global_invocations: rep.module_global_invocations,
            state_blake3: rep.state_blake3,
            cpu_reference_matched: matched,
        });
    }

    let dev_name = broker.identity.device_name.clone();
    let vram_used = free_before_broker.saturating_sub(free_all_4_concurrent);
    let theoretical_unshared_total = single_unshared_vram * (branch_count as u64);
    let vram_saved = measured_unshared_total.saturating_sub(vram_used);

    Ok(CapabilityReceipt {
        capability: "cuda-vmm-shared-weight-fork".into(),
        status: FidelityStatus::Verified,
        source_pid: base_pid,
        source_terminated: true,
        destination_pids: dest_pids,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        unsupported_reasons: Vec::new(),
        fallbacks: Vec::new(),
        details: Some(CudaSharedForkReport {
            device_name: dev_name,
            shared_kmt_handle: kmt_handle,
            shared_weights_bytes_per_branch: weight_rec.size,
            branch_count,
            single_unshared_process_vram_bytes: single_unshared_vram,
            measured_unshared_4_branches_vram_bytes: measured_unshared_total,
            vram_used_for_4_shared_branches_bytes: vram_used,
            theoretical_unshared_total_vram_bytes: theoretical_unshared_total,
            physical_vram_saved_bytes: vram_saved,
            branches: branch_results,
        }),
    })
}

pub fn run_cuda_va_collision_negative_test(
    work_dir: &Path,
) -> Result<CapabilityReceipt<Option<CudaCollisionTestReport>>> {
    let t0 = Instant::now();
    let Some(mut sess) = LiveCudaSession::create()? else {
        return Ok(CapabilityReceipt {
            capability: "cuda-vmm-collision-rejection".into(),
            status: FidelityStatus::Skipped,
            source_pid: std::process::id(),
            source_terminated: false,
            destination_pids: Vec::new(),
            elapsed_ms: 0,
            unsupported_reasons: vec!["no VMM-capable NVIDIA CUDA GPU detected".into()],
            fallbacks: Vec::new(),
            details: None,
        });
    };

    fs::create_dir_all(work_dir)?;
    let store = ChunkStore::open(&work_dir.join("coll_store"))?;
    let gran = sess.identity.vmm_granularity as usize;

    let w_dptr = sess.alloc_exact_vmm(
        1,
        GPU_VA_WEIGHTS_BASE,
        gran,
        GpuAllocKind::ImmutableSharedWeights,
        false,
    )?;
    sess.upload_bytes(w_dptr, &vec![7u8; gran])?;
    sess.load_ptx_module(1, PTX_STATEFUL_INFERENCE_MODULE)?;
    sess.create_stream(1, 0, 0)?;
    let mpath = work_dir.join("coll_manifest.json");
    let manifest = sess.checkpoint_to_store(&store, &mpath, None, 1024)?;
    drop(sess);

    let mut restore_sess = LiveCudaSession::create()?.unwrap();
    let mut blocker_dptr = 0u64;
    unsafe {
        cu_check(
            (restore_sess.api.cu_mem_address_reserve)(
                &mut blocker_dptr,
                gran,
                gran,
                GPU_VA_WEIGHTS_BASE,
                0,
            ),
            "pre-occupy GPU_VA_WEIGHTS_BASE",
        )?;
    }
    if blocker_dptr != GPU_VA_WEIGHTS_BASE {
        unsafe {
            let _ = (restore_sess.api.cu_mem_address_free)(blocker_dptr, gran);
        }
        bail!("collision setup failed to occupy GPU_VA_WEIGHTS_BASE");
    }
    let res = restore_sess.restore_from_store(&store, &manifest, None);
    unsafe {
        let _ = (restore_sess.api.cu_mem_address_free)(blocker_dptr, gran);
    }

    match res {
        Err(e) => {
            let msg = e.to_string();
            let is_collision = msg.contains("collision") || msg.contains("GPUVA");
            if !is_collision {
                bail!("unexpected restore failure category in collision gate: {msg}");
            }
            Ok(CapabilityReceipt {
                capability: "cuda-vmm-collision-rejection".into(),
                status: FidelityStatus::Incompatible,
                source_pid: std::process::id(),
                source_terminated: false,
                destination_pids: Vec::new(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                unsupported_reasons: vec![msg.clone()],
                fallbacks: Vec::new(),
                details: Some(CudaCollisionTestReport {
                    occupied_dptr: blocker_dptr,
                    rejected_cleanly: true,
                    error_message: msg,
                }),
            })
        }
        Ok(()) => bail!("expected exact-GPUVA collision to fail closed, but restore succeeded"),
    }
}
