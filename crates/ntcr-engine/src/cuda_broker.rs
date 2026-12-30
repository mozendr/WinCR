use anyhow::{bail, Context, Result};
use ntcr_format::{locate_section_file_span, GpuVmmExtentMeta, VerifiedImage};
use ntcr_ipc::{SharedGpuExtentSpec, SharedGpuHandleKind};
use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::OnceLock;
use windows::core::{w, PCSTR};
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, HANDLE, HMODULE,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::GetCurrentProcess;

const CUDA_SUCCESS: i32 = 0;
const CU_MEM_ALLOCATION_TYPE_PINNED: i32 = 1;
const CU_MEM_LOCATION_TYPE_DEVICE: i32 = 1;
const CU_MEM_HANDLE_TYPE_WIN32: i32 = 2;
const CU_MEM_HANDLE_TYPE_WIN32_KMT: i32 = 4;
const CU_MEM_ALLOC_GRANULARITY_MINIMUM: i32 = 0;
const CU_MEM_ACCESS_FLAGS_PROT_READWRITE: i32 = 3;
const CU_DEVICE_ATTRIBUTE_VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED: i32 = 102;
const CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_HANDLE_SUPPORTED: i32 = 104;
const CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_KMT_HANDLE_SUPPORTED: i32 = 105;

#[repr(C)]
#[derive(Clone, Copy)]
struct CuMemLocation {
    loc_type: i32,
    id: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CuMemAccessDesc {
    location: CuMemLocation,
    flags: i32,
}

#[repr(C)]
struct Win32SecAttrRaw {
    n_length: u32,
    _pad0: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
    _pad1: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct CuMemAllocationPropRaw {
    bytes: [u8; 128],
}

impl CuMemAllocationPropRaw {
    fn device_pinned(device_ordinal: i32, handle_type: i32, metadata_ptr: usize) -> Self {
        let mut bytes = [0u8; 128];
        bytes[0..4].copy_from_slice(&CU_MEM_ALLOCATION_TYPE_PINNED.to_le_bytes());
        bytes[4..8].copy_from_slice(&handle_type.to_le_bytes());
        bytes[8..12].copy_from_slice(&CU_MEM_LOCATION_TYPE_DEVICE.to_le_bytes());
        bytes[12..16].copy_from_slice(&device_ordinal.to_le_bytes());
        bytes[16..24].copy_from_slice(&(metadata_ptr as u64).to_le_bytes());
        Self { bytes }
    }
}

type CuInitFn = unsafe extern "system" fn(c_uint) -> i32;
type CuDeviceGetFn = unsafe extern "system" fn(*mut c_int, c_int) -> i32;
type CuDeviceGetUuidFn = unsafe extern "system" fn(*mut [u8; 16], c_int) -> i32;
type CuDeviceGetAttributeFn = unsafe extern "system" fn(*mut c_int, c_int, c_int) -> i32;
type CuCtxCreateV2Fn = unsafe extern "system" fn(*mut *mut c_void, c_uint, c_int) -> i32;
type CuCtxDestroyV2Fn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuCtxSetCurrentFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuCtxSynchronizeFn = unsafe extern "system" fn() -> i32;
type CuMemGetAllocationGranularityFn =
    unsafe extern "system" fn(*mut usize, *const CuMemAllocationPropRaw, c_int) -> i32;
type CuMemAddressReserveFn =
    unsafe extern "system" fn(*mut u64, usize, usize, u64, u64) -> i32;
type CuMemAddressFreeFn = unsafe extern "system" fn(u64, usize) -> i32;
type CuMemCreateFn =
    unsafe extern "system" fn(*mut u64, usize, *const CuMemAllocationPropRaw, u64) -> i32;
type CuMemReleaseFn = unsafe extern "system" fn(u64) -> i32;
type CuMemMapFn = unsafe extern "system" fn(u64, usize, usize, u64, u64) -> i32;
type CuMemUnmapFn = unsafe extern "system" fn(u64, usize) -> i32;
type CuMemSetAccessFn =
    unsafe extern "system" fn(u64, usize, *const CuMemAccessDesc, usize) -> i32;
type CuMemExportToShareableHandleFn =
    unsafe extern "system" fn(*mut c_void, u64, c_int, u64) -> i32;
type CuMemcpyHtoDV2Fn = unsafe extern "system" fn(u64, *const c_void, usize) -> i32;

struct BrokerDriverApi {
    _module: HMODULE,
    cu_device_get: CuDeviceGetFn,
    cu_device_get_uuid: CuDeviceGetUuidFn,
    cu_device_get_attribute: CuDeviceGetAttributeFn,
    cu_ctx_create: CuCtxCreateV2Fn,
    cu_ctx_destroy: CuCtxDestroyV2Fn,
    cu_ctx_set_current: CuCtxSetCurrentFn,
    cu_ctx_synchronize: CuCtxSynchronizeFn,
    cu_mem_get_granularity: CuMemGetAllocationGranularityFn,
    cu_mem_address_reserve: CuMemAddressReserveFn,
    cu_mem_address_free: CuMemAddressFreeFn,
    cu_mem_create: CuMemCreateFn,
    cu_mem_release: CuMemReleaseFn,
    cu_mem_map: CuMemMapFn,
    cu_mem_unmap: CuMemUnmapFn,
    cu_mem_set_access: CuMemSetAccessFn,
    cu_mem_export_shareable: CuMemExportToShareableHandleFn,
    cu_memcpy_htod: CuMemcpyHtoDV2Fn,
}

unsafe impl Send for BrokerDriverApi {}
unsafe impl Sync for BrokerDriverApi {}

static CACHED_BROKER_DRIVER_API: OnceLock<Result<BrokerDriverApi, String>> = OnceLock::new();

unsafe fn load_sym<T>(hmod: HMODULE, name: &str) -> Result<T> {
    let cs = CString::new(name)?;
    let proc = GetProcAddress(hmod, PCSTR(cs.as_ptr() as *const u8))
        .ok_or_else(|| anyhow::anyhow!("missing nvcuda.dll export {name}"))?;
    Ok(std::mem::transmute_copy(&proc))
}

impl BrokerDriverApi {
    fn get_cached() -> Result<&'static Self> {
        let res = CACHED_BROKER_DRIVER_API.get_or_init(|| Self::load().map_err(|e| e.to_string()));
        match res {
            Ok(api) => Ok(api),
            Err(msg) => bail!("{msg}"),
        }
    }

    fn load() -> Result<Self> {
        let hmod = unsafe {
            LoadLibraryW(w!(r"C:\Windows\System32\nvcuda.dll"))
                .or_else(|_| LoadLibraryW(w!("nvcuda.dll")))
                .context("loading nvcuda.dll for GpuWeightBroker")?
        };
        if hmod.is_invalid() {
            bail!("nvcuda.dll returned invalid module handle");
        }
        unsafe {
            let cu_init: CuInitFn = load_sym(hmod, "cuInit")?;
            let rc = cu_init(0);
            if rc != CUDA_SUCCESS {
                bail!("cuInit(0) failed in GpuWeightBroker: {rc}");
            }
            Ok(Self {
                _module: hmod,
                cu_device_get: load_sym(hmod, "cuDeviceGet")?,
                cu_device_get_uuid: load_sym(hmod, "cuDeviceGetUuid")?,
                cu_device_get_attribute: load_sym(hmod, "cuDeviceGetAttribute")?,
                cu_ctx_create: load_sym(hmod, "cuCtxCreate_v2")?,
                cu_ctx_destroy: load_sym(hmod, "cuCtxDestroy_v2")?,
                cu_ctx_set_current: load_sym(hmod, "cuCtxSetCurrent")?,
                cu_ctx_synchronize: load_sym(hmod, "cuCtxSynchronize")?,
                cu_mem_get_granularity: load_sym(hmod, "cuMemGetAllocationGranularity")?,
                cu_mem_address_reserve: load_sym(hmod, "cuMemAddressReserve")?,
                cu_mem_address_free: load_sym(hmod, "cuMemAddressFree")?,
                cu_mem_create: load_sym(hmod, "cuMemCreate")?,
                cu_mem_release: load_sym(hmod, "cuMemRelease")?,
                cu_mem_map: load_sym(hmod, "cuMemMap")?,
                cu_mem_unmap: load_sym(hmod, "cuMemUnmap")?,
                cu_mem_set_access: load_sym(hmod, "cuMemSetAccess")?,
                cu_mem_export_shareable: load_sym(hmod, "cuMemExportToShareableHandle")?,
                cu_memcpy_htod: load_sym(hmod, "cuMemcpyHtoD_v2")?,
            })
        }
    }
}

enum ExportedShareHandle {
    Win32Nt(usize),
    Win32Kmt(u32),
}

struct BrokeredExtent {
    extent_id: u32,
    dptr: u64,
    size: u64,
    lineage_id: [u8; 16],
    phys_handle: u64,
    export: ExportedShareHandle,
}

pub struct GpuWeightBroker {
    api: &'static BrokerDriverApi,
    broker_ctx: usize,
    extents: Vec<BrokeredExtent>,
    pub shared_weights_bytes: u64,
}

impl std::fmt::Debug for GpuWeightBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GpuWeightBroker")
            .field("extents", &self.extents.len())
            .field("shared_weights_bytes", &self.shared_weights_bytes)
            .finish()
    }
}

unsafe impl Send for GpuWeightBroker {}
unsafe impl Sync for GpuWeightBroker {}

unsafe fn stream_extent_into_vram(
    chain: &[(PathBuf, VerifiedImage)],
    open_files: &mut [Option<(File, u64, u64)>],
    target_ext: &GpuVmmExtentMeta,
    api: &BrokerDriverApi,
    dst_dptr: u64,
    scratch: &mut Vec<u8>,
) -> Result<()> {
    let mut cursor = 0u64;
    for chunk in &target_ext.chunks {
        if chunk.offset != cursor {
            bail!(
                "non-contiguous GPU chunk offset {} (expected {})",
                chunk.offset,
                cursor
            );
        }
        let clen = chunk.len as usize;
        let end = chunk
            .offset
            .checked_add(chunk.len as u64)
            .ok_or_else(|| anyhow::anyhow!("GPU chunk offset overflow"))?;
        if end > target_ext.size {
            bail!("GPU chunk exceeds extent size {}", target_ext.size);
        }
        if scratch.len() < clen {
            scratch.resize(clen, 0);
        }
        let mut found = false;
        for idx in (0..chain.len()).rev() {
            let (ref img_path, ref img) = chain[idx];
            let Some(ref gs) = img.metadata.gpu_state else {
                continue;
            };
            let Some(anc_ext) = gs
                .extents
                .iter()
                .find(|e| e.extent_id == target_ext.extent_id && e.dptr == target_ext.dptr)
            else {
                continue;
            };
            let Some(anc_chunk) = anc_ext.chunks.iter().find(|c| c.offset == chunk.offset) else {
                continue;
            };
            let Some(poff) = anc_chunk.payload_offset else {
                continue;
            };
            let Some(sec_id) = gs.gpu_payload_section_id else {
                bail!("missing gpu_payload_section_id in {}", img_path.display());
            };
            if open_files[idx].is_none() {
                let (sec_off, sec_len) = locate_section_file_span(&img.toc, sec_id)?;
                let f = File::open(img_path)?;
                open_files[idx] = Some((f, sec_off, sec_len));
            }
            let (ref mut f, sec_off, sec_len) = *open_files[idx].as_mut().unwrap();
            if poff.saturating_add(chunk.len as u64) > sec_len {
                bail!("truncated GpuVramPayload in {}", img_path.display());
            }
            f.seek(SeekFrom::Start(sec_off + poff))?;
            let slice = &mut scratch[..clen];
            f.read_exact(slice)?;
            if *blake3::hash(slice).as_bytes() != chunk.blake3 {
                bail!(
                    "BLAKE3 mismatch in GpuWeightBroker for extent 0x{:x}+0x{:x}",
                    target_ext.dptr,
                    chunk.offset
                );
            }
            let urc = (api.cu_memcpy_htod)(
                dst_dptr + chunk.offset,
                slice.as_ptr() as *const c_void,
                clen,
            );
            if urc != CUDA_SUCCESS {
                bail!("cuMemcpyHtoD_v2 failed in GpuWeightBroker: {urc}");
            }
            found = true;
            break;
        }
        if !found {
            bail!(
                "missing payload chunk in chain for GPU extent 0x{:x}+0x{:x}",
                target_ext.dptr,
                chunk.offset
            );
        }
        cursor += chunk.len as u64;
    }
    if cursor != target_ext.size {
        bail!(
            "incomplete GPU extent chunk coverage ({} != {})",
            cursor,
            target_ext.size
        );
    }
    Ok(())
}

impl GpuWeightBroker {
    pub fn try_from_chain(chain: &[(PathBuf, VerifiedImage)]) -> Result<Option<Self>> {
        let Some((_, leaf)) = chain.last() else {
            return Ok(None);
        };
        let Some(ref gs) = leaf.metadata.gpu_state else {
            return Ok(None);
        };
        let sealed_extents: Vec<&GpuVmmExtentMeta> = gs
            .extents
            .iter()
            .filter(|e| e.immutable_sealed && e.size > 0)
            .collect();
        if sealed_extents.is_empty() {
            return Ok(None);
        }

        let api = BrokerDriverApi::get_cached()?;
        let dev_ordinal = gs
            .contexts
            .first()
            .map(|c| c.device_ordinal)
            .unwrap_or(0);

        unsafe {
            let mut cu_dev: c_int = 0;
            if (api.cu_device_get)(&mut cu_dev, dev_ordinal) != CUDA_SUCCESS {
                bail!("cuDeviceGet({dev_ordinal}) failed in GpuWeightBroker");
            }
            let mut vmm_sup = 0;
            let _ = (api.cu_device_get_attribute)(
                &mut vmm_sup,
                CU_DEVICE_ATTRIBUTE_VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED,
                cu_dev,
            );
            if vmm_sup == 0 {
                return Ok(None);
            }
            if gs.device_uuid != [0u8; 16] {
                let mut cur_uuid = [0u8; 16];
                if (api.cu_device_get_uuid)(&mut cur_uuid, cu_dev) == CUDA_SUCCESS
                    && cur_uuid != gs.device_uuid
                {
                    let portable_ok = gs.modules.iter().all(|m| {
                        !m.image_bytes.is_empty()
                            && !m.image_bytes.starts_with(b"\x7fELF")
                            && String::from_utf8_lossy(&m.image_bytes).contains(".version")
                    });
                    if !portable_ok {
                        bail!("host GPU UUID mismatch in GpuWeightBroker");
                    }
                }
            }
            let mut win32_sup = 0;
            let _ = (api.cu_device_get_attribute)(
                &mut win32_sup,
                CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_HANDLE_SUPPORTED,
                cu_dev,
            );
            let mut kmt_sup = 0;
            let _ = (api.cu_device_get_attribute)(
                &mut kmt_sup,
                CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_KMT_HANDLE_SUPPORTED,
                cu_dev,
            );
            if win32_sup == 0 && kmt_sup == 0 {
                return Ok(None);
            }

            let mut raw_ctx: *mut c_void = null_mut();
            let crc = (api.cu_ctx_create)(&mut raw_ctx, 0, cu_dev);
            if crc != CUDA_SUCCESS || raw_ctx.is_null() {
                bail!("cuCtxCreate_v2 failed in GpuWeightBroker: {crc}");
            }

            let mut broker = Self {
                api,
                broker_ctx: raw_ctx as usize,
                extents: Vec::with_capacity(sealed_extents.len()),
                shared_weights_bytes: 0,
            };

            let mut open_files: Vec<Option<(File, u64, u64)>> =
                (0..chain.len()).map(|_| None).collect();
            let mut scratch = vec![0u8; 65536];

            for ext in sealed_extents {
                let mut created: Option<(u64, usize, ExportedShareHandle)> = None;

                if kmt_sup != 0 {
                    let prop = CuMemAllocationPropRaw::device_pinned(
                        cu_dev,
                        CU_MEM_HANDLE_TYPE_WIN32_KMT,
                        0,
                    );
                    let mut gran = 0usize;
                    if (broker.api.cu_mem_get_granularity)(
                        &mut gran,
                        &prop,
                        CU_MEM_ALLOC_GRANULARITY_MINIMUM,
                    ) == CUDA_SUCCESS
                        && gran > 0
                    {
                        let alloc_sz = (ext.size as usize).div_ceil(gran) * gran;
                        if alloc_sz == ext.size as usize {
                            let mut phys = 0u64;
                            let mc = (broker.api.cu_mem_create)(&mut phys, alloc_sz, &prop, 0);
                            if mc == CUDA_SUCCESS {
                                let mut kmt: u32 = 0;
                                let ec = (broker.api.cu_mem_export_shareable)(
                                    &mut kmt as *mut u32 as *mut c_void,
                                    phys,
                                    CU_MEM_HANDLE_TYPE_WIN32_KMT,
                                    0,
                                );
                                if ec == CUDA_SUCCESS && kmt != 0 {
                                    created =
                                        Some((phys, gran, ExportedShareHandle::Win32Kmt(kmt)));
                                } else {
                                    let _ = (broker.api.cu_mem_release)(phys);
                                }
                            }
                        }
                    }
                }

                if created.is_none() && win32_sup != 0 {
                    let sec_attr = Win32SecAttrRaw {
                        n_length: std::mem::size_of::<Win32SecAttrRaw>() as u32,
                        _pad0: 0,
                        lp_security_descriptor: null_mut(),
                        b_inherit_handle: 0,
                        _pad1: 0,
                    };
                    let prop = CuMemAllocationPropRaw::device_pinned(
                        cu_dev,
                        CU_MEM_HANDLE_TYPE_WIN32,
                        &sec_attr as *const Win32SecAttrRaw as usize,
                    );
                    let mut gran = 0usize;
                    if (broker.api.cu_mem_get_granularity)(
                        &mut gran,
                        &prop,
                        CU_MEM_ALLOC_GRANULARITY_MINIMUM,
                    ) == CUDA_SUCCESS
                        && gran > 0
                    {
                        let alloc_sz = (ext.size as usize).div_ceil(gran) * gran;
                        if alloc_sz == ext.size as usize {
                            let mut phys = 0u64;
                            if (broker.api.cu_mem_create)(&mut phys, alloc_sz, &prop, 0)
                                == CUDA_SUCCESS
                            {
                                let mut win32_h: *mut c_void = null_mut();
                                if (broker.api.cu_mem_export_shareable)(
                                    &mut win32_h as *mut *mut c_void as *mut c_void,
                                    phys,
                                    CU_MEM_HANDLE_TYPE_WIN32,
                                    0,
                                ) == CUDA_SUCCESS
                                    && !win32_h.is_null()
                                {
                                    created = Some((
                                        phys,
                                        gran,
                                        ExportedShareHandle::Win32Nt(win32_h as usize),
                                    ));
                                } else {
                                    let _ = (broker.api.cu_mem_release)(phys);
                                }
                            }
                        }
                    }
                }

                let Some((phys, gran, export)) = created else {
                    bail!(
                        "failed exporting shareable VMM handle for immutable GPU extent 0x{:x}",
                        ext.dptr
                    );
                };

                let alloc_sz = ext.size as usize;
                let mut tmp_dptr = 0u64;
                let rrc = (broker.api.cu_mem_address_reserve)(&mut tmp_dptr, alloc_sz, gran, 0, 0);
                if rrc != CUDA_SUCCESS || tmp_dptr == 0 {
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    bail!("cuMemAddressReserve failed in GpuWeightBroker: {rrc}");
                }
                let mrc = (broker.api.cu_mem_map)(tmp_dptr, alloc_sz, 0, phys, 0);
                if mrc != CUDA_SUCCESS {
                    let _ = (broker.api.cu_mem_address_free)(tmp_dptr, alloc_sz);
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    bail!("cuMemMap failed in GpuWeightBroker: {mrc}");
                }
                let rw_acc = CuMemAccessDesc {
                    location: CuMemLocation {
                        loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
                        id: cu_dev,
                    },
                    flags: CU_MEM_ACCESS_FLAGS_PROT_READWRITE,
                };
                let arc = (broker.api.cu_mem_set_access)(tmp_dptr, alloc_sz, &rw_acc, 1);
                if arc != CUDA_SUCCESS {
                    let _ = (broker.api.cu_mem_unmap)(tmp_dptr, alloc_sz);
                    let _ = (broker.api.cu_mem_address_free)(tmp_dptr, alloc_sz);
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    bail!("cuMemSetAccess failed in GpuWeightBroker: {arc}");
                }
                let upload_res = stream_extent_into_vram(
                    chain,
                    &mut open_files,
                    ext,
                    broker.api,
                    tmp_dptr,
                    &mut scratch,
                );
                let src = (broker.api.cu_ctx_synchronize)();
                let _ = (broker.api.cu_mem_unmap)(tmp_dptr, alloc_sz);
                let _ = (broker.api.cu_mem_address_free)(tmp_dptr, alloc_sz);
                if let Err(e) = upload_res {
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    return Err(e);
                }
                if src != CUDA_SUCCESS {
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    bail!("synchronizing shared GPU weights failed in GpuWeightBroker: {src}");
                }

                broker.shared_weights_bytes += ext.size;
                broker.extents.push(BrokeredExtent {
                    extent_id: ext.extent_id,
                    dptr: ext.dptr,
                    size: ext.size,
                    lineage_id: ext.lineage_id,
                    phys_handle: phys,
                    export,
                });
            }

            Ok(Some(broker))
        }
    }

    pub fn try_from_in_memory_sealed(
        gs: &ntcr_format::GpuCheckpointState,
        payload_blob: &[u8],
        allow_portable_ptx: bool,
    ) -> Result<Option<Self>> {
        let sealed_extents: Vec<&GpuVmmExtentMeta> = gs
            .extents
            .iter()
            .filter(|e| e.immutable_sealed && e.size > 0)
            .collect();
        if sealed_extents.is_empty() {
            return Ok(None);
        }

        let api = BrokerDriverApi::get_cached()?;
        let dev_ordinal = gs
            .contexts
            .first()
            .map(|c| c.device_ordinal)
            .unwrap_or(0);

        unsafe {
            let mut cu_dev: c_int = 0;
            if (api.cu_device_get)(&mut cu_dev, dev_ordinal) != CUDA_SUCCESS {
                bail!("cuDeviceGet({dev_ordinal}) failed in GpuWeightBroker");
            }
            let mut vmm_sup = 0;
            let _ = (api.cu_device_get_attribute)(
                &mut vmm_sup,
                CU_DEVICE_ATTRIBUTE_VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED,
                cu_dev,
            );
            if vmm_sup == 0 {
                return Ok(None);
            }
            if gs.device_uuid != [0u8; 16] {
                let mut cur_uuid = [0u8; 16];
                if (api.cu_device_get_uuid)(&mut cur_uuid, cu_dev) == CUDA_SUCCESS
                    && cur_uuid != gs.device_uuid
                {
                    let portable_ok = allow_portable_ptx
                        && gs.modules.iter().all(|m| {
                            !m.image_bytes.is_empty()
                                && !m.image_bytes.starts_with(b"\x7fELF")
                                && String::from_utf8_lossy(&m.image_bytes).contains(".version")
                        });
                    if !portable_ok {
                        bail!("host GPU UUID mismatch in GpuWeightBroker");
                    }
                }
            }
            let mut win32_sup = 0;
            let _ = (api.cu_device_get_attribute)(
                &mut win32_sup,
                CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_HANDLE_SUPPORTED,
                cu_dev,
            );
            let mut kmt_sup = 0;
            let _ = (api.cu_device_get_attribute)(
                &mut kmt_sup,
                CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_KMT_HANDLE_SUPPORTED,
                cu_dev,
            );
            if win32_sup == 0 && kmt_sup == 0 {
                return Ok(None);
            }

            let mut raw_ctx: *mut c_void = null_mut();
            let crc = (api.cu_ctx_create)(&mut raw_ctx, 0, cu_dev);
            if crc != CUDA_SUCCESS || raw_ctx.is_null() {
                bail!("cuCtxCreate_v2 failed in GpuWeightBroker: {crc}");
            }

            let mut broker = Self {
                api,
                broker_ctx: raw_ctx as usize,
                extents: Vec::with_capacity(sealed_extents.len()),
                shared_weights_bytes: 0,
            };

            for ext in sealed_extents {
                let mut created: Option<(u64, usize, ExportedShareHandle)> = None;

                if kmt_sup != 0 {
                    let prop = CuMemAllocationPropRaw::device_pinned(
                        cu_dev,
                        CU_MEM_HANDLE_TYPE_WIN32_KMT,
                        0,
                    );
                    let mut gran = 0usize;
                    if (broker.api.cu_mem_get_granularity)(
                        &mut gran,
                        &prop,
                        CU_MEM_ALLOC_GRANULARITY_MINIMUM,
                    ) == CUDA_SUCCESS
                        && gran > 0
                    {
                        let alloc_sz = (ext.size as usize).div_ceil(gran) * gran;
                        if alloc_sz == ext.size as usize {
                            let mut phys = 0u64;
                            if (broker.api.cu_mem_create)(&mut phys, alloc_sz, &prop, 0)
                                == CUDA_SUCCESS
                            {
                                let mut kmt_h = 0u32;
                                if (broker.api.cu_mem_export_shareable)(
                                    &mut kmt_h as *mut u32 as *mut c_void,
                                    phys,
                                    CU_MEM_HANDLE_TYPE_WIN32_KMT,
                                    0,
                                ) == CUDA_SUCCESS
                                    && kmt_h != 0
                                {
                                    created =
                                        Some((phys, gran, ExportedShareHandle::Win32Kmt(kmt_h)));
                                } else {
                                    let _ = (broker.api.cu_mem_release)(phys);
                                }
                            }
                        }
                    }
                }

                if created.is_none() && win32_sup != 0 {
                    let sec_attr = Win32SecAttrRaw {
                        n_length: std::mem::size_of::<Win32SecAttrRaw>() as u32,
                        _pad0: 0,
                        lp_security_descriptor: null_mut(),
                        b_inherit_handle: 0,
                        _pad1: 0,
                    };
                    let prop = CuMemAllocationPropRaw::device_pinned(
                        cu_dev,
                        CU_MEM_HANDLE_TYPE_WIN32,
                        &sec_attr as *const Win32SecAttrRaw as usize,
                    );
                    let mut gran = 0usize;
                    if (broker.api.cu_mem_get_granularity)(
                        &mut gran,
                        &prop,
                        CU_MEM_ALLOC_GRANULARITY_MINIMUM,
                    ) == CUDA_SUCCESS
                        && gran > 0
                    {
                        let alloc_sz = (ext.size as usize).div_ceil(gran) * gran;
                        if alloc_sz == ext.size as usize {
                            let mut phys = 0u64;
                            if (broker.api.cu_mem_create)(&mut phys, alloc_sz, &prop, 0)
                                == CUDA_SUCCESS
                            {
                                let mut win32_h: *mut c_void = null_mut();
                                if (broker.api.cu_mem_export_shareable)(
                                    &mut win32_h as *mut *mut c_void as *mut c_void,
                                    phys,
                                    CU_MEM_HANDLE_TYPE_WIN32,
                                    0,
                                ) == CUDA_SUCCESS
                                    && !win32_h.is_null()
                                {
                                    created = Some((
                                        phys,
                                        gran,
                                        ExportedShareHandle::Win32Nt(win32_h as usize),
                                    ));
                                } else {
                                    let _ = (broker.api.cu_mem_release)(phys);
                                }
                            }
                        }
                    }
                }

                let Some((phys, gran, export)) = created else {
                    bail!(
                        "failed exporting shareable VMM handle for migrated GPU extent 0x{:x}",
                        ext.dptr
                    );
                };

                let alloc_sz = ext.size as usize;
                let mut tmp_dptr = 0u64;
                let rrc = (broker.api.cu_mem_address_reserve)(&mut tmp_dptr, alloc_sz, gran, 0, 0);
                if rrc != CUDA_SUCCESS || tmp_dptr == 0 {
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    bail!("cuMemAddressReserve failed in GpuWeightBroker: {rrc}");
                }
                let mrc = (broker.api.cu_mem_map)(tmp_dptr, alloc_sz, 0, phys, 0);
                if mrc != CUDA_SUCCESS {
                    let _ = (broker.api.cu_mem_address_free)(tmp_dptr, alloc_sz);
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    bail!("cuMemMap failed in GpuWeightBroker: {mrc}");
                }
                let rw_acc = CuMemAccessDesc {
                    location: CuMemLocation {
                        loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
                        id: cu_dev,
                    },
                    flags: CU_MEM_ACCESS_FLAGS_PROT_READWRITE,
                };
                let arc = (broker.api.cu_mem_set_access)(tmp_dptr, alloc_sz, &rw_acc, 1);
                if arc != CUDA_SUCCESS {
                    let _ = (broker.api.cu_mem_unmap)(tmp_dptr, alloc_sz);
                    let _ = (broker.api.cu_mem_address_free)(tmp_dptr, alloc_sz);
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    bail!("cuMemSetAccess failed in GpuWeightBroker: {arc}");
                }

                let mut cursor = 0u64;
                let mut upload_err: Option<anyhow::Error> = None;
                for chunk in &ext.chunks {
                    if chunk.offset != cursor {
                        upload_err = Some(anyhow::anyhow!(
                            "non-contiguous sealed GPU chunk at 0x{:x}+0x{:x}",
                            ext.dptr,
                            chunk.offset
                        ));
                        break;
                    }
                    let Some(poff) = chunk.payload_offset else {
                        upload_err = Some(anyhow::anyhow!(
                            "missing sealed GPU chunk payload offset at 0x{:x}+0x{:x}",
                            ext.dptr,
                            chunk.offset
                        ));
                        break;
                    };
                    let ps = poff as usize;
                    let pe = ps.saturating_add(chunk.len as usize);
                    if pe > payload_blob.len() {
                        upload_err = Some(anyhow::anyhow!("truncated sealed GPU payload"));
                        break;
                    }
                    let slice = &payload_blob[ps..pe];
                    if *blake3::hash(slice).as_bytes() != chunk.blake3 {
                        upload_err = Some(anyhow::anyhow!(
                            "BLAKE3 mismatch on migrated sealed GPU chunk"
                        ));
                        break;
                    }
                    let urc = (broker.api.cu_memcpy_htod)(
                        tmp_dptr + chunk.offset,
                        slice.as_ptr() as *const c_void,
                        chunk.len as usize,
                    );
                    if urc != CUDA_SUCCESS {
                        upload_err =
                            Some(anyhow::anyhow!("cuMemcpyHtoD_v2 failed in broker: {urc}"));
                        break;
                    }
                    cursor += chunk.len as u64;
                }
                if upload_err.is_none() && cursor != ext.size {
                    upload_err = Some(anyhow::anyhow!("incomplete sealed GPU extent upload"));
                }

                let src = (broker.api.cu_ctx_synchronize)();
                let _ = (broker.api.cu_mem_unmap)(tmp_dptr, alloc_sz);
                let _ = (broker.api.cu_mem_address_free)(tmp_dptr, alloc_sz);
                if let Some(e) = upload_err {
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    return Err(e);
                }
                if src != CUDA_SUCCESS {
                    if let ExportedShareHandle::Win32Nt(h) = export {
                        let _ = CloseHandle(HANDLE(h as *mut c_void));
                    }
                    let _ = (broker.api.cu_mem_release)(phys);
                    bail!("synchronizing migrated GPU weights failed in GpuWeightBroker: {src}");
                }

                broker.shared_weights_bytes += ext.size;
                broker.extents.push(BrokeredExtent {
                    extent_id: ext.extent_id,
                    dptr: ext.dptr,
                    size: ext.size,
                    lineage_id: ext.lineage_id,
                    phys_handle: phys,
                    export,
                });
            }

            Ok(Some(broker))
        }
    }

    pub fn brokered_extent_lineages(&self) -> Vec<(u32, [u8; 16])> {
        self.extents
            .iter()
            .map(|e| (e.extent_id, e.lineage_id))
            .collect()
    }

    pub fn build_specs_for_live_extents(
        &self,
        child_process: HANDLE,
        live_extents: &std::collections::HashSet<(u32, u64, u64, [u8; 16])>,
    ) -> Result<(Vec<SharedGpuExtentSpec>, u64)> {
        let mut specs = Vec::with_capacity(self.extents.len());
        let mut duplicated_remote: Vec<HANDLE> = Vec::new();
        let mut exported_bytes = 0u64;
        for ext in &self.extents {
            if !live_extents.contains(&(ext.extent_id, ext.dptr, ext.size, ext.lineage_id)) {
                continue;
            }
            let handle_kind = match ext.export {
                ExportedShareHandle::Win32Nt(raw_h) => {
                    let mut dup_in_child = HANDLE::default();
                    let ok = unsafe {
                        DuplicateHandle(
                            GetCurrentProcess(),
                            HANDLE(raw_h as *mut c_void),
                            child_process,
                            &mut dup_in_child,
                            0,
                            false,
                            DUPLICATE_SAME_ACCESS,
                        )
                    };
                    if let Err(e) = ok {
                        for prev in duplicated_remote {
                            unsafe {
                                let _ = DuplicateHandle(
                                    child_process,
                                    prev,
                                    HANDLE::default(),
                                    null_mut(),
                                    0,
                                    false,
                                    DUPLICATE_CLOSE_SOURCE,
                                );
                            }
                        }
                        return Err(e).context("DuplicateHandle(Win32 CUDA VMM handle) failed");
                    }
                    duplicated_remote.push(dup_in_child);
                    SharedGpuHandleKind::Win32NtHandle {
                        duplicated_handle_value: dup_in_child.0 as u64,
                    }
                }
                ExportedShareHandle::Win32Kmt(kmt) => {
                    SharedGpuHandleKind::Win32KmtHandle { kmt_handle: kmt }
                }
            };
            exported_bytes += ext.size;
            specs.push(SharedGpuExtentSpec {
                extent_id: ext.extent_id,
                dptr: ext.dptr,
                size: ext.size,
                handle: handle_kind,
            });
        }
        Ok((specs, exported_bytes))
    }

    pub fn build_specs_for_child(
        &self,
        child_process: HANDLE,
    ) -> Result<Vec<SharedGpuExtentSpec>> {
        let mut specs = Vec::with_capacity(self.extents.len());
        let mut duplicated_remote: Vec<HANDLE> = Vec::new();
        for ext in &self.extents {
            let handle_kind = match ext.export {
                ExportedShareHandle::Win32Nt(raw_h) => {
                    let mut dup_in_child = HANDLE::default();
                    let ok = unsafe {
                        DuplicateHandle(
                            GetCurrentProcess(),
                            HANDLE(raw_h as *mut c_void),
                            child_process,
                            &mut dup_in_child,
                            0,
                            false,
                            DUPLICATE_SAME_ACCESS,
                        )
                    };
                    if let Err(e) = ok {
                        for prev in duplicated_remote {
                            unsafe {
                                let _ = DuplicateHandle(
                                    child_process,
                                    prev,
                                    HANDLE::default(),
                                    null_mut(),
                                    0,
                                    false,
                                    DUPLICATE_CLOSE_SOURCE,
                                );
                            }
                        }
                        return Err(e).context("DuplicateHandle(Win32 CUDA VMM handle) failed");
                    }
                    duplicated_remote.push(dup_in_child);
                    SharedGpuHandleKind::Win32NtHandle {
                        duplicated_handle_value: dup_in_child.0 as u64,
                    }
                }
                ExportedShareHandle::Win32Kmt(kmt) => {
                    SharedGpuHandleKind::Win32KmtHandle { kmt_handle: kmt }
                }
            };
            specs.push(SharedGpuExtentSpec {
                extent_id: ext.extent_id,
                dptr: ext.dptr,
                size: ext.size,
                handle: handle_kind,
            });
        }
        Ok(specs)
    }

    pub fn write_specs_for_child(
        &self,
        child_process: HANDLE,
        out_json_path: &Path,
    ) -> Result<()> {
        let mut specs = Vec::with_capacity(self.extents.len());
        let mut duplicated_remote: Vec<HANDLE> = Vec::new();
        for ext in &self.extents {
            let handle_kind = match ext.export {
                ExportedShareHandle::Win32Nt(raw_h) => {
                    let mut dup_in_child = HANDLE::default();
                    let ok = unsafe {
                        DuplicateHandle(
                            GetCurrentProcess(),
                            HANDLE(raw_h as *mut c_void),
                            child_process,
                            &mut dup_in_child,
                            0,
                            false,
                            DUPLICATE_SAME_ACCESS,
                        )
                    };
                    if let Err(e) = ok {
                        for prev in duplicated_remote {
                            unsafe {
                                let _ = DuplicateHandle(
                                    child_process,
                                    prev,
                                    HANDLE::default(),
                                    null_mut(),
                                    0,
                                    false,
                                    DUPLICATE_CLOSE_SOURCE,
                                );
                            }
                        }
                        return Err(e).context("DuplicateHandle(Win32 CUDA VMM handle) failed");
                    }
                    duplicated_remote.push(dup_in_child);
                    SharedGpuHandleKind::Win32NtHandle {
                        duplicated_handle_value: dup_in_child.0 as u64,
                    }
                }
                ExportedShareHandle::Win32Kmt(kmt) => {
                    SharedGpuHandleKind::Win32KmtHandle { kmt_handle: kmt }
                }
            };
            specs.push(SharedGpuExtentSpec {
                extent_id: ext.extent_id,
                dptr: ext.dptr,
                size: ext.size,
                handle: handle_kind,
            });
        }
        if let Err(e) = fs::write(out_json_path, serde_json::to_vec(&specs)?) {
            for prev in duplicated_remote {
                unsafe {
                    let _ = DuplicateHandle(
                        child_process,
                        prev,
                        HANDLE::default(),
                        null_mut(),
                        0,
                        false,
                        DUPLICATE_CLOSE_SOURCE,
                    );
                }
            }
            return Err(e.into());
        }
        Ok(())
    }
}

impl Drop for GpuWeightBroker {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.api.cu_ctx_set_current)(self.broker_ctx as *mut c_void);
            for ext in self.extents.drain(..) {
                if let ExportedShareHandle::Win32Nt(h) = ext.export {
                    let _ = CloseHandle(HANDLE(h as *mut c_void));
                }
                let _ = (self.api.cu_mem_release)(ext.phys_handle);
            }
            if self.broker_ctx != 0 {
                let _ = (self.api.cu_ctx_destroy)(self.broker_ctx as *mut c_void);
                self.broker_ctx = 0;
            }
        }
    }
}

#[repr(C)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

type NvmlInitFn = unsafe extern "system" fn() -> i32;
type NvmlGetHandleByIndexFn = unsafe extern "system" fn(u32, *mut *mut c_void) -> i32;
type NvmlGetHandleByUuidFn = unsafe extern "system" fn(*const c_char, *mut *mut c_void) -> i32;
type NvmlGetMemFn = unsafe extern "system" fn(*mut c_void, *mut NvmlMemory) -> i32;

struct CachedNvml {
    _hmod: usize,
    get_by_index: NvmlGetHandleByIndexFn,
    get_by_uuid: Option<NvmlGetHandleByUuidFn>,
    get_mem: NvmlGetMemFn,
}

static NVML_CACHE: OnceLock<Option<CachedNvml>> = OnceLock::new();

fn format_nvml_uuid(uuid: &[u8; 16]) -> String {
    format!(
        "GPU-{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uuid[0], uuid[1], uuid[2], uuid[3],
        uuid[4], uuid[5],
        uuid[6], uuid[7],
        uuid[8], uuid[9],
        uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]
    )
}

pub fn query_nvml_global_vram_by_uuid(
    device_uuid: &[u8; 16],
    fallback_index: u32,
) -> Option<(u64, u64)> {
    let nvml = NVML_CACHE
        .get_or_init(|| unsafe {
            let hmod = LoadLibraryW(w!(r"C:\Windows\System32\nvml.dll"))
                .or_else(|_| LoadLibraryW(w!("nvml.dll")))
                .ok()?;
            if hmod.is_invalid() {
                return None;
            }
            let init_fn: NvmlInitFn = load_sym(hmod, "nvmlInit_v2").ok()?;
            if init_fn() != 0 {
                return None;
            }
            let get_by_index: NvmlGetHandleByIndexFn =
                load_sym(hmod, "nvmlDeviceGetHandleByIndex_v2").ok()?;
            let get_by_uuid: Option<NvmlGetHandleByUuidFn> =
                load_sym(hmod, "nvmlDeviceGetHandleByUUID").ok();
            let get_mem: NvmlGetMemFn = load_sym(hmod, "nvmlDeviceGetMemoryInfo").ok()?;
            Some(CachedNvml {
                _hmod: hmod.0 as usize,
                get_by_index,
                get_by_uuid,
                get_mem,
            })
        })
        .as_ref()?;

    unsafe {
        let mut dev: *mut c_void = null_mut();
        let mut resolved = false;
        if *device_uuid != [0u8; 16] {
            if let Some(by_uuid) = nvml.get_by_uuid {
                if let Ok(cs) = CString::new(format_nvml_uuid(device_uuid)) {
                    if by_uuid(cs.as_ptr(), &mut dev) == 0 && !dev.is_null() {
                        resolved = true;
                    }
                }
            }
        }
        if !resolved && (nvml.get_by_index)(fallback_index, &mut dev) != 0 {
            return None;
        }
        let mut mem = NvmlMemory {
            total: 0,
            free: 0,
            used: 0,
        };
        if (nvml.get_mem)(dev, &mut mem) != 0 {
            return None;
        }
        Some((mem.free, mem.total))
    }
}
