use ntcr_format::{RUNTIME_PRIVATE_BASE, RUNTIME_PRIVATE_END};
use ntcr_sys::virtual_alloc_in_range;
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Memory::{
    VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};

const SLAB_BYTES: usize = 4 * 1024 * 1024;
const PRIV_CLASSES: usize = 11;
const PRIV_SIZES: [usize; PRIV_CLASSES] = [
    64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];

pub struct RuntimePrivateAllocator {
    lock: AtomicU32,
    cursor: AtomicUsize,
    limit: AtomicUsize,
    free_heads: [AtomicUsize; PRIV_CLASSES],
}

impl RuntimePrivateAllocator {
    pub const fn new() -> Self {
        Self {
            lock: AtomicU32::new(0),
            cursor: AtomicUsize::new(0),
            limit: AtomicUsize::new(0),
            free_heads: [const { AtomicUsize::new(0) }; PRIV_CLASSES],
        }
    }

    #[inline]
    fn acquire(&self) {
        while self
            .lock
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.lock.load(Ordering::Relaxed) != 0 {
                std::hint::spin_loop();
            }
        }
    }

    #[inline]
    fn release(&self) {
        self.lock.store(0, Ordering::Release);
    }
}

#[inline]
fn class_for_layout(layout: Layout) -> Option<usize> {
    let needed = layout.size().max(layout.align()).max(16);
    for (idx, &cap) in PRIV_SIZES.iter().enumerate() {
        if needed <= cap {
            return Some(idx);
        }
    }
    None
}

unsafe impl GlobalAlloc for RuntimePrivateAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if let Some(cls) = class_for_layout(layout) {
            let cap = PRIV_SIZES[cls];
            let step_align = cap.max(layout.align()).max(16);
            self.acquire();
            let head = self.free_heads[cls].load(Ordering::Relaxed);
            if head != 0 {
                let next = *(head as *const usize);
                self.free_heads[cls].store(next, Ordering::Relaxed);
                self.release();
                return head as *mut u8;
            }

            let cur = self.cursor.load(Ordering::Relaxed);
            let lim = self.limit.load(Ordering::Relaxed);
            let aligned = (cur + (step_align - 1)) & !(step_align - 1);
            if aligned != 0 && aligned.saturating_add(cap) <= lim {
                self.cursor.store(aligned + cap, Ordering::Relaxed);
                self.release();
                return aligned as *mut u8;
            }

            let slab = virtual_alloc_in_range(
                HANDLE::default(),
                RUNTIME_PRIVATE_BASE,
                RUNTIME_PRIVATE_END,
                SLAB_BYTES,
                (MEM_RESERVE | MEM_COMMIT).0,
                PAGE_READWRITE.0,
                0x10000,
            );
            if slab.is_null() {
                self.release();
                return null_mut();
            }
            let base = slab as usize;
            let aligned_new = (base + (step_align - 1)) & !(step_align - 1);
            self.cursor.store(aligned_new + cap, Ordering::Relaxed);
            self.limit.store(base + SLAB_BYTES, Ordering::Relaxed);
            self.release();
            return aligned_new as *mut u8;
        }

        let req_align = layout.align().max(0x10000);
        let size = layout.size().max(16);
        let total = (size + 0xFFFF) & !0xFFFF;
        let raw = virtual_alloc_in_range(
            HANDLE::default(),
            RUNTIME_PRIVATE_BASE,
            RUNTIME_PRIVATE_END,
            total,
            (MEM_RESERVE | MEM_COMMIT).0,
            PAGE_READWRITE.0,
            req_align,
        );
        raw as *mut u8
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let addr = ptr as u64;
        if addr < RUNTIME_PRIVATE_BASE || addr >= RUNTIME_PRIVATE_END {
            return;
        }
        if let Some(cls) = class_for_layout(layout) {
            self.acquire();
            let head = self.free_heads[cls].load(Ordering::Relaxed);
            *(ptr as *mut usize) = head;
            self.free_heads[cls].store(ptr as usize, Ordering::Relaxed);
            self.release();
            return;
        }
        let req_align = layout.align().max(0x10000);
        if (ptr as usize) % req_align == 0 {
            let _ = VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE);
        }
    }
}
