//! Operaciones con memoria física, framebuffer y transferencia de control.
//! El parseo del formato y las decisiones de alto nivel permanecen seguras.

use core::ptr;
use egl_format::{BootInfo, EglHeader};
use uefi::{
    Status,
    boot::{self, AllocateType},
    mem::memory_map::{MemoryMap, MemoryType},
    proto::console::gop::{GraphicsOutput, PixelFormat},
};

const PAGE_SIZE: usize = 4096;
pub const KERNEL_LOAD_ADDRESS: usize = 0x20_0000;
const MAX_KERNEL_IMAGE_SIZE: usize = 128 * 1024 * 1024;
const AP_TRAMPOLINE_MIN_ADDRESS: u64 = 0x1000;
const AP_TRAMPOLINE_MAX_ADDRESS: u64 = 0x000F_F000;

const FRAME_SIZE: u64 = 4096;
const BITMAP_WORD_BITS: u64 = u64::BITS as u64;

pub struct FrameBitmap {
    pub address: u64,
    pub bytes: u64,
    pub frame_count: u64,
}

pub struct LoadedImage {
    base: *mut u8,
    allocation_size: usize,
}

pub struct Framebuffer {
    pub address: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
}

pub fn load_image(code: &[u8], header: EglHeader) -> Result<LoadedImage, Status> {
    if code.len() as u64 != header.code_size {
        return Err(Status::LOAD_ERROR);
    }
    let image_size = header
        .code_size
        .checked_add(header.bss_size)
        .ok_or(Status::BAD_BUFFER_SIZE)?;
    let image_size = usize::try_from(image_size).map_err(|_| Status::BAD_BUFFER_SIZE)?;
    if image_size == 0 || image_size > MAX_KERNEL_IMAGE_SIZE {
        return Err(Status::BAD_BUFFER_SIZE);
    }
    let allocation_size = image_size
        .checked_add(PAGE_SIZE - 1)
        .ok_or(Status::BAD_BUFFER_SIZE)?
        / PAGE_SIZE
        * PAGE_SIZE;
    let pages = allocation_size / PAGE_SIZE;
    let base = boot::allocate_pages(
        AllocateType::Address(KERNEL_LOAD_ADDRESS as u64),
        MemoryType::LOADER_CODE,
        pages,
    )
    .map_err(|error| error.status())?;
    let pointer = base.as_ptr();
    // SAFETY: UEFI entregó allocation_size bytes válidos; el origen contiene
    // code.len() bytes y la longitud coincide con el code_size validado.
    unsafe {
        ptr::copy_nonoverlapping(code.as_ptr(), pointer, code.len());
        ptr::write_bytes(pointer.add(code.len()), 0, image_size - code.len());
    }
    Ok(LoadedImage {
        base: pointer,
        allocation_size,
    })
}

pub fn framebuffer() -> Option<Framebuffer> {
    let handle = boot::get_handle_for_protocol::<GraphicsOutput>().ok()?;
    let mut gop = boot::open_protocol_exclusive::<GraphicsOutput>(handle).ok()?;
    let mode = gop.current_mode_info();
    let (width, height) = mode.resolution();
    let stride = mode.stride();
    let format = match mode.pixel_format() {
        PixelFormat::Rgb => 0,
        PixelFormat::Bgr => 1,
        PixelFormat::Bitmask => 2,
        PixelFormat::BltOnly => return None,
    };
    let mut buffer = gop.frame_buffer();
    Some(Framebuffer {
        // SAFETY: pointer is only converted to its numeric physical address;
        // it is not dereferenced here and is passed to the kernel as metadata.
        address: buffer.as_mut_ptr().addr() as u64,
        size: buffer.size() as u64,
        width: u32::try_from(width).ok()?,
        height: u32::try_from(height).ok()?,
        stride: u32::try_from(stride).ok()?,
        format,
    })
}

/// Allocate persistent LOADER_DATA for the kernel's reserved and allocated
/// physical-frame bitmaps. The final memory map is collected later, after this
/// allocation is reflected in UEFI's map.
pub fn allocate_frame_bitmap() -> Result<FrameBitmap, Status> {
    let map = boot::memory_map(MemoryType::LOADER_DATA).map_err(|error| error.status())?;
    let mut highest_conventional_end = 0u64;
    for descriptor in map.entries() {
        if descriptor.page_count == 0 || !descriptor.phys_start.is_multiple_of(FRAME_SIZE) {
            return Err(Status::LOAD_ERROR);
        }
        let byte_count = descriptor
            .page_count
            .checked_mul(FRAME_SIZE)
            .ok_or(Status::BAD_BUFFER_SIZE)?;
        let end = descriptor
            .phys_start
            .checked_add(byte_count)
            .ok_or(Status::BAD_BUFFER_SIZE)?;
        if descriptor.ty == MemoryType::CONVENTIONAL {
            highest_conventional_end = highest_conventional_end.max(end);
        }
    }
    drop(map);

    if highest_conventional_end == 0 {
        return Err(Status::OUT_OF_RESOURCES);
    }
    let frame_count = highest_conventional_end / FRAME_SIZE;
    let words = frame_count.div_ceil(BITMAP_WORD_BITS);
    let bytes = words
        .checked_mul(2)
        .and_then(|word_count| word_count.checked_mul(core::mem::size_of::<u64>() as u64))
        .ok_or(Status::BAD_BUFFER_SIZE)?;
    let pages = bytes.div_ceil(FRAME_SIZE);
    let pages = usize::try_from(pages).map_err(|_| Status::BAD_BUFFER_SIZE)?;
    let allocation = boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages)
        .map_err(|error| error.status())?;

    Ok(FrameBitmap {
        address: allocation.as_ptr().addr() as u64,
        bytes: (pages as u64) * FRAME_SIZE,
        frame_count,
    })
}

/// Reserve one SIPI-addressable LOADER_DATA page for a future AP trampoline.
/// Firmware may refuse low memory, so this capability is optional and SMP can
/// remain disabled while the BSP boots normally.
pub fn allocate_ap_trampoline_page() -> Option<u64> {
    let page = boot::allocate_pages(
        AllocateType::MaxAddress(0x000F_FFFF),
        MemoryType::LOADER_DATA,
        1,
    )
    .ok()?;
    let address = page.as_ptr().addr() as u64;
    if !(AP_TRAMPOLINE_MIN_ADDRESS..=AP_TRAMPOLINE_MAX_ADDRESS).contains(&address)
        || !address.is_multiple_of(FRAME_SIZE)
    {
        // SAFETY: this page was just allocated and has not been handed to the
        // kernel or referenced elsewhere.
        let _ = unsafe { boot::free_pages(page, 1) };
        return None;
    }
    // SAFETY: the allocator returned one writable page owned by this loader;
    // clearing it gives the later trampoline copy deterministic storage.
    unsafe { ptr::write_bytes(page.as_ptr(), 0, PAGE_SIZE) };
    Some(address)
}

/// Transfer control to the validated kernel entry.
///
/// # Safety
/// `loaded` must contain executable code at `entry_offset`, `boot_info` must
/// remain valid after the transfer, and firmware Boot Services must be exited.
pub fn enter_kernel(loaded: LoadedImage, entry_offset: usize, boot_info: &BootInfo) -> ! {
    if entry_offset >= loaded.allocation_size || loaded.base.addr() != KERNEL_LOAD_ADDRESS {
        halt();
    }
    let entry = loaded.base.wrapping_add(entry_offset);
    // Kernel ABI is the x86_64 System V ABI, despite UEFI itself using the
    // Microsoft x64 ABI. Rust emits the correct caller sequence for this type.
    let entry: extern "sysv64" fn(*const BootInfo) -> ! =
        unsafe { core::mem::transmute::<*mut u8, extern "sysv64" fn(*const BootInfo) -> !>(entry) };
    entry(boot_info as *const BootInfo)
}

pub fn exit_boot_services() -> uefi::mem::memory_map::MemoryMapOwned {
    // SAFETY: caller has completed all UEFI protocol and filesystem access;
    // this function is the one-way boundary to the kernel handoff.
    unsafe { boot::exit_boot_services(MemoryType::LOADER_DATA) }
}

/// Address cast used when preparing the post-ExitBootServices memory map.
pub fn address_of<T>(pointer: *const T) -> u64 {
    pointer.addr() as u64
}

fn halt() -> ! {
    loop {
        core::hint::spin_loop();
    }
}
