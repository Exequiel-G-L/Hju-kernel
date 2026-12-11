#![no_std]
#![no_main]

extern crate alloc;

use core::mem::ManuallyDrop;
use egl_format::{
    BOOT_INFO_HAS_ACPI_RSDP, BOOT_INFO_HAS_AP_TRAMPOLINE, BOOT_INFO_HAS_FRAME_BITMAP,
    BOOT_INFO_HAS_FRAMEBUFFER, BOOT_INFO_HAS_MEMORY_MAP, BOOT_INFO_SIZE, BOOT_INFO_VERSION,
    BootInfo, EglHeader, HEADER_SIZE,
};
use uefi::table::cfg::{ACPI_GUID, ACPI2_GUID};
use uefi::{CStr16, entry, fs::FileSystem, mem::memory_map::MemoryMap, prelude::*};

mod low_level;

const KERNEL_PATH: &CStr16 = uefi::cstr16!("\\EFI\\EGL\\KERNEL.EGL");
const MAX_KERNEL_FILE_SIZE: u64 = 64 * 1024 * 1024;

#[entry]
fn main() -> Status {
    if uefi::helpers::init().is_err() {
        return Status::ABORTED;
    }
    uefi::println!("HJÚ OS: cargador UEFI x86_64");

    let kernel_file = match load_kernel_file(uefi::boot::image_handle()) {
        Ok(file) => file,
        Err(status) => return fail(status, "No se pudo leer \\EFI\\EGL\\KERNEL.EGL"),
    };
    let header = match EglHeader::parse(&kernel_file) {
        Ok(header) => header,
        Err(_) => return fail(Status::LOAD_ERROR, "Cabecera EGL inválida"),
    };
    let payload_end = match HEADER_SIZE.checked_add(header.code_size as usize) {
        Some(end) if end <= kernel_file.len() => end,
        _ => return fail(Status::LOAD_ERROR, "Payload EGL truncado o fuera de rango"),
    };
    let loaded = match low_level::load_image(&kernel_file[HEADER_SIZE..payload_end], header) {
        Ok(image) => image,
        Err(status) => return fail(status, "No se pudo reservar memoria para el kernel"),
    };
    drop(kernel_file);

    let frame_bitmap = match low_level::allocate_frame_bitmap() {
        Ok(bitmap) => bitmap,
        Err(status) => return fail(status, "No se pudo reservar el bitmap de memoria física"),
    };
    let ap_trampoline_address = low_level::allocate_ap_trampoline_page();

    let mut boot_info = boot_info_before_exit();
    boot_info.frame_bitmap_address = frame_bitmap.address;
    boot_info.frame_bitmap_bytes = frame_bitmap.bytes;
    boot_info.frame_count = frame_bitmap.frame_count;
    boot_info.flags |= BOOT_INFO_HAS_FRAME_BITMAP;
    if let Some(address) = ap_trampoline_address {
        boot_info.ap_trampoline_address = address;
        boot_info.flags |= BOOT_INFO_HAS_AP_TRAMPOLINE;
    }
    uefi::println!("HJÚ OS: kernel validado; cerrando servicios UEFI...");

    // SAFETY: ExitBootServices se hace una sola vez tras completar el acceso a
    // archivos/protocolos. El mapa devuelto y la imagen quedan vivos al saltar.
    let memory_map = low_level::exit_boot_services();
    let map_meta = memory_map.meta();
    boot_info.memory_map_address = low_level::address_of(memory_map.buffer().as_ptr());
    boot_info.memory_map_size = map_meta.map_size as u64;
    boot_info.memory_descriptor_size = map_meta.desc_size as u64;
    boot_info.memory_descriptor_version = map_meta.desc_version;
    boot_info.flags |= BOOT_INFO_HAS_MEMORY_MAP;
    let memory_map = ManuallyDrop::new(memory_map);
    let _keep_map_alive = &memory_map;

    // SAFETY: el loader reservó páginas LOADER_CODE con tamaño suficiente; el
    // offset ya fue validado frente a code_size por el parser de EGL.
    low_level::enter_kernel(loaded, header.entry_offset as usize, &boot_info)
}

fn load_kernel_file(image_handle: Handle) -> Result<alloc::vec::Vec<u8>, Status> {
    let protocol = uefi::boot::get_image_file_system(image_handle).map_err(|e| e.status())?;
    let mut filesystem = FileSystem::new(protocol);
    let metadata = filesystem
        .metadata(KERNEL_PATH)
        .map_err(|_| Status::NOT_FOUND)?;
    if metadata.file_size() < HEADER_SIZE as u64 || metadata.file_size() > MAX_KERNEL_FILE_SIZE {
        return Err(Status::BAD_BUFFER_SIZE);
    }
    let bytes = filesystem
        .read(KERNEL_PATH)
        .map_err(|_| Status::DEVICE_ERROR)?;
    if bytes.len() as u64 != metadata.file_size() {
        return Err(Status::DEVICE_ERROR);
    }
    Ok(bytes)
}

fn boot_info_before_exit() -> BootInfo {
    let mut info = BootInfo {
        version: BOOT_INFO_VERSION,
        size: BOOT_INFO_SIZE,
        framebuffer_address: 0,
        framebuffer_size: 0,
        framebuffer_width: 0,
        framebuffer_height: 0,
        framebuffer_stride: 0,
        framebuffer_format: 0,
        memory_map_address: 0,
        memory_map_size: 0,
        memory_descriptor_size: 0,
        memory_descriptor_version: 0,
        frame_bitmap_address: 0,
        frame_bitmap_bytes: 0,
        frame_count: 0,
        acpi_rsdp_address: 0,
        ap_trampoline_address: 0,
        flags: 0,
    };
    if let Some(framebuffer) = low_level::framebuffer() {
        info.framebuffer_address = framebuffer.address;
        info.framebuffer_size = framebuffer.size;
        info.framebuffer_width = framebuffer.width;
        info.framebuffer_height = framebuffer.height;
        info.framebuffer_stride = framebuffer.stride;
        info.framebuffer_format = framebuffer.format;
        info.flags |= BOOT_INFO_HAS_FRAMEBUFFER;
    }
    let acpi_rsdp = uefi::system::with_config_table(|entries| {
        entries
            .iter()
            .find(|entry| entry.guid == ACPI2_GUID)
            .or_else(|| entries.iter().find(|entry| entry.guid == ACPI_GUID))
            .map(|entry| entry.address as u64)
            .filter(|address| *address != 0)
    });
    if let Some(address) = acpi_rsdp.filter(|address| address.is_multiple_of(16)) {
        info.acpi_rsdp_address = address;
        info.flags |= BOOT_INFO_HAS_ACPI_RSDP;
    }
    info
}

fn fail(status: Status, message: &str) -> Status {
    uefi::println!("HJÚ OS: {}", message);
    status
}
