#![no_std]
#![no_main]
use core::{arch::asm, panic::PanicInfo};
use egl_format::{
    BOOT_INFO_HAS_ACPI_RSDP, BOOT_INFO_HAS_MEMORY_MAP, BOOT_INFO_SIZE, BOOT_INFO_VERSION, BootInfo,
};
use egl_kernel::{
    acpi, apic, heap, memory,
    paging::{MapError, PAGE_SIZE, PageFlags},
};

#[global_allocator]
static GLOBAL_ALLOCATOR: heap::LockedHeap = heap::LockedHeap::empty();

#[repr(align(4096))]
struct BootHeap([u8; heap::BOOT_HEAP_SIZE]);

static mut BOOT_HEAP: BootHeap = BootHeap([0; heap::BOOT_HEAP_SIZE]);

unsafe extern "C" {
    static __hju_text_start: u8;
    static __hju_text_end: u8;
    static __hju_rodata_start: u8;
    static __hju_rodata_end: u8;
    static __hju_data_start: u8;
    static __hju_data_end: u8;
}

#[unsafe(no_mangle)]
/// # Safety
/// The loader must pass a live, aligned `BootInfo` pointer in the SysV x86_64 ABI.
pub unsafe extern "sysv64" fn _start(boot_info: *const BootInfo) -> ! {
    // Start from a predictable interrupt state before touching kernel globals.
    unsafe { asm!("cli", "cld", options(nomem, nostack)) };
    serial::init();
    arch::init();
    serial::write(b"HJU OS kernel x86_64\r\n");
    // SAFETY: this obtains the address of the private mutable heap reservation;
    // initialization is single-threaded with interrupts disabled.
    let heap_start = unsafe { core::ptr::addr_of_mut!(BOOT_HEAP.0).cast::<u8>() };
    // SAFETY: this private, aligned BSS region is reserved for the kernel heap
    // and is initialized once before any code can allocate from it.
    if unsafe { GLOBAL_ALLOCATOR.initialize(heap_start, heap::BOOT_HEAP_SIZE) }.is_err() {
        serial::write(b"boot error: kernel heap initialization failed\r\n");
        halt();
    }
    if boot_info.is_null() {
        serial::write(b"boot error: null BootInfo\r\n");
        halt();
    }
    if !(boot_info as usize).is_multiple_of(core::mem::align_of::<BootInfo>()) {
        serial::write(b"boot error: misaligned BootInfo\r\n");
        halt();
    }
    // SAFETY: the UEFI loader passes a live, aligned BootInfo for the lifetime
    // of the kernel. All external addresses inside it are separately checked.
    let info = unsafe { &*boot_info };
    if info.version != BOOT_INFO_VERSION || info.size < BOOT_INFO_SIZE {
        serial::write(b"boot error: unsupported or truncated BootInfo\r\n");
        halt();
    }
    if info.flags & BOOT_INFO_HAS_MEMORY_MAP == 0 {
        serial::write(b"boot error: UEFI memory map unavailable\r\n");
        halt();
    }
    if info.flags & BOOT_INFO_HAS_ACPI_RSDP != 0 {
        if info.acpi_rsdp_address == 0 || !info.acpi_rsdp_address.is_multiple_of(16) {
            serial::write(b"ACPI: invalid RSDP handoff, skipping tables\r\n");
        } else {
            serial::write(b"UEFI ACPI RSDP: 0x");
            serial::write_hex(info.acpi_rsdp_address);
            serial::write(b"\r\n");
        }
    }
    match memory::summarize(info) {
        Ok(summary) => {
            serial::write(b"memory descriptors: ");
            serial::write_u64(summary.descriptors as u64);
            serial::write(b"\r\nusable memory bytes: ");
            serial::write_u64(summary.usable_bytes);
            serial::write(b"\r\n");
        }
        Err(_) => {
            serial::write(b"boot error: invalid UEFI memory map\r\n");
            halt();
        }
    }
    let physical_bits = match boot_paging::physical_address_bits() {
        Ok(bits) => bits,
        Err(_) => {
            serial::write(b"boot error: unsupported physical address width\r\n");
            halt();
        }
    };
    // SAFETY: boot remains single-threaded here; the loader provides its
    // exclusive bitmap reservation, which remains mapped for kernel lifetime.
    if unsafe { memory::initialize_global_frame_allocator(info, physical_bits) }.is_err() {
        serial::write(b"boot error: invalid physical frame bitmap or memory map\r\n");
        halt();
    }
    match memory::available_frames() {
        Ok(available) => {
            serial::write(b"physical frames available: ");
            serial::write_u64(available);
            serial::write(b"\r\n");
        }
        Err(_) => {
            serial::write(b"boot error: physical frame allocator unavailable\r\n");
            halt();
        }
    }
    match memory::allocate_frame() {
        Ok(Some(frame)) => {
            serial::write(b"allocated bootstrap frame: 0x");
            serial::write_hex(frame);
            serial::write(b"\r\n");
            if memory::free_frame(frame).is_err() {
                serial::write(b"boot error: could not return bootstrap frame\r\n");
                halt();
            }
        }
        Ok(None) => {
            serial::write(b"boot error: no conventional memory frames\r\n");
            halt();
        }
        Err(_) => {
            serial::write(b"boot error: physical frame allocator unavailable\r\n");
            halt();
        }
    }
    match boot_paging::prepare_current_root(arch::nx_enabled()) {
        Ok(prepared) => match activate_kernel_root(prepared, boot_info, info) {
            Ok((source_root, root)) => {
                serial::write(b"UEFI CR3 root: 0x");
                serial::write_hex(source_root);
                serial::write(b"kernel-owned CR3 active: 0x");
                serial::write_hex(root);
                serial::write(b"\r\n");
            }
            Err(_) => {
                serial::write(b"paging: permissions or live mappings failed; keeping UEFI CR3\r\n");
            }
        },
        Err(_) => {
            serial::write(b"paging: could not prepare a private root; keeping UEFI CR3\r\n");
        }
    }
    serial::write(b"kernel initialization complete; interrupts remain disabled\r\n");
    idle()
}
fn idle() -> ! {
    loop {
        // IF is deliberately clear until the kernel installs its own IDT.
        unsafe { asm!("hlt", options(nomem, nostack)) };
    }
}

fn halt() -> ! {
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) };
    }
}

fn last_address(start: u64, size: u64) -> Option<u64> {
    start.checked_add(size.checked_sub(1)?)
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    serial::write(b"HJU OS: kernel panic\r\n");
    if let Some(location) = info.location() {
        serial::write(location.file().as_bytes());
        serial::write(b":");
        serial::write_u64(location.line() as u64);
        serial::write(b"\r\n");
    }
    arch::write_interrupt_counts();
    halt()
}

mod arch;
pub mod boot_paging;
mod serial;

fn activate_kernel_root(
    mut prepared: boot_paging::PreparedRoot,
    boot_info: *const BootInfo,
    info: &BootInfo,
) -> Result<(u64, u64), MapError> {
    let mut apic_startup = None;
    let mut io_apic_startup = [acpi::MadtIoApic {
        id: 0,
        address: 0,
        global_interrupt_base: 0,
    }; acpi::MAX_MADT_IO_APICS];
    let mut io_apic_startup_count = 0usize;
    let mut enabled_apic_ids = [u32::MAX; acpi::MAX_MADT_PROCESSORS];
    let mut enabled_apic_count = 0usize;
    if info.flags & BOOT_INFO_HAS_ACPI_RSDP != 0 {
        match discover_acpi_madt(&mut prepared, info) {
            Ok(Some(madt)) => {
                serial::write(b"ACPI local APIC: 0x");
                serial::write_hex(madt.local_apic_address);
                serial::write(b"\r\nACPI enabled processors: ");
                serial::write_u64(madt.enabled_processors as u64);
                serial::write(b"\r\nACPI I/O APICs: ");
                serial::write_u64(madt.io_apics as u64);
                serial::write(b"\r\n");
                for processor in madt.processor_entries() {
                    if processor.flags & 1 != 0 {
                        enabled_apic_ids[enabled_apic_count] = processor.apic_id;
                        enabled_apic_count += 1;
                    }
                }
                for io_apic in madt.io_apic_entries() {
                    let address = u64::from(io_apic.address);
                    match memory::range_is_mmio_memory(info, address, PAGE_SIZE) {
                        Ok(true) => match boot_paging::uncacheable_pat_index() {
                            Ok(pat_index) => match prepared.map_mmio_identity(address, pat_index) {
                                Ok(_) => {
                                    io_apic_startup[io_apic_startup_count] = *io_apic;
                                    io_apic_startup_count += 1;
                                    serial::write(b"I/O APIC MMIO mapped UC at: 0x");
                                    serial::write_hex(address);
                                    serial::write(b"\r\n");
                                }
                                Err(_) => serial::write(
                                    b"I/O APIC MMIO mapping rejected or unavailable\r\n",
                                ),
                            },
                            Err(_) => serial::write(b"I/O APIC skipped: no UC PAT entry\r\n"),
                        },
                        Ok(false) => serial::write(
                            b"I/O APIC skipped: UEFI does not identify its page as exclusive MMIO\r\n",
                        ),
                        Err(_) => serial::write(b"I/O APIC skipped: invalid UEFI memory map\r\n"),
                    }
                }
                match arch::local_apic_state() {
                    Ok(state) => {
                        serial::write(b"CPU Local APIC mode: ");
                        serial::write(state.mode.name().as_bytes());
                        serial::write(b"\r\nCPU is BSP: ");
                        serial::write(if state.bootstrap_processor {
                            b"yes"
                        } else {
                            b"no"
                        });
                        serial::write(b"\r\n");
                        if state.mode == apic::ApicMode::X2Apic {
                            apic_startup = Some((state, madt.local_apic_address));
                        } else {
                            serial::write(b"CPU Local APIC physical base: 0x");
                            serial::write_hex(state.physical_base);
                            serial::write(b"\r\n");
                            match apic::validate_madt_address(state, madt.local_apic_address) {
                                Ok(()) => match memory::range_is_mmio_memory(
                                    info,
                                    madt.local_apic_address,
                                    PAGE_SIZE,
                                ) {
                                    Ok(true) => match boot_paging::uncacheable_pat_index() {
                                        Ok(pat_index) => match prepared.map_mmio_identity(
                                            madt.local_apic_address,
                                            pat_index,
                                        ) {
                                            Ok(address) => {
                                                serial::write(b"Local APIC MMIO mapped UC at: 0x");
                                                serial::write_hex(address);
                                                serial::write(b"\r\n");
                                                apic_startup = Some((state, madt.local_apic_address));
                                            }
                                            Err(_) => serial::write(
                                                b"Local APIC MMIO mapping rejected or unavailable\r\n",
                                            ),
                                        },
                                        Err(_) => serial::write(
                                            b"Local APIC MMIO skipped: no UC PAT entry\r\n",
                                        ),
                                    },
                                    Ok(false) => serial::write(
                                        b"Local APIC MMIO skipped: UEFI does not identify this page as exclusive MMIO\r\n",
                                    ),
                                    Err(_) => serial::write(
                                        b"Local APIC MMIO skipped: invalid UEFI memory map\r\n",
                                    ),
                                },
                                Err(_) => serial::write(
                                    b"ACPI: MADT and IA32_APIC_BASE addresses differ\r\n",
                                ),
                            }
                        }
                    }
                    Err(_) => serial::write(b"CPU Local APIC state unavailable or invalid\r\n"),
                }
            }
            Ok(None) => serial::write(b"ACPI: no valid MADT found\r\n"),
            Err(_) => serial::write(b"ACPI: table validation failed; skipping APIC setup\r\n"),
        }
    }
    let nx_enabled = arch::nx_enabled();
    let read_only_data_flags = if nx_enabled {
        PageFlags::KERNEL_READ_ONLY_NO_EXECUTE
    } else {
        PageFlags::KERNEL_READ_ONLY
    };
    let writable_data_flags = if nx_enabled {
        PageFlags::KERNEL_READ_WRITE_NO_EXECUTE
    } else {
        PageFlags::KERNEL_READ_WRITE
    };
    for (start, end, flags) in [
        (
            symbol_address(core::ptr::addr_of!(__hju_text_start)),
            symbol_address(core::ptr::addr_of!(__hju_text_end)),
            PageFlags::KERNEL_READ_ONLY,
        ),
        (
            symbol_address(core::ptr::addr_of!(__hju_rodata_start)),
            symbol_address(core::ptr::addr_of!(__hju_rodata_end)),
            read_only_data_flags,
        ),
        (
            symbol_address(core::ptr::addr_of!(__hju_data_start)),
            symbol_address(core::ptr::addr_of!(__hju_data_end)),
            writable_data_flags,
        ),
    ] {
        prepared.protect_range(start, end, flags)?;
    }

    match boot_paging::cache_pat_msr() {
        Ok(pat_msr) => match prepared.map_conventional_direct_map(info, pat_msr) {
            Ok(base) => {
                serial::write(b"physical direct map ready at: 0x");
                serial::write_hex(base);
                serial::write(b"\r\n");
            }
            Err(_) => serial::write(
                b"physical direct map unavailable; continuing with firmware mappings\r\n",
            ),
        },
        Err(_) => serial::write(b"physical direct map unavailable: IA32_PAT could not be read\r\n"),
    }

    let source_root = prepared.source_root;
    let Some(info_end) = last_address(boot_info as u64, info.size as u64) else {
        return Err(MapError::InvalidRange);
    };
    let Some(memory_map_end) = last_address(info.memory_map_address, info.memory_map_size) else {
        return Err(MapError::InvalidRange);
    };
    let Some(bitmap_end) = last_address(info.frame_bitmap_address, info.frame_bitmap_bytes) else {
        return Err(MapError::InvalidRange);
    };
    let mut critical = [0u64; 33 + acpi::MAX_MADT_IO_APICS];
    let mut critical_count = 32usize;
    critical[0] = boot_info as u64;
    critical[1] = info_end;
    critical[2] = info.memory_map_address;
    critical[3] = memory_map_end;
    critical[4] = info.frame_bitmap_address;
    critical[5] = bitmap_end;
    critical[6] = boot_paging::table_pool_address();
    critical[7..11].copy_from_slice(&boot_paging::active_mapper_addresses());
    critical[11] = _start as *const () as u64;
    critical[12..28].copy_from_slice(&arch::table_addresses());
    critical[28..30].copy_from_slice(&heap_addresses());
    critical[30..32].copy_from_slice(&allocator_addresses());
    match apic_startup {
        Some((state, address)) if state.mode != apic::ApicMode::X2Apic => {
            critical[critical_count] = address;
            critical_count += 1;
        }
        _ => {}
    }
    for io_apic in &io_apic_startup[..io_apic_startup_count] {
        critical[critical_count] = u64::from(io_apic.address);
        critical_count += 1;
    }
    let root = prepared.activate(&critical[..critical_count])?;
    if let Some((state, local_apic_address)) = apic_startup {
        // SAFETY: IF is clear, ACPI marked this CPU as BSP, xAPIC's identity
        // page (when needed) is active as UC MMIO, and the expected enabled
        // APIC IDs came from the validated MADT.
        match unsafe {
            arch::enable_and_initialize_local_apic(
                state,
                local_apic_address,
                &enabled_apic_ids[..enabled_apic_count],
            )
        } {
            Ok(version) => {
                serial::write(b"Local APIC initialized; APIC ID: ");
                serial::write_u64(u64::from(version.apic_id));
                serial::write(b"; version: ");
                serial::write_u64(u64::from(version.version));
                serial::write(b"; max LVT: ");
                serial::write_u64(u64::from(version.max_lvt_entry));
                serial::write(b"\r\n");
            }
            Err(_) => serial::write(b"Local APIC initialization rejected or failed\r\n"),
        }
    }
    for io_apic in &io_apic_startup[..io_apic_startup_count] {
        let address = u64::from(io_apic.address);
        // SAFETY: this controller was accepted only after its UEFI descriptor
        // validated it as exclusive MMIO and the active root mapped it RW/UC.
        // Boot remains on the BSP with IF clear and no APs can race its selector.
        match unsafe { arch::mask_io_apic_redirections(address) } {
            Ok(controller) => {
                serial::write(b"I/O APIC masked; ID: ");
                serial::write_u64(u64::from(controller.id));
                serial::write(b"; version: ");
                serial::write_u64(u64::from(controller.version));
                serial::write(b"; redirections: ");
                serial::write_u64(u64::from(controller.redirection_entries));
                serial::write(b"; GSI base: ");
                serial::write_u64(u64::from(io_apic.global_interrupt_base));
                serial::write(b"\r\n");
            }
            Err(_) => serial::write(b"I/O APIC initialization rejected or failed\r\n"),
        }
    }
    Ok((source_root, root))
}

fn discover_acpi_madt(
    prepared: &mut boot_paging::PreparedRoot,
    info: &BootInfo,
) -> Result<Option<acpi::MadtSummary>, acpi::AcpiError> {
    let mut reader = UefiAcpiReader { info, prepared };
    let root = acpi::read_rsdp(&mut reader, info.acpi_rsdp_address)?;
    acpi::find_madt(&mut reader, root)
}

struct UefiAcpiReader<'a> {
    info: &'a BootInfo,
    prepared: &'a mut boot_paging::PreparedRoot,
}

impl acpi::TableReader for UefiAcpiReader<'_> {
    fn read(&mut self, address: u64, size: usize) -> Result<&[u8], acpi::AcpiError> {
        let size = u64::try_from(size).map_err(|_| acpi::AcpiError::InvalidAddress)?;
        if !memory::range_is_acpi_memory(self.info, address, size)
            .map_err(|_| acpi::AcpiError::InvalidAddress)?
        {
            return Err(acpi::AcpiError::InvalidAddress);
        }
        self.prepared
            .validate_identity_range(address, size)
            .map_err(|_| acpi::AcpiError::InvalidAddress)?;
        let pointer = usize::try_from(address).map_err(|_| acpi::AcpiError::InvalidAddress)?;
        // SAFETY: the UEFI memory map marks the complete range as ACPI memory,
        // and the prepared page tables verified identity mapping page by page.
        unsafe {
            Ok(core::slice::from_raw_parts(
                pointer as *const u8,
                size as usize,
            ))
        }
    }
}

fn symbol_address(symbol: *const u8) -> u64 {
    symbol as u64
}

fn heap_addresses() -> [u64; 2] {
    // SAFETY: this takes the address without creating a reference to the static.
    let start = unsafe { core::ptr::addr_of!(BOOT_HEAP.0) as u64 };
    [start, start + heap::BOOT_HEAP_SIZE as u64 - 1]
}

fn allocator_addresses() -> [u64; 2] {
    let start = core::ptr::addr_of!(GLOBAL_ALLOCATOR) as u64;
    [
        start,
        start + core::mem::size_of::<heap::LockedHeap>() as u64 - 1,
    ]
}
