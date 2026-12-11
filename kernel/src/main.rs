#![no_std]
#![no_main]
extern crate alloc;
use core::{
    alloc::{GlobalAlloc, Layout},
    arch::asm,
    panic::PanicInfo,
};
use egl_format::{
    BOOT_INFO_HAS_ACPI_RSDP, BOOT_INFO_HAS_AP_TRAMPOLINE, BOOT_INFO_HAS_MEMORY_MAP, BOOT_INFO_SIZE,
    BOOT_INFO_VERSION, BootInfo,
};
use egl_kernel::{
    acpi, apic, heap, memory,
    paging::{MapError, PAGE_SIZE, PageFlags},
    smp,
    sync::SpinMutex,
};

struct KernelGlobalAllocator {
    heap: heap::LockedHeap,
}

#[global_allocator]
static GLOBAL_ALLOCATOR: KernelGlobalAllocator = KernelGlobalAllocator {
    heap: heap::LockedHeap::empty(),
};

struct HeapGrowthState {
    base: u64,
    next_offset: u64,
}

static HEAP_GROWTH: SpinMutex<HeapGrowthState> = SpinMutex::new(HeapGrowthState {
    base: 0,
    next_offset: 0,
});
const HEAP_VIRTUAL_WINDOW_SIZE: u64 = 1 << 39;
const LARGE_PAGE_SIZE: u64 = 1 << 21;
const LARGE_PAGE_FRAME_COUNT: u64 = LARGE_PAGE_SIZE / PAGE_SIZE;
// Enable only after the assembled trampoline and INIT/SIPI path pass the final
// multi-CPU QEMU/OVMF boot check; keep normal boots on the validated BSP path.
const AP_STARTUP_ENABLED: bool = false;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApStartupError {
    NoReliableInvariantTsc,
    TimingOverflow,
    InvalidTrampolineVector,
    InvalidApicDestination,
}

unsafe impl GlobalAlloc for KernelGlobalAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: this delegates the GlobalAlloc contract to the locked heap.
        let pointer = unsafe { GlobalAlloc::alloc(&self.heap, layout) };
        if !pointer.is_null() {
            return pointer;
        }
        allocate_after_heap_growth(layout)
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: this delegates the GlobalAlloc contract to the locked heap.
        unsafe { GlobalAlloc::dealloc(&self.heap, pointer, layout) };
    }
}

fn allocate_after_heap_growth(layout: Layout) -> *mut u8 {
    // Keep interrupts enabled while waiting so this CPU can service an IPI
    // shootdown initiated by the CPU currently growing the shared heap.
    let mut growth = HEAP_GROWTH.lock();
    let mut pointer = unsafe { GlobalAlloc::alloc(&GLOBAL_ALLOCATOR.heap, layout) };
    while pointer.is_null() && grow_global_heap_region(&mut growth) {
        // SAFETY: each successful growth installs and registers a mapped heap
        // region before the next allocation attempt.
        pointer = unsafe { GlobalAlloc::alloc(&GLOBAL_ALLOCATOR.heap, layout) };
    }
    pointer
}

fn grow_global_heap_region(growth: &mut HeapGrowthState) -> bool {
    if growth.base == 0 {
        return false;
    }
    let flags = if arch::nx_enabled() {
        PageFlags::KERNEL_READ_WRITE_NO_EXECUTE
    } else {
        PageFlags::KERNEL_READ_WRITE
    };

    let Some(large_offset) = growth
        .next_offset
        .checked_add(LARGE_PAGE_SIZE - 1)
        .map(|offset| offset & !(LARGE_PAGE_SIZE - 1))
    else {
        return false;
    };
    let Some(large_end_offset) = large_offset.checked_add(LARGE_PAGE_SIZE) else {
        return false;
    };
    if large_end_offset <= HEAP_VIRTUAL_WINDOW_SIZE
        && let Some(virtual_address) = growth.base.checked_add(large_offset)
        && let Ok(Some(physical_address)) =
            memory::allocate_frames(LARGE_PAGE_FRAME_COUNT, LARGE_PAGE_FRAME_COUNT)
    {
        if let Ok(pat_index) =
            boot_paging::physical_range_cache_pat_index(physical_address, LARGE_PAGE_SIZE)
        {
            if boot_paging::map_2m_with_pat_index(
                virtual_address,
                physical_address,
                flags,
                pat_index,
            )
            .is_ok()
            {
                // SAFETY: the just-installed mapping exclusively backs this region
                // and remains present for the heap's lifetime.
                if unsafe {
                    GLOBAL_ALLOCATOR
                        .heap
                        .add_region(virtual_address as *mut u8, LARGE_PAGE_SIZE as usize)
                }
                .is_ok()
                {
                    growth.next_offset = large_end_offset;
                    return true;
                }
                if boot_paging::unmap_2m(virtual_address) == Ok(physical_address) {
                    let _ = memory::free_frames(physical_address, LARGE_PAGE_FRAME_COUNT);
                }
            } else {
                let _ = memory::free_frames(physical_address, LARGE_PAGE_FRAME_COUNT);
            }
        } else {
            let _ = memory::free_frames(physical_address, LARGE_PAGE_FRAME_COUNT);
        }
    }

    let Some(page_end_offset) = growth.next_offset.checked_add(PAGE_SIZE) else {
        return false;
    };
    if page_end_offset > HEAP_VIRTUAL_WINDOW_SIZE {
        return false;
    }
    let Some(virtual_address) = growth.base.checked_add(growth.next_offset) else {
        return false;
    };
    let Ok(Some(physical_address)) = memory::allocate_frame() else {
        return false;
    };
    let Ok(pat_index) = boot_paging::physical_cache_pat_index(physical_address) else {
        let _ = memory::free_frame(physical_address);
        return false;
    };
    if boot_paging::map_4k_with_pat_index(virtual_address, physical_address, flags, pat_index)
        .is_err()
    {
        let _ = memory::free_frame(physical_address);
        return false;
    }
    // SAFETY: the just-installed mapping exclusively backs this region and
    // remains present for the heap's lifetime.
    if unsafe {
        GLOBAL_ALLOCATOR
            .heap
            .add_region(virtual_address as *mut u8, PAGE_SIZE as usize)
    }
    .is_err()
    {
        if boot_paging::unmap_4k(virtual_address) == Ok(physical_address) {
            let _ = memory::free_frame(physical_address);
        }
        return false;
    }
    growth.next_offset = page_end_offset;
    true
}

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
    if unsafe {
        GLOBAL_ALLOCATOR
            .heap
            .initialize(heap_start, heap::BOOT_HEAP_SIZE)
    }
    .is_err()
    {
        serial::write(b"boot error: kernel heap initialization failed\r\n");
        halt();
    }
    if arch::prepare_bootstrap_xstate_area().is_err() {
        serial::write(
            b"CPU: extended-state buffer unavailable; user execution remains disabled\r\n",
        );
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
    let has_ap_trampoline = info.flags & BOOT_INFO_HAS_AP_TRAMPOLINE != 0;
    if has_ap_trampoline != (info.ap_trampoline_address != 0) {
        serial::write(b"boot error: inconsistent AP trampoline handoff\r\n");
        halt();
    }
    if has_ap_trampoline {
        let address = info.ap_trampoline_address;
        if !(0x1000..=0x000F_F000).contains(&address)
            || !address.is_multiple_of(PAGE_SIZE)
            || !matches!(memory::is_loader_data_page(info, address), Ok(true))
        {
            serial::write(b"boot error: invalid low-memory AP trampoline reservation\r\n");
            halt();
        }
        serial::write(b"SMP: AP trampoline page reserved at 0x");
        serial::write_hex(address);
        serial::write(b"; AP startup remains disabled\r\n");
    } else {
        serial::write(b"SMP: low-memory AP trampoline unavailable; using BSP only\r\n");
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

#[unsafe(no_mangle)]
pub extern "sysv64" fn hju_ap_entry(cpu_index: u64) -> ! {
    // The trampoline enters long mode with interrupts disabled, the private
    // stack selected by the BSP mailbox, and CR3 set to the kernel root.
    unsafe { asm!("cli", "cld", options(nomem, nostack)) };
    let Ok(index) = usize::try_from(cpu_index) else {
        arch::stop_all_cpus();
    };
    let Some(expected_apic_id) = smp::CPU_REGISTRY.apic_id(index) else {
        arch::stop_all_cpus();
    };
    if !smp::AP_STARTUP_MAILBOX.matches(index, expected_apic_id) {
        arch::stop_all_cpus();
    }
    let observed_apic_id = arch::current_local_apic_id().unwrap_or_else(|_| arch::stop_all_cpus());
    if observed_apic_id != expected_apic_id {
        arch::stop_all_cpus();
    }
    // SAFETY: this trampoline targets the AP slot and has already loaded the
    // shared kernel root; IF remains disabled while its private descriptor
    // tables are installed.
    if unsafe { arch::initialize_application_processor(index) }.is_err() {
        arch::stop_all_cpus();
    }
    // SAFETY: the BSP configured the common mode/base, and the trampoline made
    // this AP's local mode agree before entering long mode.
    if unsafe { arch::enable_and_initialize_application_processor_local_apic(expected_apic_id) }
        .is_err()
    {
        arch::stop_all_cpus();
    }

    // Interrupts are now routable, so the mutation lock may be contended by
    // the BSP without deadlocking a future TLB IPI while this AP waits.
    unsafe { asm!("sti", options(nomem, nostack)) };
    let guard = smp::TLB_SHOOTDOWN
        .lock_mutation()
        .unwrap_or_else(|_| arch::stop_all_cpus());
    let root: u64;
    // SAFETY: this AP already runs under the shared kernel root; reloading CR3
    // flushes all local translations before it becomes visible to shootdowns.
    unsafe {
        asm!("mov {}, cr3", out(reg) root, options(nomem, nostack, preserves_flags));
        asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
        // Enable delivery before publishing Online while the global mutation
        // gate still prevents the BSP from starting a shootdown.
        asm!("sti", options(nomem, nostack));
    }
    // SAFETY: the current AP matched the registry/mailbox ID, has its private
    // interrupt state and Local APIC installed, and holds the global gate
    // after a full local TLB flush.
    if unsafe { smp::CPU_REGISTRY.mark_online(&guard, index, observed_apic_id) }.is_err() {
        arch::stop_all_cpus();
    }
    drop(guard);
    loop {
        // Enable-and-halt is atomic so a shootdown IPI cannot be lost between
        // checking the idle state and entering HLT.
        unsafe { asm!("sti", "hlt", options(nomem, nostack)) };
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
    let mut ap_states_ready = false;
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

    let direct_map_ready = match boot_paging::cache_pat_msr() {
        Ok(pat_msr) => match prepared.map_conventional_direct_map(info, pat_msr) {
            Ok(base) => {
                serial::write(b"physical direct map ready at: 0x");
                serial::write_hex(base);
                serial::write(b"\r\n");
                true
            }
            Err(_) => {
                serial::write(
                    b"physical direct map unavailable; continuing with firmware mappings\r\n",
                );
                false
            }
        },
        Err(_) => {
            serial::write(b"physical direct map unavailable: IA32_PAT could not be read\r\n");
            false
        }
    };
    let heap_window_base = if direct_map_ready {
        match prepared.reserve_heap_window() {
            Ok(base) => {
                serial::write(b"heap virtual window reserved at: 0x");
                serial::write_hex(base);
                serial::write(b"\r\n");
                Some(base)
            }
            Err(_) => {
                serial::write(b"heap growth unavailable: no kernel virtual window\r\n");
                None
            }
        }
    } else {
        None
    };

    let ap_trampoline_ready = if enabled_apic_count > 1
        && info.flags & BOOT_INFO_HAS_AP_TRAMPOLINE != 0
    {
        let address = info.ap_trampoline_address;
        let root = prepared.root_frame();
        let apic_mode = apic_startup.map(|(state, _)| {
            if state.mode == apic::ApicMode::X2Apic {
                apic::ApicMode::X2Apic
            } else {
                // A firmware-disabled local APIC is enabled in xAPIC mode by
                // `enable_and_initialize_local_apic` after root activation.
                apic::ApicMode::XApic
            }
        });
        match (apic_startup, apic_mode) {
            (Some((_, apic_base)), Some(mode))
                if prepared.validate_writable_identity_page(address).is_ok() =>
            {
                // SAFETY: the UEFI map validated the low page as LoaderData,
                // and the prepared root confirms a writable identity mapping.
                match unsafe {
                    arch::stage_ap_trampoline(address, root, nx_enabled, mode, apic_base)
                } {
                    Ok(()) => match prepared.protect_range(
                        address,
                        address + PAGE_SIZE,
                        PageFlags::KERNEL_READ_ONLY,
                    ) {
                        Ok(()) => {
                            serial::write(b"SMP: AP trampoline staged read-only at 0x");
                            serial::write_hex(address);
                            serial::write(b"; AP startup remains disabled\r\n");
                            true
                        }
                        Err(_) => {
                            serial::write(
                                b"SMP: AP trampoline protection failed; startup disabled\r\n",
                            );
                            false
                        }
                    },
                    Err(_) => {
                        serial::write(b"SMP: AP trampoline staging failed; startup disabled\r\n");
                        false
                    }
                }
            }
            _ => {
                serial::write(
                    b"SMP: AP trampoline identity mapping unavailable; startup disabled\r\n",
                );
                false
            }
        }
    } else {
        false
    };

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
    let mut critical = [0u64; 54 + 2 + acpi::MAX_MADT_IO_APICS];
    let mut critical_count = 54usize;
    critical[0] = boot_info as u64;
    critical[1] = info_end;
    critical[2] = info.memory_map_address;
    critical[3] = memory_map_end;
    critical[4] = info.frame_bitmap_address;
    critical[5] = bitmap_end;
    critical[6] = boot_paging::table_pool_address();
    critical[7..11].copy_from_slice(&boot_paging::active_mapper_addresses());
    critical[11] = _start as *const () as u64;
    critical[12..42].copy_from_slice(&arch::table_addresses());
    critical[42..44].copy_from_slice(&heap_addresses());
    critical[44..48].copy_from_slice(&allocator_addresses());
    critical[48..54].copy_from_slice(&smp_state_addresses());
    if ap_trampoline_ready {
        critical[critical_count] = info.ap_trampoline_address;
        critical_count += 1;
    }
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
    if let Some(base) = heap_window_base {
        let mut growth = HEAP_GROWTH.lock_irqsave();
        growth.base = base;
        growth.next_offset = 0;
    }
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
                match smp::CPU_REGISTRY
                    .initialize(&enabled_apic_ids[..enabled_apic_count], version.apic_id)
                {
                    Ok(()) => {
                        serial::write(b"SMP inventory initialized; discovered CPUs: ");
                        serial::write_u64(smp::CPU_REGISTRY.cpu_count() as u64);
                        serial::write(b"; online: ");
                        serial::write_u64(smp::CPU_REGISTRY.online_count() as u64);
                        serial::write(b"\r\n");
                        let mut prepared_ap_states = 0usize;
                        let mut ap_state_error = false;
                        for index in 0..smp::CPU_REGISTRY.cpu_count() {
                            if smp::CPU_REGISTRY.apic_id(index) == Some(version.apic_id) {
                                continue;
                            }
                            if arch::prepare_application_processor(index).is_err() {
                                ap_state_error = true;
                                break;
                            }
                            prepared_ap_states += 1;
                        }
                        if ap_state_error {
                            serial::write(
                                b"SMP: per-CPU descriptor allocation failed; AP startup remains disabled\r\n",
                            );
                        } else {
                            ap_states_ready = true;
                            serial::write(b"SMP: private GDT/TSS/IST prepared for APs: ");
                            serial::write_u64(prepared_ap_states as u64);
                            serial::write(b"; AP startup remains disabled\r\n");
                        }
                    }
                    Err(_) => {
                        serial::write(b"SMP inventory rejected; AP startup remains disabled\r\n")
                    }
                }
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
    if AP_STARTUP_ENABLED && ap_trampoline_ready && ap_states_ready {
        match start_application_processors(info.ap_trampoline_address) {
            Ok(started) => {
                serial::write(b"SMP: application processors online: ");
                serial::write_u64(started as u64);
                serial::write(b"; total online: ");
                serial::write_u64(smp::CPU_REGISTRY.online_count() as u64);
                serial::write(b"\r\n");
            }
            Err(ApStartupError::NoReliableInvariantTsc) => serial::write(
                b"SMP: no reliable invariant-TSC frequency; AP startup remains disabled\r\n",
            ),
            Err(
                ApStartupError::TimingOverflow
                | ApStartupError::InvalidTrampolineVector
                | ApStartupError::InvalidApicDestination,
            ) => serial::write(
                b"SMP: invalid AP startup timing/vector; startup remains disabled\r\n",
            ),
        }
    } else if ap_trampoline_ready && ap_states_ready {
        serial::write(
            b"SMP: AP trampoline and boot path prepared; startup awaits final QEMU validation\r\n",
        );
    }
    Ok((source_root, root))
}

fn start_application_processors(trampoline_address: u64) -> Result<usize, ApStartupError> {
    let frequency_hz =
        arch::invariant_tsc_frequency_hz().ok_or(ApStartupError::NoReliableInvariantTsc)?;
    let init_delay = arch::tsc_ticks_for_microseconds(frequency_hz, 10_000)
        .ok_or(ApStartupError::TimingOverflow)?;
    let sipi_delay = arch::tsc_ticks_for_microseconds(frequency_hz, 200)
        .ok_or(ApStartupError::TimingOverflow)?;
    let startup_timeout = arch::tsc_ticks_for_microseconds(frequency_hz, 100_000)
        .ok_or(ApStartupError::TimingOverflow)?;
    let vector = u8::try_from(trampoline_address >> 12)
        .map_err(|_| ApStartupError::InvalidTrampolineVector)?;
    if vector == 0 {
        return Err(ApStartupError::InvalidTrampolineVector);
    }

    let apic_mode =
        arch::configured_local_apic_mode().ok_or(ApStartupError::InvalidApicDestination)?;
    for index in 0..smp::CPU_REGISTRY.cpu_count() {
        if smp::CPU_REGISTRY.state(index) != Some(smp::CpuState::Discovered) {
            continue;
        }
        let target = apic::IpiTarget::ApicId(
            smp::CPU_REGISTRY
                .apic_id(index)
                .ok_or(ApStartupError::InvalidApicDestination)?,
        );
        for kind in [apic::IpiKind::Init, apic::IpiKind::Startup { vector }] {
            let command = apic::IpiCommand { kind, target };
            let encoded = match apic_mode {
                apic::ApicMode::XApic => apic::encode_xapic_ipi(command).map(|_| ()),
                apic::ApicMode::X2Apic => apic::encode_x2apic_ipi(command).map(|_| ()),
                apic::ApicMode::Disabled => Err(apic::IpiEncodingError::InvalidVector),
            };
            encoded.map_err(|_| ApStartupError::InvalidApicDestination)?;
        }
    }

    let mut started = 0usize;
    for index in 0..smp::CPU_REGISTRY.cpu_count() {
        if smp::CPU_REGISTRY.state(index) != Some(smp::CpuState::Discovered) {
            continue;
        }
        let apic_id = smp::CPU_REGISTRY
            .begin_startup(index)
            .unwrap_or_else(|_| arch::stop_all_cpus());
        let stack_top = arch::application_processor_bootstrap_stack(index)
            .unwrap_or_else(|_| arch::stop_all_cpus());
        if stack_top == 0 || !stack_top.is_multiple_of(16) {
            arch::stop_all_cpus();
        }
        smp::AP_STARTUP_MAILBOX.publish(index, apic_id, stack_top);
        let target = apic::IpiTarget::ApicId(apic_id);
        // SAFETY: BSP Local APIC is configured, IF is clear, the destination
        // came from validated MADT inventory, and this is the only BSP ICR
        // sender during the serialized startup phase.
        if unsafe {
            arch::send_local_apic_ipi(apic::IpiCommand {
                kind: apic::IpiKind::Init,
                target,
            })
        }
        .is_err()
        {
            arch::stop_all_cpus();
        }
        arch::wait_for_tsc_ticks(init_delay);
        if unsafe {
            arch::send_local_apic_ipi(apic::IpiCommand {
                kind: apic::IpiKind::Startup { vector },
                target,
            })
        }
        .is_err()
        {
            arch::stop_all_cpus();
        }
        arch::wait_for_tsc_ticks(sipi_delay);
        if smp::CPU_REGISTRY.state(index) != Some(smp::CpuState::Online)
            && unsafe {
                arch::send_local_apic_ipi(apic::IpiCommand {
                    kind: apic::IpiKind::Startup { vector },
                    target,
                })
            }
            .is_err()
        {
            arch::stop_all_cpus();
        }

        let started_at = arch::read_tsc_for_startup();
        while smp::CPU_REGISTRY.state(index) != Some(smp::CpuState::Online) {
            if arch::read_tsc_for_startup().wrapping_sub(started_at) >= startup_timeout {
                // An AP may have loaded the shared root even if it failed to
                // reach Online; halt all CPUs rather than reuse that state.
                arch::stop_all_cpus();
            }
            core::hint::spin_loop();
        }
        started += 1;
    }
    Ok(started)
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

fn allocator_addresses() -> [u64; 4] {
    let start = core::ptr::addr_of!(GLOBAL_ALLOCATOR) as u64;
    let growth_start = core::ptr::addr_of!(HEAP_GROWTH) as u64;
    [
        start,
        start + core::mem::size_of::<KernelGlobalAllocator>() as u64 - 1,
        growth_start,
        growth_start + core::mem::size_of::<SpinMutex<HeapGrowthState>>() as u64 - 1,
    ]
}

fn smp_state_addresses() -> [u64; 6] {
    let registry_start = core::ptr::addr_of!(smp::CPU_REGISTRY) as u64;
    let shootdown_start = core::ptr::addr_of!(smp::TLB_SHOOTDOWN) as u64;
    [
        registry_start,
        registry_start + core::mem::size_of::<smp::CpuRegistry>() as u64 - 1,
        shootdown_start,
        shootdown_start + core::mem::size_of::<smp::TlbShootdown>() as u64 - 1,
        core::ptr::addr_of!(smp::AP_STARTUP_MAILBOX) as u64,
        core::ptr::addr_of!(smp::AP_STARTUP_MAILBOX) as u64
            + core::mem::size_of::<smp::ApStartupMailbox>() as u64
            - 1,
    ]
}
