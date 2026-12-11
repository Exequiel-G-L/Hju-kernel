//! Bootstrap page-table arena and safe-copy preparation for the active UEFI root.
use core::{
    arch::{asm, x86_64::__cpuid},
    ptr::NonNull,
    sync::atomic::{AtomicU64, Ordering},
};
use egl_format::BootInfo;
use egl_kernel::paging::{
    MapError, Mapper, PAGE_SIZE, PageIndices, PageTable, TableMemory, Translation,
};
use egl_kernel::{
    memory,
    paging::PageFlags,
    smp::{self, OnlineCpu, TlbShootdownGuard},
    sync::SpinMutex,
};

const BOOTSTRAP_TABLE_COUNT: usize = 64;
const MAX_DYNAMIC_TABLE_FRAMES: usize = 512;
const PML4_SLOT_SIZE: u64 = 1 << 39;
const EMPTY_ONLINE_CPU: OnlineCpu = OnlineCpu {
    index: usize::MAX,
    apic_id: u32::MAX,
};

// The pool is inside the loaded kernel image, so the active UEFI mappings
// already cover it. These frames remain reserved as LOADER_CODE after handoff.
static mut BOOTSTRAP_TABLES: [PageTable; BOOTSTRAP_TABLE_COUNT] =
    [PageTable::zeroed(); BOOTSTRAP_TABLE_COUNT];
static ACTIVE_MAPPER: SpinMutex<Option<Mapper<EarlyTableMemory>>> = SpinMutex::new(None);
static ACTIVE_DIRECT_MAP_BASE: AtomicU64 = AtomicU64::new(0);

fn acquire_tlb_guard() -> Result<TlbShootdownGuard<'static>, MapError> {
    let guard = smp::TLB_SHOOTDOWN
        .lock_mutation()
        .map_err(|_| MapError::SmpShootdownBusy)?;
    if smp::TLB_SHOOTDOWN.is_poisoned() {
        return Err(MapError::SmpShootdownPoisoned);
    }
    Ok(guard)
}

fn prepare_online_targets(
    output: &mut [OnlineCpu; smp::MAX_CPUS],
) -> Result<(usize, Option<usize>), MapError> {
    let online_count = smp::CPU_REGISTRY.online_count();
    if online_count <= 1 {
        return Ok((0, None));
    }

    let current_apic_id =
        crate::arch::current_local_apic_id().map_err(|_| MapError::SmpShootdownBusy)?;
    let self_index = smp::CPU_REGISTRY
        .index_for_apic_id(current_apic_id)
        .ok_or(MapError::SmpShootdownBusy)?;
    let snapshot_count = smp::CPU_REGISTRY
        .online_snapshot(output)
        .map_err(|_| MapError::SmpShootdownBusy)?;
    if snapshot_count != online_count {
        return Err(MapError::SmpShootdownBusy);
    }

    let mut target_count = 0;
    let mut found_self = false;
    for read_index in 0..snapshot_count {
        let cpu = output[read_index];
        if cpu.index == self_index {
            if cpu.apic_id != current_apic_id {
                return Err(MapError::SmpShootdownBusy);
            }
            found_self = true;
        } else {
            output[target_count] = cpu;
            target_count += 1;
        }
    }
    if !found_self || target_count + 1 != snapshot_count {
        return Err(MapError::SmpShootdownBusy);
    }
    Ok((target_count, Some(self_index)))
}

fn synchronize_tlb_page(
    guard: &TlbShootdownGuard<'_>,
    targets: &[OnlineCpu],
    self_index: Option<usize>,
    virtual_address: u64,
) {
    if targets.is_empty() {
        // SAFETY: the active mapper validated this canonical address.
        unsafe { egl_kernel::paging::invalidate_page(virtual_address) }
            .unwrap_or_else(|_| crate::arch::stop_all_cpus());
        return;
    }

    let Some(self_index) = self_index else {
        crate::arch::stop_all_cpus();
    };
    let result = smp::TLB_SHOOTDOWN.invalidate_page_locked(
        guard,
        self_index,
        targets,
        virtual_address,
        |apic_id| {
            // SAFETY: every target is online in the validated MADT inventory,
            // its per-CPU IDT is ready, and the shootdown guard serializes ICR use.
            unsafe {
                crate::arch::send_local_apic_ipi(egl_kernel::apic::IpiCommand {
                    kind: egl_kernel::apic::IpiKind::Fixed {
                        vector: smp::TLB_SHOOTDOWN_VECTOR,
                    },
                    target: egl_kernel::apic::IpiTarget::ApicId(apic_id),
                })
            }
            .is_ok()
        },
        |address| {
            // SAFETY: the coordinator validated this canonical address.
            unsafe { egl_kernel::paging::invalidate_page(address) }
                .unwrap_or_else(|_| crate::arch::stop_all_cpus());
        },
    );
    if result.is_err() {
        crate::arch::stop_all_cpus();
    }
}

pub struct PreparedRoot {
    mapper: Mapper<EarlyTableMemory>,
    pub source_root: u64,
    pub physical_bits: u8,
    direct_map_base: Option<u64>,
    heap_window_base: Option<u64>,
}

impl PreparedRoot {
    /// Physical root frame that will be installed when this prepared root is
    /// activated. AP trampoline code requires this to fit in its 32-bit stage.
    pub fn root_frame(&self) -> u64 {
        self.mapper.root_frame()
    }

    /// Check that one page is writable and identity-mapped while the current
    /// firmware root is still active, so early boot code may initialize it.
    pub fn validate_writable_identity_page(&mut self, address: u64) -> Result<(), MapError> {
        if !address.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::MisalignedAddress);
        }
        let translation = self.mapper.translate(address)?;
        if translation.physical_address != address {
            return Err(MapError::NonIdentityMapping);
        }
        if !translation.flags.contains(PageFlags::KERNEL_READ_WRITE) {
            return Err(MapError::InvalidFlags);
        }
        Ok(())
    }

    /// Reserve one empty upper-half PML4 slot for future heap mappings.
    /// Call after constructing the physical direct map so this slot cannot
    /// overlap a ConventionalMemory alias.
    pub fn reserve_heap_window(&mut self) -> Result<u64, MapError> {
        if self.heap_window_base.is_some() {
            return Err(MapError::AlreadyMapped);
        }
        let slot = self
            .mapper
            .find_empty_kernel_pml4_run(1)?
            .ok_or(MapError::NoVirtualAddressSpace)?;
        let base = kernel_window_base(slot);
        PageIndices::from_virtual(base).map_err(|_| MapError::NoVirtualAddressSpace)?;
        self.heap_window_base = Some(base);
        Ok(base)
    }

    /// Map every UEFI ConventionalMemory range into an unused upper-half
    /// virtual window at `base + physical_address`. Existing aliases are
    /// checked against UEFI cache attributes before any direct-map leaf is
    /// created. A failed attempt never publishes a usable direct-map base.
    pub fn map_conventional_direct_map(
        &mut self,
        info: &BootInfo,
        pat_msr: u64,
    ) -> Result<u64, MapError> {
        if self.direct_map_base.is_some() {
            return Err(MapError::AlreadyMapped);
        }
        let summary = memory::summarize(info).map_err(map_memory_error)?;
        let highest_physical_end = summary
            .frame_count
            .checked_mul(PAGE_SIZE)
            .ok_or(MapError::InvalidMemoryMap)?;
        if highest_physical_end == 0 {
            return Err(MapError::InvalidMemoryMap);
        }
        // Four-level x86_64 paging has 128 TiB of canonical upper-half space.
        if highest_physical_end > (1 << 47) {
            return Err(MapError::NoVirtualAddressSpace);
        }
        let slot_count = usize::try_from(highest_physical_end.div_ceil(PML4_SLOT_SIZE))
            .map_err(|_| MapError::NoVirtualAddressSpace)?;
        let first_slot = self
            .mapper
            .find_empty_kernel_pml4_run(slot_count)?
            .ok_or(MapError::NoVirtualAddressSpace)?;
        let base = kernel_window_base(first_slot);
        let last_virtual = base
            .checked_add(highest_physical_end - 1)
            .ok_or(MapError::NoVirtualAddressSpace)?;
        PageIndices::from_virtual(last_virtual).map_err(|_| MapError::NoVirtualAddressSpace)?;

        let mut validation_error = None;
        memory::for_each_conventional_range(info, |range| {
            if validation_error.is_some() {
                return Ok(());
            }
            let size = range
                .end
                .checked_sub(range.start)
                .ok_or(memory::MapError::InvalidAddress)?;
            let result = memory::pat_index_for_uefi_attributes(range.attributes, pat_msr)
                .map_err(map_memory_error)
                .and_then(|pat_index| {
                    self.mapper.validate_physical_range_pat_type(
                        range.start,
                        size,
                        pat_index,
                        pat_msr,
                    )
                });
            if let Err(error) = result {
                validation_error = Some(error);
            }
            Ok(())
        })
        .map_err(map_memory_error)?;
        if let Some(error) = validation_error {
            return Err(error);
        }

        let flags = if self.mapper.nx_enabled() {
            PageFlags::KERNEL_READ_WRITE_NO_EXECUTE
        } else {
            PageFlags::KERNEL_READ_WRITE
        };
        let supports_1g_pages = self.mapper.supports_1g_pages();
        let mut mapping_error = None;
        memory::for_each_conventional_range(info, |range| {
            if mapping_error.is_some() {
                return Ok(());
            }
            let pat_index = match memory::pat_index_for_uefi_attributes(range.attributes, pat_msr) {
                Ok(index) => index,
                Err(error) => return Err(error),
            };
            let mut physical = range.start;
            while physical < range.end {
                let remaining = range.end - physical;
                let (leaf_size, result) = if supports_1g_pages
                    && physical.is_multiple_of(1 << 30)
                    && remaining >= 1 << 30
                {
                    (
                        1 << 30,
                        self.mapper.map_1g_with_pat_index(
                            base + physical,
                            physical,
                            flags,
                            pat_index,
                        ),
                    )
                } else if physical.is_multiple_of(1 << 21) && remaining >= 1 << 21 {
                    (
                        1 << 21,
                        self.mapper.map_2m_with_pat_index(
                            base + physical,
                            physical,
                            flags,
                            pat_index,
                        ),
                    )
                } else {
                    (
                        PAGE_SIZE,
                        self.mapper.map_4k_with_pat_index(
                            base + physical,
                            physical,
                            flags,
                            pat_index,
                        ),
                    )
                };
                if let Err(error) = result {
                    mapping_error = Some(error);
                    break;
                }
                physical = physical
                    .checked_add(leaf_size)
                    .ok_or(memory::MapError::InvalidAddress)?;
            }
            Ok(())
        })
        .map_err(map_memory_error)?;
        if let Some(error) = mapping_error {
            return Err(error);
        }

        self.direct_map_base = Some(base);
        Ok(base)
    }

    /// Ensure an identity mapping exists for one MMIO page and use the
    /// supplied UC PAT entry with supervisor read/write, non-executable access.
    /// This must run before `activate`; the caller must provide a PAT entry
    /// whose memory type is UC. Any additional alias of the physical page is
    /// rejected by the page-table mapper.
    pub fn map_mmio_identity(
        &mut self,
        physical_address: u64,
        uncacheable_pat_index: u8,
    ) -> Result<u64, MapError> {
        if !physical_address.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::MisalignedAddress);
        }
        if uncacheable_pat_index >= 8 {
            return Err(MapError::InvalidFlags);
        }
        let cache_type_changed =
            self.mapper
                .map_mmio_4k(physical_address, physical_address, uncacheable_pat_index)?;
        if cache_type_changed {
            // SAFETY: this boot path runs on the BSP before AP startup and
            // before the new page tables are activated. Flush lines that may
            // have been cached through the firmware's previous memory type.
            unsafe { asm!("wbinvd", options(nostack)) };
        }
        Ok(physical_address)
    }

    /// Verify that every page in a byte range is mapped to the same physical
    /// address. This is used before reading firmware tables through identity
    /// pointers.
    pub fn validate_identity_range(&mut self, address: u64, size: u64) -> Result<(), MapError> {
        if size == 0 {
            return Err(MapError::InvalidRange);
        }
        let end = address.checked_add(size).ok_or(MapError::InvalidRange)?;
        PageIndices::from_virtual(address)?;
        PageIndices::from_virtual(end - 1)?;
        let mut page = address & !(PAGE_SIZE - 1);
        let last_page = (end - 1) & !(PAGE_SIZE - 1);
        loop {
            if self.mapper.translate(page)?.physical_address != page {
                return Err(MapError::NonIdentityMapping);
            }
            if page == last_page {
                break;
            }
            page = page.checked_add(PAGE_SIZE).ok_or(MapError::InvalidRange)?;
        }
        Ok(())
    }

    /// Set permissions over a half-open virtual address range before activating
    /// this private root. Huge leaves are split as needed.
    pub fn protect_range(
        &mut self,
        start: u64,
        end: u64,
        flags: PageFlags,
    ) -> Result<(), MapError> {
        if start >= end {
            return Err(MapError::InvalidRange);
        }
        PageIndices::from_virtual(start)?;
        PageIndices::from_virtual(end - 1)?;
        let first_page = start & !(PAGE_SIZE - 1);
        let last_page = (end - 1) & !(PAGE_SIZE - 1);
        let mut address = first_page;
        loop {
            self.mapper.protect_4k(address, flags)?;
            if address == last_page {
                break;
            }
            address = address
                .checked_add(PAGE_SIZE)
                .ok_or(MapError::InvalidRange)?;
        }
        Ok(())
    }

    /// Validate critical live pointers and activate the fully cloned root.
    pub fn activate(mut self, critical_addresses: &[u64]) -> Result<u64, MapError> {
        let mut active_mapper = ACTIVE_MAPPER.lock_irqsave();
        if active_mapper.is_some() {
            return Err(MapError::ActiveRootAlreadyInstalled);
        }
        let stack_pointer: u64;
        // SAFETY: reading RSP is valid at ring 0; interrupts remain disabled.
        unsafe {
            asm!("mov {}, rsp", out(reg) stack_pointer, options(nomem, nostack, preserves_flags));
        }
        self.mapper.translate(stack_pointer)?;
        for &address in critical_addresses {
            self.mapper.translate(address)?;
        }
        let pool_start = table_pool_address();
        let pool_bytes = (BOOTSTRAP_TABLE_COUNT as u64)
            .checked_mul(PAGE_SIZE)
            .ok_or(MapError::InvalidTableFrame)?;
        if !pool_start.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::InvalidTableFrame);
        }
        for offset in (0..pool_bytes).step_by(PAGE_SIZE as usize) {
            let address = pool_start
                .checked_add(offset)
                .ok_or(MapError::InvalidTableFrame)?;
            let physical = self.mapper.translate(address)?.physical_address;
            if physical != address {
                return Err(MapError::InvalidTableFrame);
            }
        }
        let root = self.mapper.root_frame();
        let direct_map_base = self.direct_map_base;
        // SAFETY: the root is a complete clone of the live four-level tree;
        // all critical current addresses were confirmed mapped above.
        unsafe {
            egl_kernel::paging::activate_root(root, self.physical_bits)?;
        }
        if let Some(base) = direct_map_base {
            self.mapper.table_memory_mut().enable_dynamic_frames(base);
        }
        ACTIVE_DIRECT_MAP_BASE.store(direct_map_base.unwrap_or(0), Ordering::Release);
        *active_mapper = Some(self.mapper);
        Ok(root)
    }
}

/// Map a page in the active kernel root and synchronize its TLB entry on every
/// online CPU. Do not call this from hard-interrupt context.
pub fn map_4k(
    virtual_address: u64,
    physical_address: u64,
    flags: PageFlags,
) -> Result<(), MapError> {
    map_4k_with_pat_index(virtual_address, physical_address, flags, 0)
}

/// Map one 4 KiB page with the selected PAT entry and synchronize all online
/// CPUs before returning.
/// The caller is responsible for selecting the memory type appropriate for
/// the physical region.
pub fn map_4k_with_pat_index(
    virtual_address: u64,
    physical_address: u64,
    flags: PageFlags,
    pat_index: u8,
) -> Result<(), MapError> {
    let tlb_guard = acquire_tlb_guard()?;
    let mut online = [EMPTY_ONLINE_CPU; smp::MAX_CPUS];
    let (target_count, self_index) = prepare_online_targets(&mut online)?;
    let mut active = ACTIVE_MAPPER.lock_irqsave();
    let mapper = active.as_mut().ok_or(MapError::NoActiveRoot)?;
    mapper.map_4k_with_pat_index(virtual_address, physical_address, flags, pat_index)?;
    synchronize_tlb_page(
        &tlb_guard,
        &online[..target_count],
        self_index,
        virtual_address,
    );
    Ok(())
}

/// Map one 2 MiB page in the active root and synchronize all online CPUs.
pub fn map_2m(
    virtual_address: u64,
    physical_address: u64,
    flags: PageFlags,
) -> Result<(), MapError> {
    map_2m_with_pat_index(virtual_address, physical_address, flags, 0)
}

/// Map one 2 MiB page with the selected PAT entry and synchronize all online
/// CPUs.
/// The caller is responsible for selecting the memory type appropriate for
/// the physical region.
pub fn map_2m_with_pat_index(
    virtual_address: u64,
    physical_address: u64,
    flags: PageFlags,
    pat_index: u8,
) -> Result<(), MapError> {
    let tlb_guard = acquire_tlb_guard()?;
    let mut online = [EMPTY_ONLINE_CPU; smp::MAX_CPUS];
    let (target_count, self_index) = prepare_online_targets(&mut online)?;
    let mut active = ACTIVE_MAPPER.lock_irqsave();
    let mapper = active.as_mut().ok_or(MapError::NoActiveRoot)?;
    mapper.map_2m_with_pat_index(virtual_address, physical_address, flags, pat_index)?;
    synchronize_tlb_page(
        &tlb_guard,
        &online[..target_count],
        self_index,
        virtual_address,
    );
    Ok(())
}

/// Map one 1 GiB page in the active kernel root. This returns
/// `Unsupported1GiBPage` unless the boot CPU advertises PDPE1GB.
/// Every online CPU using the shared kernel root receives a TLB shootdown.
pub fn map_1g(
    virtual_address: u64,
    physical_address: u64,
    flags: PageFlags,
) -> Result<(), MapError> {
    map_1g_with_pat_index(virtual_address, physical_address, flags, 0)
}

/// Map one 1 GiB page with an explicit PAT entry and synchronize all online
/// CPUs.
/// PDPE1GB must be supported; the caller is responsible for choosing the
/// appropriate memory type.
pub fn map_1g_with_pat_index(
    virtual_address: u64,
    physical_address: u64,
    flags: PageFlags,
    pat_index: u8,
) -> Result<(), MapError> {
    let tlb_guard = acquire_tlb_guard()?;
    let mut online = [EMPTY_ONLINE_CPU; smp::MAX_CPUS];
    let (target_count, self_index) = prepare_online_targets(&mut online)?;
    let mut active = ACTIVE_MAPPER.lock_irqsave();
    let mapper = active.as_mut().ok_or(MapError::NoActiveRoot)?;
    mapper.map_1g_with_pat_index(virtual_address, physical_address, flags, pat_index)?;
    synchronize_tlb_page(
        &tlb_guard,
        &online[..target_count],
        self_index,
        virtual_address,
    );
    Ok(())
}

/// Remove a page from the active kernel root and invalidate its TLB entry on
/// every online CPU before returning the physical frame. The caller decides
/// when the frame can be reused.
pub fn unmap_4k(virtual_address: u64) -> Result<u64, MapError> {
    let tlb_guard = acquire_tlb_guard()?;
    let mut online = [EMPTY_ONLINE_CPU; smp::MAX_CPUS];
    let (target_count, self_index) = prepare_online_targets(&mut online)?;
    let mut active = ACTIVE_MAPPER.lock_irqsave();
    let mapper = active.as_mut().ok_or(MapError::NoActiveRoot)?;
    let frame = mapper.unmap_4k(virtual_address)?;
    synchronize_tlb_page(
        &tlb_guard,
        &online[..target_count],
        self_index,
        virtual_address,
    );
    Ok(frame)
}

/// Remove one 2 MiB mapping and wait for every online CPU using the shared root
/// to invalidate it before returning its physical frame.
pub fn unmap_2m(virtual_address: u64) -> Result<u64, MapError> {
    let tlb_guard = acquire_tlb_guard()?;
    let mut online = [EMPTY_ONLINE_CPU; smp::MAX_CPUS];
    let (target_count, self_index) = prepare_online_targets(&mut online)?;
    let mut active = ACTIVE_MAPPER.lock_irqsave();
    let mapper = active.as_mut().ok_or(MapError::NoActiveRoot)?;
    let frame = mapper.unmap_2m(virtual_address)?;
    synchronize_tlb_page(
        &tlb_guard,
        &online[..target_count],
        self_index,
        virtual_address,
    );
    Ok(frame)
}

/// Remove one 1 GiB mapping and wait for every online CPU using the shared root
/// to invalidate it before returning its physical frame.
pub fn unmap_1g(virtual_address: u64) -> Result<u64, MapError> {
    let tlb_guard = acquire_tlb_guard()?;
    let mut online = [EMPTY_ONLINE_CPU; smp::MAX_CPUS];
    let (target_count, self_index) = prepare_online_targets(&mut online)?;
    let mut active = ACTIVE_MAPPER.lock_irqsave();
    let mapper = active.as_mut().ok_or(MapError::NoActiveRoot)?;
    let frame = mapper.unmap_1g(virtual_address)?;
    synchronize_tlb_page(
        &tlb_guard,
        &online[..target_count],
        self_index,
        virtual_address,
    );
    Ok(frame)
}

pub fn translate(virtual_address: u64) -> Result<u64, MapError> {
    let _tlb_guard = acquire_tlb_guard()?;
    ACTIVE_MAPPER
        .lock_irqsave()
        .as_mut()
        .ok_or(MapError::NoActiveRoot)?
        .translate(virtual_address)
        .map(|translation| translation.physical_address)
}

struct EarlyTableMemory {
    next: usize,
    dynamic_frames: [u64; MAX_DYNAMIC_TABLE_FRAMES],
    dynamic_count: usize,
    direct_map_base: Option<u64>,
}

impl EarlyTableMemory {
    fn new() -> Self {
        Self {
            next: 0,
            dynamic_frames: [0; MAX_DYNAMIC_TABLE_FRAMES],
            dynamic_count: 0,
            direct_map_base: None,
        }
    }

    fn enable_dynamic_frames(&mut self, base: u64) {
        self.direct_map_base = Some(base);
    }
}

unsafe impl TableMemory for EarlyTableMemory {
    fn allocate_table_frame(&mut self) -> Option<u64> {
        if self.next < BOOTSTRAP_TABLE_COUNT {
            let pool = core::ptr::addr_of_mut!(BOOTSTRAP_TABLES).cast::<PageTable>();
            // SAFETY: the index is bounded by the static pool length.
            let frame = unsafe { pool.add(self.next) } as u64;
            self.next += 1;
            return Some(frame);
        }

        let base = self.direct_map_base?;
        if self.dynamic_count == MAX_DYNAMIC_TABLE_FRAMES {
            return None;
        }
        let frame = memory::allocate_frame().ok()??;
        let virtual_address = base.checked_add(frame);
        if !frame.is_multiple_of(PAGE_SIZE)
            || virtual_address.is_none_or(|address| PageIndices::from_virtual(address).is_err())
        {
            let _ = memory::free_frame(frame);
            return None;
        }
        self.dynamic_frames[self.dynamic_count] = frame;
        self.dynamic_count += 1;
        Some(frame)
    }

    unsafe fn table_ptr(&mut self, frame: u64) -> Option<NonNull<PageTable>> {
        if !frame.is_multiple_of(PAGE_SIZE) {
            return None;
        }
        let pool = core::ptr::addr_of_mut!(BOOTSTRAP_TABLES).cast::<PageTable>();
        let start = pool as u64;
        let end = start.checked_add((BOOTSTRAP_TABLE_COUNT as u64) * PAGE_SIZE)?;
        let pointer = if (start..end).contains(&frame) {
            // SAFETY: range check proves this indexes one of the reserved pool frames.
            unsafe { pool.add(((frame - start) / PAGE_SIZE) as usize) }
        } else if self.dynamic_frames[..self.dynamic_count].contains(&frame) {
            let virtual_address = self.direct_map_base?.checked_add(frame)?;
            PageIndices::from_virtual(virtual_address).ok()?;
            virtual_address as *mut PageTable
        } else {
            // SAFETY: only the current UEFI root is accessed externally in this
            // phase; x86_64 UEFI exposes its page-table frame in the active map.
            frame as *mut PageTable
        };
        NonNull::new(pointer)
    }
}

/// Clone the current PML4 into kernel-owned static storage without changing CR3.
/// The cloned root keeps every firmware mapping intact by sharing lower levels.
pub fn prepare_current_root(nx_enabled: bool) -> Result<PreparedRoot, MapError> {
    let cr4: u64;
    // SAFETY: CR4 is readable from the ring-0 kernel.
    unsafe {
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    if cr4 & (1 << 12) != 0 {
        return Err(MapError::UnsupportedPagingMode);
    }
    let physical_bits = physical_address_bits()?;
    let cr3: u64;
    // SAFETY: CR3 is readable by the ring-0 kernel and contains the active PML4.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    let physical_mask = ((1u64 << physical_bits) - 1) & !(PAGE_SIZE - 1);
    let source_root = cr3 & physical_mask;
    // SAFETY: UEFI's active tables are mapped in the current address space and
    // the arena is disjoint kernel-image storage that remains mapped as well.
    let mapper = unsafe {
        Mapper::clone_root_from(
            source_root,
            physical_bits,
            nx_enabled,
            EarlyTableMemory::new(),
        )?
    };
    Ok(PreparedRoot {
        mapper,
        source_root,
        physical_bits,
        direct_map_base: None,
        heap_window_base: None,
    })
}

fn kernel_window_base(slot: usize) -> u64 {
    0xffff_0000_0000_0000 | ((slot as u64) << 39)
}

fn map_memory_error(error: memory::MapError) -> MapError {
    match error {
        memory::MapError::UnsupportedCacheType => MapError::UnsupportedCacheType,
        _ => MapError::InvalidMemoryMap,
    }
}

pub fn physical_address_bits() -> Result<u8, MapError> {
    let max_extended = __cpuid(0x8000_0000).eax;
    let physical_bits = if max_extended >= 0x8000_0008 {
        (__cpuid(0x8000_0008).eax & 0xff) as u8
    } else {
        36
    };
    if !(36..=52).contains(&physical_bits) {
        return Err(MapError::InvalidPhysicalWidth);
    }
    Ok(physical_bits)
}

/// Return a PAT index that selects uncached memory on this CPU.
pub fn uncacheable_pat_index() -> Result<u8, MapError> {
    egl_kernel::paging::find_uncacheable_pat_index(pat_msr()?).ok_or(MapError::UnsupportedCacheType)
}

/// Return a PAT index that selects write-back memory on this CPU.
pub fn write_back_pat_index() -> Result<u8, MapError> {
    egl_kernel::paging::find_write_back_pat_index(pat_msr()?).ok_or(MapError::UnsupportedCacheType)
}

fn pat_msr() -> Result<u64, MapError> {
    const CPUID_PAT: u32 = 1 << 16;
    const IA32_PAT_MSR: u32 = 0x277;
    if __cpuid(1).edx & CPUID_PAT == 0 {
        return Err(MapError::UnsupportedCacheType);
    }
    let low: u32;
    let high: u32;
    // SAFETY: CPUID advertises PAT and IA32_PAT is read without modifying it.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") IA32_PAT_MSR,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack)
        );
    }
    Ok((u64::from(high) << 32) | u64::from(low))
}

/// Read the current IA32_PAT layout without changing it.
pub fn cache_pat_msr() -> Result<u64, MapError> {
    pat_msr()
}

/// Translate a physical address through the installed direct map.
pub fn physical_to_virtual(physical_address: u64) -> Result<u64, MapError> {
    translate_direct_map(physical_address).map(|(virtual_address, _)| virtual_address)
}

/// Return the PAT index used by the direct-map alias for this physical frame.
pub fn physical_cache_pat_index(physical_address: u64) -> Result<u8, MapError> {
    translate_direct_map(physical_address).map(|(_, translation)| translation.pat_index)
}

/// Return one PAT index only when every page in a physical range has the same
/// direct-map cache policy.
pub fn physical_range_cache_pat_index(physical_start: u64, size: u64) -> Result<u8, MapError> {
    if size == 0 || !physical_start.is_multiple_of(PAGE_SIZE) || !size.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::InvalidRange);
    }
    let physical_end = physical_start
        .checked_add(size)
        .ok_or(MapError::InvalidRange)?;
    let base = ACTIVE_DIRECT_MAP_BASE.load(Ordering::Acquire);
    if base == 0 {
        return Err(MapError::NoDirectMap);
    }
    let _tlb_guard = acquire_tlb_guard()?;
    let mut active = ACTIVE_MAPPER.lock_irqsave();
    let mapper = active.as_mut().ok_or(MapError::NoActiveRoot)?;
    let mut physical = physical_start;
    let mut selected_index = None;
    while physical < physical_end {
        let virtual_address = base
            .checked_add(physical)
            .ok_or(MapError::PhysicalAddressOutOfRange)?;
        let translation = mapper.translate(virtual_address)?;
        if translation.physical_address != physical {
            return Err(MapError::NotMapped);
        }
        if selected_index.is_some_and(|index| index != translation.pat_index) {
            return Err(MapError::CacheTypeConflict);
        }
        selected_index = Some(translation.pat_index);
        physical = physical
            .checked_add(PAGE_SIZE)
            .ok_or(MapError::InvalidRange)?;
    }
    selected_index.ok_or(MapError::InvalidRange)
}

fn translate_direct_map(physical_address: u64) -> Result<(u64, Translation), MapError> {
    let base = ACTIVE_DIRECT_MAP_BASE.load(Ordering::Acquire);
    if base == 0 {
        return Err(MapError::NoDirectMap);
    }
    let virtual_address = base
        .checked_add(physical_address)
        .ok_or(MapError::PhysicalAddressOutOfRange)?;
    let _tlb_guard = acquire_tlb_guard()?;
    let translation = ACTIVE_MAPPER
        .lock_irqsave()
        .as_mut()
        .ok_or(MapError::NoActiveRoot)?
        .translate(virtual_address)?;
    if translation.physical_address != physical_address {
        return Err(MapError::NotMapped);
    }
    Ok((virtual_address, translation))
}

pub fn table_pool_address() -> u64 {
    core::ptr::addr_of!(BOOTSTRAP_TABLES) as u64
}

pub fn active_mapper_addresses() -> [u64; 4] {
    let start = core::ptr::addr_of!(ACTIVE_MAPPER) as u64;
    let direct_map_start = core::ptr::addr_of!(ACTIVE_DIRECT_MAP_BASE) as u64;
    [
        start,
        start + core::mem::size_of::<SpinMutex<Option<Mapper<EarlyTableMemory>>>>() as u64 - 1,
        direct_map_start,
        direct_map_start + core::mem::size_of::<AtomicU64>() as u64 - 1,
    ]
}
