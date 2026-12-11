//! Four-level x86_64 page-table primitives.
//!
//! The mapper is deliberately parameterized by physical table access. It can
//! be tested against simulated memory and cannot silently assume that a
//! physical frame is already identity-mapped. Activating CR3 remains a separate
//! operation until the boot handoff can preserve every live mapping.

use core::{
    ptr::{self, NonNull},
    sync::atomic::{Ordering, compiler_fence},
};

pub const PAGE_SIZE: u64 = 4096;
pub const HUGE_2M_PAGE_SIZE: u64 = 1 << 21;
pub const HUGE_1G_PAGE_SIZE: u64 = 1 << 30;
const ENTRY_COUNT: usize = 512;
const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const WRITE_THROUGH: u64 = 1 << 3;
const CACHE_DISABLE: u64 = 1 << 4;
const HUGE_PAGE: u64 = 1 << 7;
const PAT_LARGE_PAGE: u64 = 1 << 12;
const GLOBAL: u64 = 1 << 8;
const NO_EXECUTE: u64 = 1 << 63;
const ACCESSED: u64 = 1 << 5;
const DIRTY: u64 = 1 << 6;
const SOFTWARE_FLAGS: u64 = 0x7 << 9;
const LEAF_FLAGS: u64 =
    PRESENT | WRITABLE | USER | WRITE_THROUGH | CACHE_DISABLE | GLOBAL | NO_EXECUTE;
const SMALL_LEAF_FLAGS: u64 = PRESENT
    | WRITABLE
    | USER
    | WRITE_THROUGH
    | CACHE_DISABLE
    | ACCESSED
    | DIRTY
    | GLOBAL
    | SOFTWARE_FLAGS
    | NO_EXECUTE;
const PERMISSION_FLAGS: u64 = WRITABLE | USER | NO_EXECUTE;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct PageTable {
    entries: [u64; ENTRY_COUNT],
}

impl PageTable {
    pub const fn zeroed() -> Self {
        Self {
            entries: [0; ENTRY_COUNT],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageFlags(u64);

impl PageFlags {
    pub const KERNEL_READ_ONLY: Self = Self(0);
    pub const KERNEL_READ_WRITE: Self = Self(WRITABLE);
    pub const KERNEL_READ_ONLY_NO_EXECUTE: Self = Self(NO_EXECUTE);
    pub const KERNEL_READ_WRITE_NO_EXECUTE: Self = Self(WRITABLE | NO_EXECUTE);
    pub const USER_READ_ONLY: Self = Self(USER);
    pub const USER_READ_WRITE: Self = Self(USER | WRITABLE);
    pub const WRITE_THROUGH: Self = Self(WRITE_THROUGH);
    pub const CACHE_DISABLE: Self = Self(CACHE_DISABLE);
    pub const GLOBAL: Self = Self(GLOBAL);
    pub const NO_EXECUTE: Self = Self(NO_EXECUTE);

    pub const fn contains(self, flag: Self) -> bool {
        self.0 & flag.0 == flag.0
    }
}

/// Find a PAT entry whose memory type is architectural UC (type value zero).
pub fn find_uncacheable_pat_index(pat_msr: u64) -> Option<u8> {
    (0..8).find_map(|index| {
        let memory_type = (pat_msr >> (index * 8)) & 0xff;
        (memory_type == 0).then_some(index as u8)
    })
}

/// Find a PAT entry whose memory type is architectural write-back (type 6).
pub fn find_write_back_pat_index(pat_msr: u64) -> Option<u8> {
    find_pat_index_for_memory_type(pat_msr, 6)
}

/// Find a PAT entry by its architectural memory type encoding.
pub fn find_pat_index_for_memory_type(pat_msr: u64, memory_type: u8) -> Option<u8> {
    if !matches!(memory_type, 0 | 1 | 4 | 5 | 6 | 7) {
        return None;
    }
    (0..8).find_map(|index| {
        let entry_type = (pat_msr >> (index * 8)) & 0xff;
        (entry_type == u64::from(memory_type)).then_some(index as u8)
    })
}

impl core::ops::BitOr for PageFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageIndices {
    pub pml4: usize,
    pub pdpt: usize,
    pub pd: usize,
    pub pt: usize,
    pub offset: usize,
}

impl PageIndices {
    pub fn from_virtual(address: u64) -> Result<Self, MapError> {
        if !is_canonical_48(address) {
            return Err(MapError::NonCanonicalAddress);
        }
        Ok(Self {
            pml4: ((address >> 39) & 0x1ff) as usize,
            pdpt: ((address >> 30) & 0x1ff) as usize,
            pd: ((address >> 21) & 0x1ff) as usize,
            pt: ((address >> 12) & 0x1ff) as usize,
            offset: (address & 0xfff) as usize,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError {
    InvalidRoot,
    InvalidPhysicalWidth,
    UnsupportedPagingMode,
    NonCanonicalAddress,
    MisalignedAddress,
    PhysicalAddressOutOfRange,
    InvalidFlags,
    InvalidRange,
    NoTableFrames,
    NoActiveRoot,
    ActiveRootAlreadyInstalled,
    NoDirectMap,
    NoVirtualAddressSpace,
    InvalidTableFrame,
    NonIdentityMapping,
    MalformedTableEntry,
    HugePageConflict,
    AlreadyMapped,
    NotMapped,
    PermissionConflict,
    UnsupportedNx,
    Unsupported1GiBPage,
    RecursiveMapping,
    UserAddressOutOfRange,
    UnsupportedCacheType,
    CacheTypeConflict,
    InvalidMemoryMap,
    AliasedPhysicalAddress,
    SmpShootdownBusy,
    SmpShootdownPoisoned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Translation {
    pub physical_address: u64,
    pub flags: PageFlags,
    pub page_size: u64,
    /// PAT entry index selected by the leaf page-table entry.
    pub pat_index: u8,
}

/// Supplies page-table frames and stable pointers for reading or editing them.
///
/// # Safety
/// `table_ptr` must return a valid, 4 KiB aligned pointer to the requested
/// physical page-table frame. Frames returned by `allocate_table_frame` must
/// be unique, writable, and not overlap live tables or kernel objects. Access
/// to pre-existing tables may alias the active root; the caller must ensure
/// that edits cannot race hardware page walks or other CPUs.
pub unsafe trait TableMemory {
    fn allocate_table_frame(&mut self) -> Option<u64>;

    /// # Safety
    /// The frame must be allocated to the caller and remain exclusively writable.
    unsafe fn table_ptr(&mut self, frame: u64) -> Option<NonNull<PageTable>>;
}

pub struct Mapper<M> {
    root: u64,
    physical_bits: u8,
    nx_enabled: bool,
    one_gib_pages: bool,
    recursive_slots: [u64; 8],
    memory: M,
}

#[derive(Clone, Copy)]
enum HugeSplitMode {
    ReplaceTarget(usize),
    PreserveTarget,
}

#[derive(Clone, Copy)]
struct CloneContext {
    source_root: u64,
    destination_root: u64,
    address_mask: u64,
    nx_enabled: bool,
}

#[derive(Clone, Copy)]
struct MappingAlias {
    virtual_address: u64,
    pat_index: u8,
}

impl<M: TableMemory> Mapper<M> {
    /// # Safety
    /// `root` must be a live, zeroed 4 KiB page table owned by `memory`.
    pub unsafe fn new(
        root: u64,
        physical_bits: u8,
        nx_enabled: bool,
        mut memory: M,
    ) -> Result<Self, MapError> {
        if !root.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::InvalidRoot);
        }
        if !(36..=52).contains(&physical_bits) {
            return Err(MapError::InvalidPhysicalWidth);
        }
        let address_mask = ((1u64 << physical_bits) - 1) & !(PAGE_SIZE - 1);
        if root & !address_mask != 0 {
            return Err(MapError::PhysicalAddressOutOfRange);
        }
        let recursive_slots = find_recursive_slots(&mut memory, root, address_mask, nx_enabled)?;
        let one_gib_pages = cpu_supports_1g_pages();
        Ok(Self {
            root,
            physical_bits,
            nx_enabled,
            one_gib_pages,
            recursive_slots,
            memory,
        })
    }

    pub const fn root_frame(&self) -> u64 {
        self.root
    }

    pub const fn nx_enabled(&self) -> bool {
        self.nx_enabled
    }

    pub const fn supports_1g_pages(&self) -> bool {
        self.one_gib_pages
    }

    /// Access the table-frame provider for post-activation setup. The caller
    /// must preserve the provider's `TableMemory` safety contract.
    pub fn table_memory_mut(&mut self) -> &mut M {
        &mut self.memory
    }

    /// Find a consecutive free run of upper-half PML4 slots. The returned
    /// slots contain no present or software-marked entries and exclude every
    /// recursive mapping, so they can be reserved for a direct physical map.
    pub fn find_empty_kernel_pml4_run(&mut self, count: usize) -> Result<Option<usize>, MapError> {
        if count == 0 || count > ENTRY_COUNT / 2 {
            return Err(MapError::InvalidRange);
        }
        let table = self.table_ptr(self.root)?;
        for start in ENTRY_COUNT / 2..=ENTRY_COUNT - count {
            let mut free = true;
            for index in start..start + count {
                if self.recursive_slots[index / 64] & (1u64 << (index % 64)) != 0
                    || unsafe {
                        ptr::read_volatile(ptr::addr_of!((*table.as_ptr()).entries[index]))
                    } != 0
                {
                    free = false;
                    break;
                }
            }
            if free {
                return Ok(Some(start));
            }
        }
        Ok(None)
    }

    /// Check that all existing aliases overlapping a physical range use the
    /// same PAT memory type that a new mapping would use.
    pub fn validate_physical_range_pat_type(
        &mut self,
        physical_start: u64,
        size: u64,
        pat_index: u8,
        pat_msr: u64,
    ) -> Result<(), MapError> {
        if size == 0 {
            return Err(MapError::InvalidRange);
        }
        if !physical_start.is_multiple_of(PAGE_SIZE) || !size.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::MisalignedAddress);
        }
        if pat_index >= 8 {
            return Err(MapError::InvalidFlags);
        }
        let end = physical_start
            .checked_add(size)
            .ok_or(MapError::InvalidRange)?;
        let address_mask = self.address_mask();
        if physical_start & !address_mask != 0 || end > (1u64 << self.physical_bits) {
            return Err(MapError::PhysicalAddressOutOfRange);
        }
        let expected_type = pat_memory_type(pat_msr, pat_index)?;
        let root = self.root;
        scan_physical_range_pat_type(
            &mut self.memory,
            root,
            root,
            4,
            physical_start,
            end,
            expected_type,
            pat_msr,
            address_mask,
            self.nx_enabled,
        )
    }

    /// Select one of the eight PAT entries for a mapped 4 KiB page.
    ///
    /// This can split 1 GiB and 2 MiB leaves while preserving neighboring
    /// translations. If the root is active, the caller must invalidate this
    /// address and perform the architecture-required cache maintenance before
    /// allowing any access through the changed mapping.
    pub fn set_pat_index_4k(
        &mut self,
        virtual_address: u64,
        pat_index: u8,
    ) -> Result<(), MapError> {
        if pat_index >= 8 {
            return Err(MapError::InvalidFlags);
        }
        let indices = PageIndices::from_virtual(virtual_address)?;
        self.ensure_not_recursive(indices.pml4)?;
        if virtual_address & (PAGE_SIZE - 1) != 0 {
            return Err(MapError::MisalignedAddress);
        }
        let translated = self.translate(virtual_address)?;
        let user = translated.flags.contains(PageFlags::USER_READ_ONLY);
        let writable = translated.flags.contains(PageFlags::KERNEL_READ_WRITE);
        let split_mode = HugeSplitMode::PreserveTarget;
        let pdpt = self.ensure_child(self.root, indices.pml4, 4, user, writable, split_mode)?;
        let pd = self.ensure_child(pdpt, indices.pdpt, 3, user, writable, split_mode)?;
        let pt = self.ensure_child(pd, indices.pd, 2, user, writable, split_mode)?;
        let table = self.table_ptr(pt)?;
        // SAFETY: TableMemory provides a writable page table and the index fits.
        let slot = unsafe { ptr::addr_of_mut!((*table.as_ptr()).entries[indices.pt]) };
        let entry = unsafe { ptr::read_volatile(slot) };
        if entry & PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        self.validate_entry_address(entry, self.address_mask())?;

        let pat_bits = (if pat_index & 1 != 0 { WRITE_THROUGH } else { 0 })
            | (if pat_index & 2 != 0 { CACHE_DISABLE } else { 0 })
            | (if pat_index & 4 != 0 { HUGE_PAGE } else { 0 });
        let updated = (entry & !(WRITE_THROUGH | CACHE_DISABLE | HUGE_PAGE)) | pat_bits;
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(slot, updated) };
        Ok(())
    }

    /// Clone an existing PML4 into a new frame, preserving all 512 live slots.
    /// Lower-level tables are cloned recursively, preserving the complete map
    /// while avoiding a dependency on firmware-owned page-table pages.
    ///
    /// # Safety
    /// `source_root` must be an accessible, valid four-level PML4, and
    /// `memory.table_ptr` must safely expose both it and the newly allocated frame.
    pub unsafe fn clone_root_from(
        source_root: u64,
        physical_bits: u8,
        nx_enabled: bool,
        mut memory: M,
    ) -> Result<Self, MapError> {
        if !source_root.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::InvalidRoot);
        }
        if !(36..=52).contains(&physical_bits) {
            return Err(MapError::InvalidPhysicalWidth);
        }
        let address_mask = ((1u64 << physical_bits) - 1) & !(PAGE_SIZE - 1);
        if source_root & !address_mask != 0 {
            return Err(MapError::PhysicalAddressOutOfRange);
        }
        let new_root = memory
            .allocate_table_frame()
            .ok_or(MapError::NoTableFrames)?;
        if new_root == source_root
            || !new_root.is_multiple_of(PAGE_SIZE)
            || new_root & !address_mask != 0
        {
            return Err(MapError::InvalidTableFrame);
        }
        // SAFETY: the source is the active PML4; all destination frames come
        // from the allocator and are disjoint from firmware-owned tables.
        unsafe {
            clone_table_tree(
                &mut memory,
                source_root,
                new_root,
                4,
                CloneContext {
                    source_root,
                    destination_root: new_root,
                    address_mask,
                    nx_enabled,
                },
            )?;
        }
        let recursive_slots =
            find_recursive_slots(&mut memory, new_root, address_mask, nx_enabled)?;
        compiler_fence(Ordering::Release);
        Ok(Self {
            root: new_root,
            physical_bits,
            nx_enabled,
            one_gib_pages: cpu_supports_1g_pages(),
            recursive_slots,
            memory,
        })
    }

    /// Create or repair one kernel MMIO mapping with the caller-selected PAT
    /// index. Existing translations must already map the same physical page.
    /// The selected PAT entry must describe UC memory; any additional alias of
    /// this physical frame is rejected. The result reports whether the PAT
    /// index changed, in which case cache maintenance is required before use.
    pub fn map_mmio_4k(
        &mut self,
        virtual_address: u64,
        physical_address: u64,
        uncacheable_pat_index: u8,
    ) -> Result<bool, MapError> {
        if !virtual_address.is_multiple_of(PAGE_SIZE) || !physical_address.is_multiple_of(PAGE_SIZE)
        {
            return Err(MapError::MisalignedAddress);
        }
        if uncacheable_pat_index >= 8 {
            return Err(MapError::InvalidFlags);
        }
        let alias = self.find_physical_alias(physical_address)?;
        if alias.is_some_and(|alias| alias.virtual_address != virtual_address) {
            return Err(MapError::AliasedPhysicalAddress);
        }
        let flags = if self.nx_enabled {
            PageFlags::KERNEL_READ_WRITE_NO_EXECUTE
        } else {
            PageFlags::KERNEL_READ_WRITE
        };
        match self.translate(virtual_address) {
            Ok(translation) if translation.physical_address == physical_address => {
                self.protect_4k(virtual_address, flags)?;
            }
            Ok(_) => return Err(MapError::NonIdentityMapping),
            Err(MapError::NotMapped) => {
                self.map_4k(virtual_address, physical_address, flags)?;
            }
            Err(error) => return Err(error),
        }
        self.set_pat_index_4k(virtual_address, uncacheable_pat_index)?;
        Ok(alias.is_none_or(|alias| alias.pat_index != uncacheable_pat_index))
    }

    fn find_physical_alias(
        &mut self,
        physical_address: u64,
    ) -> Result<Option<MappingAlias>, MapError> {
        if !physical_address.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::MisalignedAddress);
        }
        let mask = self.address_mask();
        if physical_address & !mask != 0 {
            return Err(MapError::PhysicalAddressOutOfRange);
        }
        let root = self.root;
        let nx_enabled = self.nx_enabled;
        let mut alias = None;
        scan_physical_aliases(
            &mut self.memory,
            root,
            root,
            4,
            [0; 4],
            physical_address,
            mask,
            nx_enabled,
            &mut alias,
        )?;
        Ok(alias)
    }

    /// Create a 4 KiB mapping. Existing mappings are never silently replaced.
    /// If the root is active, caller must invalidate the address after mapping.
    pub fn map_4k(
        &mut self,
        virtual_address: u64,
        physical_address: u64,
        flags: PageFlags,
    ) -> Result<(), MapError> {
        self.map_4k_with_pat_index(virtual_address, physical_address, flags, 0)
    }

    /// Create a 4 KiB mapping with an explicit PAT entry. The caller must
    /// provide the memory type appropriate for the physical range.
    pub fn map_4k_with_pat_index(
        &mut self,
        virtual_address: u64,
        physical_address: u64,
        flags: PageFlags,
        pat_index: u8,
    ) -> Result<(), MapError> {
        let indices = PageIndices::from_virtual(virtual_address)?;
        self.ensure_not_recursive(indices.pml4)?;
        if virtual_address & (PAGE_SIZE - 1) != 0 || physical_address & (PAGE_SIZE - 1) != 0 {
            return Err(MapError::MisalignedAddress);
        }
        if pat_index >= 8 {
            return Err(MapError::InvalidFlags);
        }
        let address_mask = self.address_mask();
        if physical_address & !address_mask != 0 {
            return Err(MapError::PhysicalAddressOutOfRange);
        }
        if flags.0 & !LEAF_FLAGS != 0 {
            return Err(MapError::InvalidFlags);
        }
        self.validate_user_address(indices.pml4, flags)?;
        if flags.contains(PageFlags::NO_EXECUTE) && !self.nx_enabled {
            return Err(MapError::UnsupportedNx);
        }
        let user = flags.contains(PageFlags::USER_READ_ONLY);
        let writable = flags.contains(PageFlags::KERNEL_READ_WRITE);
        let pml4 = self.root;
        let split_mode = HugeSplitMode::ReplaceTarget(indices.pt);
        let pdpt = self.ensure_child(pml4, indices.pml4, 4, user, writable, split_mode)?;
        let pd = self.ensure_child(pdpt, indices.pdpt, 3, user, writable, split_mode)?;
        let pt = self.ensure_child(pd, indices.pd, 2, user, writable, split_mode)?;
        let table = self.table_ptr(pt)?;
        // SAFETY: TableMemory guarantees a valid exclusive table pointer; index is 9-bit.
        let slot = unsafe { ptr::addr_of_mut!((*table.as_ptr()).entries[indices.pt]) };
        if unsafe { ptr::read_volatile(slot) } & PRESENT != 0 {
            return Err(MapError::AlreadyMapped);
        }
        let entry = physical_address | PRESENT | flags.0 | encode_pat_bits(pat_index, false);
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(slot, entry) };
        Ok(())
    }

    /// Create a 2 MiB huge-page mapping without replacing existing mappings.
    /// If the root is active, the caller must invalidate the virtual address.
    pub fn map_2m(
        &mut self,
        virtual_address: u64,
        physical_address: u64,
        flags: PageFlags,
    ) -> Result<(), MapError> {
        self.map_2m_with_pat_index(virtual_address, physical_address, flags, 0)
    }

    /// Create a 2 MiB mapping with an explicit PAT entry. The caller must
    /// provide the memory type appropriate for the physical range.
    pub fn map_2m_with_pat_index(
        &mut self,
        virtual_address: u64,
        physical_address: u64,
        flags: PageFlags,
        pat_index: u8,
    ) -> Result<(), MapError> {
        let indices = PageIndices::from_virtual(virtual_address)?;
        self.ensure_not_recursive(indices.pml4)?;
        if !virtual_address.is_multiple_of(HUGE_2M_PAGE_SIZE)
            || !physical_address.is_multiple_of(HUGE_2M_PAGE_SIZE)
        {
            return Err(MapError::MisalignedAddress);
        }
        if pat_index >= 8 {
            return Err(MapError::InvalidFlags);
        }
        let address_mask = self.address_mask();
        if physical_address & !address_mask != 0 {
            return Err(MapError::PhysicalAddressOutOfRange);
        }
        if flags.0 & !LEAF_FLAGS != 0 {
            return Err(MapError::InvalidFlags);
        }
        self.validate_user_address(indices.pml4, flags)?;
        if flags.contains(PageFlags::NO_EXECUTE) && !self.nx_enabled {
            return Err(MapError::UnsupportedNx);
        }
        match self.translate(virtual_address) {
            Ok(_) => return Err(MapError::AlreadyMapped),
            Err(MapError::NotMapped) => {}
            Err(error) => return Err(error),
        }

        let user = flags.contains(PageFlags::USER_READ_ONLY);
        let writable = flags.contains(PageFlags::KERNEL_READ_WRITE);
        let split_mode = HugeSplitMode::PreserveTarget;
        let pdpt = self.ensure_child(self.root, indices.pml4, 4, user, writable, split_mode)?;
        let pd = self.ensure_child(pdpt, indices.pdpt, 3, user, writable, split_mode)?;
        let table = self.table_ptr(pd)?;
        // SAFETY: TableMemory guarantees a writable page directory and index < 512.
        let slot = unsafe { ptr::addr_of_mut!((*table.as_ptr()).entries[indices.pd]) };
        if unsafe { ptr::read_volatile(slot) } & PRESENT != 0 {
            return Err(MapError::AlreadyMapped);
        }
        let entry =
            physical_address | PRESENT | HUGE_PAGE | flags.0 | encode_pat_bits(pat_index, true);
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(slot, entry) };
        Ok(())
    }

    /// Create a 1 GiB huge-page mapping without replacing existing mappings.
    /// The CPU must advertise the PDPE1GB feature. If the root is active, the
    /// caller must invalidate the virtual address.
    pub fn map_1g(
        &mut self,
        virtual_address: u64,
        physical_address: u64,
        flags: PageFlags,
    ) -> Result<(), MapError> {
        self.map_1g_with_pat_index(virtual_address, physical_address, flags, 0)
    }

    /// Create a 1 GiB mapping with an explicit PAT entry. The CPU must
    /// advertise PDPE1GB and the caller must select a suitable memory type.
    pub fn map_1g_with_pat_index(
        &mut self,
        virtual_address: u64,
        physical_address: u64,
        flags: PageFlags,
        pat_index: u8,
    ) -> Result<(), MapError> {
        let indices = PageIndices::from_virtual(virtual_address)?;
        self.ensure_not_recursive(indices.pml4)?;
        if !virtual_address.is_multiple_of(HUGE_1G_PAGE_SIZE)
            || !physical_address.is_multiple_of(HUGE_1G_PAGE_SIZE)
        {
            return Err(MapError::MisalignedAddress);
        }
        if pat_index >= 8 {
            return Err(MapError::InvalidFlags);
        }
        let address_mask = self.address_mask();
        if physical_address & !address_mask != 0 {
            return Err(MapError::PhysicalAddressOutOfRange);
        }
        if flags.0 & !LEAF_FLAGS != 0 {
            return Err(MapError::InvalidFlags);
        }
        self.validate_user_address(indices.pml4, flags)?;
        if flags.contains(PageFlags::NO_EXECUTE) && !self.nx_enabled {
            return Err(MapError::UnsupportedNx);
        }
        if !self.one_gib_pages {
            return Err(MapError::Unsupported1GiBPage);
        }
        match self.translate(virtual_address) {
            Ok(_) => return Err(MapError::AlreadyMapped),
            Err(MapError::NotMapped) => {}
            Err(error) => return Err(error),
        }

        let user = flags.contains(PageFlags::USER_READ_ONLY);
        let writable = flags.contains(PageFlags::KERNEL_READ_WRITE);
        let pdpt = self.ensure_child(
            self.root,
            indices.pml4,
            4,
            user,
            writable,
            HugeSplitMode::PreserveTarget,
        )?;
        let table = self.table_ptr(pdpt)?;
        // SAFETY: TableMemory provides a writable PDPT and the index is below 512.
        let slot = unsafe { ptr::addr_of_mut!((*table.as_ptr()).entries[indices.pdpt]) };
        if unsafe { ptr::read_volatile(slot) } & PRESENT != 0 {
            return Err(MapError::AlreadyMapped);
        }
        let entry =
            physical_address | PRESENT | HUGE_PAGE | flags.0 | encode_pat_bits(pat_index, true);
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(slot, entry) };
        Ok(())
    }

    pub fn translate(&mut self, virtual_address: u64) -> Result<Translation, MapError> {
        let indices = PageIndices::from_virtual(virtual_address)?;
        let mask = self.address_mask();
        let mut frame = self.root;
        let mut writable = true;
        let mut user = true;
        let mut no_execute = false;
        for (level, index) in [indices.pml4, indices.pdpt, indices.pd, indices.pt]
            .into_iter()
            .enumerate()
        {
            let table = self.table_ptr(frame)?;
            // SAFETY: TableMemory guarantees a valid table; every index is below 512.
            let slot = unsafe { ptr::addr_of!((*table.as_ptr()).entries[index]) };
            let entry = unsafe { ptr::read_volatile(slot) };
            if entry & PRESENT == 0 {
                return Err(MapError::NotMapped);
            }
            if entry & NO_EXECUTE != 0 && !self.nx_enabled {
                return Err(MapError::UnsupportedNx);
            }
            writable &= entry & WRITABLE != 0;
            user &= entry & USER != 0;
            no_execute |= entry & NO_EXECUTE != 0;
            if level == 1 && entry & HUGE_PAGE != 0 {
                if !self.one_gib_pages {
                    return Err(MapError::Unsupported1GiBPage);
                }
                let size = HUGE_1G_PAGE_SIZE;
                self.validate_entry_address(entry & !PAGE_SIZE, mask)?;
                if entry & mask & (size - 1) & !PAGE_SIZE != 0 {
                    return Err(MapError::MalformedTableEntry);
                }
                return Ok(Translation {
                    physical_address: (entry & mask & !(size - 1)) | (virtual_address & (size - 1)),
                    flags: effective_leaf_flags(entry, writable, user, no_execute),
                    page_size: size,
                    pat_index: pat_index(entry, true),
                });
            }
            if level == 2 && entry & HUGE_PAGE != 0 {
                let size = 1u64 << 21;
                self.validate_entry_address(entry & !PAGE_SIZE, mask)?;
                if entry & mask & (size - 1) & !PAGE_SIZE != 0 {
                    return Err(MapError::MalformedTableEntry);
                }
                return Ok(Translation {
                    physical_address: (entry & mask & !(size - 1)) | (virtual_address & (size - 1)),
                    flags: effective_leaf_flags(entry, writable, user, no_execute),
                    page_size: size,
                    pat_index: pat_index(entry, true),
                });
            }
            if level == 3 {
                self.validate_entry_address(entry, mask)?;
                return Ok(Translation {
                    physical_address: (entry & mask) | indices.offset as u64,
                    flags: effective_leaf_flags(entry, writable, user, no_execute),
                    page_size: PAGE_SIZE,
                    pat_index: pat_index(entry, false),
                });
            }
            if entry & HUGE_PAGE != 0 {
                return Err(MapError::HugePageConflict);
            }
            self.validate_entry_address(entry, mask)?;
            frame = entry & mask;
        }
        Err(MapError::NotMapped)
    }

    /// Change the effective permissions of one mapped 4 KiB page.
    /// Existing huge mappings are split while preserving neighboring pages.
    /// If the root is active, the caller must invalidate the address afterward.
    pub fn protect_4k(&mut self, virtual_address: u64, flags: PageFlags) -> Result<(), MapError> {
        let indices = PageIndices::from_virtual(virtual_address)?;
        self.ensure_not_recursive(indices.pml4)?;
        if virtual_address & (PAGE_SIZE - 1) != 0 {
            return Err(MapError::MisalignedAddress);
        }
        if flags.0 & !PERMISSION_FLAGS != 0 {
            return Err(MapError::InvalidFlags);
        }
        self.validate_user_address(indices.pml4, flags)?;
        if flags.contains(PageFlags::NO_EXECUTE) && !self.nx_enabled {
            return Err(MapError::UnsupportedNx);
        }
        // Fail before splitting tables if the target address is not mapped.
        self.translate(virtual_address)?;

        let user = flags.contains(PageFlags::USER_READ_ONLY);
        let writable = flags.contains(PageFlags::KERNEL_READ_WRITE);
        let split_mode = HugeSplitMode::PreserveTarget;
        let pdpt = self.ensure_child(self.root, indices.pml4, 4, user, writable, split_mode)?;
        let pd = self.ensure_child(pdpt, indices.pdpt, 3, user, writable, split_mode)?;
        let pt = self.ensure_child(pd, indices.pd, 2, user, writable, split_mode)?;
        let table = self.table_ptr(pt)?;
        // SAFETY: TableMemory exposes a writable page table and the index fits.
        let slot = unsafe { ptr::addr_of_mut!((*table.as_ptr()).entries[indices.pt]) };
        let entry = unsafe { ptr::read_volatile(slot) };
        if entry & PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        self.validate_entry_address(entry, self.address_mask())?;
        let updated = (entry & !PERMISSION_FLAGS) | (flags.0 & PERMISSION_FLAGS);
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(slot, updated) };

        let actual = self.translate(virtual_address)?.flags.0 & PERMISSION_FLAGS;
        if actual != flags.0 & PERMISSION_FLAGS {
            return Err(MapError::PermissionConflict);
        }
        Ok(())
    }

    /// Remove a 4 KiB mapping. Caller must invalidate it if the root is active.
    pub fn unmap_4k(&mut self, virtual_address: u64) -> Result<u64, MapError> {
        let indices = PageIndices::from_virtual(virtual_address)?;
        self.ensure_not_recursive(indices.pml4)?;
        if virtual_address & (PAGE_SIZE - 1) != 0 {
            return Err(MapError::MisalignedAddress);
        }
        let mask = self.address_mask();
        let mut frame = self.root;
        for index in [indices.pml4, indices.pdpt, indices.pd] {
            let table = self.table_ptr(frame)?;
            // SAFETY: TableMemory guarantees a valid table; every index is below 512.
            let slot = unsafe { ptr::addr_of_mut!((*table.as_ptr()).entries[index]) };
            let entry = unsafe { ptr::read_volatile(slot) };
            if entry & PRESENT == 0 {
                return Err(MapError::NotMapped);
            }
            if entry & HUGE_PAGE != 0 {
                return Err(MapError::HugePageConflict);
            }
            self.validate_entry_address(entry, mask)?;
            frame = entry & mask;
        }
        let table = self.table_ptr(frame)?;
        let slot = unsafe { ptr::addr_of_mut!((*table.as_ptr()).entries[indices.pt]) };
        let entry = unsafe { ptr::read_volatile(slot) };
        if entry & PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        self.validate_entry_address(entry, mask)?;
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(slot, 0) };
        Ok(entry & mask)
    }

    /// Remove one 2 MiB huge-page mapping. Caller must invalidate its address
    /// if this root is active. Smaller mappings are never removed implicitly.
    pub fn unmap_2m(&mut self, virtual_address: u64) -> Result<u64, MapError> {
        let indices = PageIndices::from_virtual(virtual_address)?;
        self.ensure_not_recursive(indices.pml4)?;
        if !virtual_address.is_multiple_of(HUGE_2M_PAGE_SIZE) {
            return Err(MapError::MisalignedAddress);
        }
        let mask = self.address_mask();
        let mut frame = self.root;
        for index in [indices.pml4, indices.pdpt] {
            let table = self.table_ptr(frame)?;
            // SAFETY: TableMemory guarantees a valid table and index < 512.
            let slot = unsafe { ptr::addr_of!((*table.as_ptr()).entries[index]) };
            let entry = unsafe { ptr::read_volatile(slot) };
            if entry & PRESENT == 0 {
                return Err(MapError::NotMapped);
            }
            if entry & HUGE_PAGE != 0 {
                return Err(MapError::HugePageConflict);
            }
            self.validate_entry_address(entry, mask)?;
            frame = entry & mask;
        }

        let table = self.table_ptr(frame)?;
        // SAFETY: index is the page-directory slot for this 2 MiB-aligned VA.
        let slot = unsafe { ptr::addr_of_mut!((*table.as_ptr()).entries[indices.pd]) };
        let entry = unsafe { ptr::read_volatile(slot) };
        if entry & PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        if entry & HUGE_PAGE == 0 {
            return Err(MapError::HugePageConflict);
        }
        self.validate_entry_address(entry & !PAGE_SIZE, mask)?;
        if entry & mask & (HUGE_2M_PAGE_SIZE - 1) & !PAGE_SIZE != 0 {
            return Err(MapError::MalformedTableEntry);
        }
        let physical_base = entry & mask & !(HUGE_2M_PAGE_SIZE - 1);
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(slot, 0) };
        Ok(physical_base)
    }

    /// Remove one 1 GiB huge-page mapping. Caller must invalidate its address
    /// if this root is active. Smaller mappings are never removed implicitly.
    pub fn unmap_1g(&mut self, virtual_address: u64) -> Result<u64, MapError> {
        let indices = PageIndices::from_virtual(virtual_address)?;
        self.ensure_not_recursive(indices.pml4)?;
        if !virtual_address.is_multiple_of(HUGE_1G_PAGE_SIZE) {
            return Err(MapError::MisalignedAddress);
        }
        if !self.one_gib_pages {
            return Err(MapError::Unsupported1GiBPage);
        }
        let mask = self.address_mask();
        let table = self.table_ptr(self.root)?;
        // SAFETY: TableMemory provides a valid PML4 and index < 512.
        let parent_slot = unsafe { ptr::addr_of!((*table.as_ptr()).entries[indices.pml4]) };
        let parent = unsafe { ptr::read_volatile(parent_slot) };
        if parent & PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        if parent & HUGE_PAGE != 0 {
            return Err(MapError::HugePageConflict);
        }
        self.validate_entry_address(parent, mask)?;

        let pdpt = self.table_ptr(parent & mask)?;
        // SAFETY: index is the PDPT slot for this 1 GiB-aligned VA.
        let slot = unsafe { ptr::addr_of_mut!((*pdpt.as_ptr()).entries[indices.pdpt]) };
        let entry = unsafe { ptr::read_volatile(slot) };
        if entry & PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        if entry & HUGE_PAGE == 0 {
            return Err(MapError::HugePageConflict);
        }
        self.validate_entry_address(entry & !PAGE_SIZE, mask)?;
        if entry & mask & (HUGE_1G_PAGE_SIZE - 1) & !PAGE_SIZE != 0 {
            return Err(MapError::MalformedTableEntry);
        }
        let physical_base = entry & mask & !(HUGE_1G_PAGE_SIZE - 1);
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(slot, 0) };
        Ok(physical_base)
    }

    fn ensure_child(
        &mut self,
        parent: u64,
        index: usize,
        level: u8,
        user: bool,
        writable: bool,
        split_mode: HugeSplitMode,
    ) -> Result<u64, MapError> {
        let mask = self.address_mask();
        let table = self.table_ptr(parent)?;
        let slot = unsafe { ptr::addr_of_mut!((*table.as_ptr()).entries[index]) };
        let entry = unsafe { ptr::read_volatile(slot) };
        if entry & PRESENT != 0 {
            if entry & HUGE_PAGE != 0 {
                if level != 2 && level != 3 {
                    return Err(MapError::HugePageConflict);
                }
                return self.split_huge_page(parent, index, level, entry, user, split_mode);
            }
            self.validate_entry_address(entry, mask)?;
            if (user && entry & USER == 0) || (writable && entry & WRITABLE == 0) {
                // Do not relax a shared parent entry: that could expose sibling
                // leaves whose own permissions rely on this restriction.
                return Err(MapError::PermissionConflict);
            }
            return Ok(entry & mask);
        }
        let frame = self
            .memory
            .allocate_table_frame()
            .ok_or(MapError::NoTableFrames)?;
        if !frame.is_multiple_of(PAGE_SIZE) || frame & !mask != 0 {
            return Err(MapError::InvalidTableFrame);
        }
        let child = self.table_ptr(frame)?;
        unsafe { ptr::write_bytes(child.as_ptr().cast::<u8>(), 0, PAGE_SIZE as usize) };
        let mut child_flags = PRESENT | WRITABLE;
        if user {
            child_flags |= USER;
        }
        let child_entry = frame | child_flags;
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(slot, child_entry) };
        Ok(frame)
    }

    fn split_huge_page(
        &mut self,
        parent: u64,
        index: usize,
        level: u8,
        entry: u64,
        user: bool,
        split_mode: HugeSplitMode,
    ) -> Result<u64, MapError> {
        let mask = self.address_mask();
        if level == 3 && !self.one_gib_pages {
            return Err(MapError::Unsupported1GiBPage);
        }
        let huge_size = if level == 3 {
            HUGE_1G_PAGE_SIZE
        } else {
            HUGE_2M_PAGE_SIZE
        };
        self.validate_entry_address(entry & !PAGE_SIZE, mask)?;
        if entry & mask & (huge_size - 1) & !PAGE_SIZE != 0 {
            return Err(MapError::MalformedTableEntry);
        }
        let frame = self
            .memory
            .allocate_table_frame()
            .ok_or(MapError::NoTableFrames)?;
        if frame == parent || !frame.is_multiple_of(PAGE_SIZE) || frame & !mask != 0 {
            return Err(MapError::InvalidTableFrame);
        }
        let child = self.table_ptr(frame)?;
        let base = entry & mask & !(huge_size - 1);
        let pat = entry & PAGE_SIZE;
        let (child_size, child_flags) = if level == 3 {
            // A 1 GiB leaf becomes 512 equivalent 2 MiB huge leaves.
            (
                1u64 << 21,
                (entry & 0xfff) | pat | HUGE_PAGE | (entry & NO_EXECUTE),
            )
        } else {
            // A 2 MiB leaf becomes 512 4 KiB leaves; PAT moves from bit 12 to bit 7.
            let flags = (entry & SMALL_LEAF_FLAGS) | if pat != 0 { HUGE_PAGE } else { 0 };
            (PAGE_SIZE, flags)
        };
        for child_index in 0..ENTRY_COUNT {
            let child_base = base + child_index as u64 * child_size;
            // SAFETY: child is a fresh table frame and the index is in range.
            unsafe {
                ptr::write_volatile(
                    ptr::addr_of_mut!((*child.as_ptr()).entries[child_index]),
                    child_base | child_flags,
                );
            }
        }
        if level == 2
            && let HugeSplitMode::ReplaceTarget(target_pt_index) = split_mode
        {
            // A new mapping replaces this subpage; permission changes
            // preserve it while splitting the old huge mapping.
            unsafe {
                ptr::write_volatile(
                    ptr::addr_of_mut!((*child.as_ptr()).entries[target_pt_index]),
                    0,
                );
            }
        }
        let parent_table = self.table_ptr(parent)?;
        let parent_slot = unsafe { ptr::addr_of_mut!((*parent_table.as_ptr()).entries[index]) };
        let parent_flags = PRESENT | WRITABLE | ((entry & USER) | if user { USER } else { 0 });
        compiler_fence(Ordering::Release);
        unsafe { ptr::write_volatile(parent_slot, frame | parent_flags) };
        Ok(frame)
    }

    fn table_ptr(&mut self, frame: u64) -> Result<NonNull<PageTable>, MapError> {
        if !frame.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::InvalidTableFrame);
        }
        // SAFETY: Mapper construction and TableMemory's contract establish access validity.
        unsafe { self.memory.table_ptr(frame) }.ok_or(MapError::InvalidTableFrame)
    }

    fn address_mask(&self) -> u64 {
        ((1u64 << self.physical_bits) - 1) & !(PAGE_SIZE - 1)
    }

    fn ensure_not_recursive(&self, pml4_index: usize) -> Result<(), MapError> {
        if self.recursive_slots[pml4_index / 64] & (1u64 << (pml4_index % 64)) != 0 {
            return Err(MapError::RecursiveMapping);
        }
        Ok(())
    }

    fn validate_user_address(&self, pml4_index: usize, flags: PageFlags) -> Result<(), MapError> {
        if pml4_index >= ENTRY_COUNT / 2 && flags.contains(PageFlags::USER_READ_ONLY) {
            return Err(MapError::UserAddressOutOfRange);
        }
        Ok(())
    }

    fn validate_entry_address(&self, entry: u64, mask: u64) -> Result<(), MapError> {
        let architectural_address_bits = ((1u64 << 52) - 1) & !(PAGE_SIZE - 1);
        if entry & architectural_address_bits & !mask != 0 {
            return Err(MapError::MalformedTableEntry);
        }
        Ok(())
    }
}

unsafe fn clone_table_tree<M: TableMemory>(
    memory: &mut M,
    source_frame: u64,
    destination_frame: u64,
    level: u8,
    context: CloneContext,
) -> Result<(), MapError> {
    // SAFETY: caller ensures both frames contain accessible page tables.
    let source = unsafe { memory.table_ptr(source_frame) }.ok_or(MapError::InvalidTableFrame)?;
    let destination =
        unsafe { memory.table_ptr(destination_frame) }.ok_or(MapError::InvalidTableFrame)?;
    for index in 0..ENTRY_COUNT {
        // SAFETY: index is bounded by the 512-entry table size.
        let source_slot = unsafe { ptr::addr_of!((*source.as_ptr()).entries[index]) };
        let destination_slot = unsafe { ptr::addr_of_mut!((*destination.as_ptr()).entries[index]) };
        let entry = unsafe { ptr::read_volatile(source_slot) };
        unsafe { ptr::write_volatile(destination_slot, entry) };
        if entry & PRESENT == 0 {
            continue;
        }
        if entry & NO_EXECUTE != 0 && !context.nx_enabled {
            return Err(MapError::UnsupportedNx);
        }
        if level == 1 {
            validate_entry_address(entry, context.address_mask)?;
            continue;
        }
        if level == 4 && entry & HUGE_PAGE != 0 {
            return Err(MapError::HugePageConflict);
        }
        if (level == 2 || level == 3) && entry & HUGE_PAGE != 0 {
            let page_size = if level == 3 { 1u64 << 30 } else { 1u64 << 21 };
            validate_entry_address(entry & !PAGE_SIZE, context.address_mask)?;
            if entry & context.address_mask & (page_size - 1) & !PAGE_SIZE != 0 {
                return Err(MapError::MalformedTableEntry);
            }
            continue;
        }
        validate_entry_address(entry, context.address_mask)?;
        let child_source = entry & context.address_mask;
        if level == 4 && child_source == context.source_root {
            unsafe {
                ptr::write_volatile(
                    destination_slot,
                    (entry & !context.address_mask) | context.destination_root,
                );
            }
            continue;
        }
        let child_destination = memory
            .allocate_table_frame()
            .ok_or(MapError::NoTableFrames)?;
        if child_destination == child_source
            || !child_destination.is_multiple_of(PAGE_SIZE)
            || child_destination & !context.address_mask != 0
        {
            return Err(MapError::InvalidTableFrame);
        }
        // SAFETY: recursion descends exactly one hardware level each call.
        unsafe {
            clone_table_tree(memory, child_source, child_destination, level - 1, context)?;
        }
        unsafe {
            ptr::write_volatile(
                destination_slot,
                (entry & !context.address_mask) | child_destination,
            );
        }
    }
    Ok(())
}

fn validate_entry_address(entry: u64, address_mask: u64) -> Result<(), MapError> {
    let architectural_address_bits = ((1u64 << 52) - 1) & !(PAGE_SIZE - 1);
    if entry & architectural_address_bits & !address_mask != 0 {
        return Err(MapError::MalformedTableEntry);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_physical_aliases<M: TableMemory>(
    memory: &mut M,
    frame: u64,
    root: u64,
    level: u8,
    mut indices: [usize; 4],
    target: u64,
    address_mask: u64,
    nx_enabled: bool,
    alias: &mut Option<MappingAlias>,
) -> Result<(), MapError> {
    let table = unsafe { memory.table_ptr(frame) }.ok_or(MapError::InvalidTableFrame)?;
    for index in 0..ENTRY_COUNT {
        // SAFETY: table_ptr provides a live page table and index is in range.
        let slot = unsafe { ptr::addr_of!((*table.as_ptr()).entries[index]) };
        let entry = unsafe { ptr::read_volatile(slot) };
        if entry & PRESENT == 0 {
            continue;
        }
        if entry & NO_EXECUTE != 0 && !nx_enabled {
            return Err(MapError::UnsupportedNx);
        }
        indices[(4 - level) as usize] = index;

        if level == 4 && entry & HUGE_PAGE != 0 {
            return Err(MapError::HugePageConflict);
        }
        if (level == 3 || level == 2) && entry & HUGE_PAGE != 0 {
            let page_size = if level == 3 { 1u64 << 30 } else { 1u64 << 21 };
            validate_entry_address(entry & !PAGE_SIZE, address_mask)?;
            if entry & address_mask & (page_size - 1) & !PAGE_SIZE != 0 {
                return Err(MapError::MalformedTableEntry);
            }
            let physical_base = entry & address_mask & !(page_size - 1);
            if target >= physical_base && target - physical_base < page_size {
                let virtual_base = virtual_base(indices, page_size);
                record_mapping_alias(
                    alias,
                    MappingAlias {
                        virtual_address: virtual_base + (target - physical_base),
                        pat_index: pat_index(entry, true),
                    },
                )?;
            }
            continue;
        }
        if level == 1 {
            validate_entry_address(entry, address_mask)?;
            if entry & address_mask == target {
                record_mapping_alias(
                    alias,
                    MappingAlias {
                        virtual_address: virtual_base(indices, PAGE_SIZE),
                        pat_index: pat_index(entry, false),
                    },
                )?;
            }
            continue;
        }
        if entry & HUGE_PAGE != 0 {
            return Err(MapError::HugePageConflict);
        }
        validate_entry_address(entry, address_mask)?;
        let child = entry & address_mask;
        if level == 4 && child == root {
            continue;
        }
        scan_physical_aliases(
            memory,
            child,
            root,
            level - 1,
            indices,
            target,
            address_mask,
            nx_enabled,
            alias,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_physical_range_pat_type<M: TableMemory>(
    memory: &mut M,
    frame: u64,
    root: u64,
    level: u8,
    physical_start: u64,
    physical_end: u64,
    expected_type: u8,
    pat_msr: u64,
    address_mask: u64,
    nx_enabled: bool,
) -> Result<(), MapError> {
    let table = unsafe { memory.table_ptr(frame) }.ok_or(MapError::InvalidTableFrame)?;
    for index in 0..ENTRY_COUNT {
        // SAFETY: table_ptr returns a valid table and index is in range.
        let slot = unsafe { ptr::addr_of!((*table.as_ptr()).entries[index]) };
        let entry = unsafe { ptr::read_volatile(slot) };
        if entry & PRESENT == 0 {
            continue;
        }
        if entry & NO_EXECUTE != 0 && !nx_enabled {
            return Err(MapError::UnsupportedNx);
        }

        if level == 4 && entry & HUGE_PAGE != 0 {
            return Err(MapError::HugePageConflict);
        }
        if (level == 3 || level == 2) && entry & HUGE_PAGE != 0 {
            let page_size = if level == 3 {
                HUGE_1G_PAGE_SIZE
            } else {
                HUGE_2M_PAGE_SIZE
            };
            validate_entry_address(entry & !PAGE_SIZE, address_mask)?;
            if entry & address_mask & (page_size - 1) & !PAGE_SIZE != 0 {
                return Err(MapError::MalformedTableEntry);
            }
            let page_start = entry & address_mask & !(page_size - 1);
            let page_end = page_start
                .checked_add(page_size)
                .ok_or(MapError::MalformedTableEntry)?;
            if physical_start < page_end && page_start < physical_end {
                let actual_type = pat_memory_type(pat_msr, pat_index(entry, true))?;
                if actual_type != expected_type {
                    return Err(MapError::CacheTypeConflict);
                }
            }
            continue;
        }
        if level == 1 {
            validate_entry_address(entry, address_mask)?;
            let page_start = entry & address_mask;
            let page_end = page_start
                .checked_add(PAGE_SIZE)
                .ok_or(MapError::MalformedTableEntry)?;
            if physical_start < page_end && page_start < physical_end {
                let actual_type = pat_memory_type(pat_msr, pat_index(entry, false))?;
                if actual_type != expected_type {
                    return Err(MapError::CacheTypeConflict);
                }
            }
            continue;
        }
        if entry & HUGE_PAGE != 0 {
            return Err(MapError::HugePageConflict);
        }
        validate_entry_address(entry, address_mask)?;
        let child = entry & address_mask;
        if level == 4 && child == root {
            continue;
        }
        scan_physical_range_pat_type(
            memory,
            child,
            root,
            level - 1,
            physical_start,
            physical_end,
            expected_type,
            pat_msr,
            address_mask,
            nx_enabled,
        )?;
    }
    Ok(())
}

fn record_mapping_alias(
    alias: &mut Option<MappingAlias>,
    found: MappingAlias,
) -> Result<(), MapError> {
    if alias.is_some() {
        return Err(MapError::AliasedPhysicalAddress);
    }
    *alias = Some(found);
    Ok(())
}

fn virtual_base(indices: [usize; 4], page_size: u64) -> u64 {
    let raw = (indices[0] as u64) << 39
        | (indices[1] as u64) << 30
        | (indices[2] as u64) << 21
        | (indices[3] as u64) << 12;
    let page_mask = !(page_size - 1);
    let base = raw & page_mask;
    if base & (1 << 47) != 0 {
        base | 0xffff_0000_0000_0000
    } else {
        base
    }
}

fn find_recursive_slots<M: TableMemory>(
    memory: &mut M,
    root: u64,
    address_mask: u64,
    nx_enabled: bool,
) -> Result<[u64; 8], MapError> {
    let table = unsafe { memory.table_ptr(root) }.ok_or(MapError::InvalidTableFrame)?;
    let mut slots = [0u64; 8];
    for index in 0..ENTRY_COUNT {
        let slot = unsafe { ptr::addr_of!((*table.as_ptr()).entries[index]) };
        let entry = unsafe { ptr::read_volatile(slot) };
        if entry & PRESENT == 0 {
            continue;
        }
        if entry & NO_EXECUTE != 0 && !nx_enabled {
            return Err(MapError::UnsupportedNx);
        }
        if entry & HUGE_PAGE != 0 {
            return Err(MapError::HugePageConflict);
        }
        validate_entry_address(entry, address_mask)?;
        if entry & address_mask == root {
            slots[index / 64] |= 1u64 << (index % 64);
        }
    }
    Ok(slots)
}

fn pat_index(entry: u64, large_page: bool) -> u8 {
    let pat_bit = if large_page {
        PAT_LARGE_PAGE
    } else {
        HUGE_PAGE
    };
    (entry & WRITE_THROUGH != 0) as u8
        | (((entry & CACHE_DISABLE != 0) as u8) << 1)
        | (((entry & pat_bit != 0) as u8) << 2)
}

fn pat_memory_type(pat_msr: u64, index: u8) -> Result<u8, MapError> {
    if index >= 8 {
        return Err(MapError::InvalidFlags);
    }
    let memory_type = ((pat_msr >> (index * 8)) & 0xff) as u8;
    if matches!(memory_type, 0 | 1 | 4 | 5 | 6 | 7) {
        Ok(memory_type)
    } else {
        Err(MapError::UnsupportedCacheType)
    }
}

fn encode_pat_bits(index: u8, large_page: bool) -> u64 {
    (if index & 1 != 0 { WRITE_THROUGH } else { 0 })
        | (if index & 2 != 0 { CACHE_DISABLE } else { 0 })
        | if index & 4 != 0 {
            if large_page {
                PAT_LARGE_PAGE
            } else {
                HUGE_PAGE
            }
        } else {
            0
        }
}

fn effective_leaf_flags(entry: u64, writable: bool, user: bool, no_execute: bool) -> PageFlags {
    let mut flags = entry & LEAF_FLAGS & !PERMISSION_FLAGS;
    if writable {
        flags |= WRITABLE;
    }
    if user {
        flags |= USER;
    }
    if no_execute {
        flags |= NO_EXECUTE;
    }
    PageFlags(flags)
}

/// Invalidate one virtual address in the current address space.
///
/// # Safety
/// Caller must serialize page-table edits against other CPUs and ensure the
/// address belongs to the current address space.
pub unsafe fn invalidate_page(virtual_address: u64) -> Result<(), MapError> {
    PageIndices::from_virtual(virtual_address)?;
    // SAFETY: caller guarantees privilege and serialization as documented.
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) virtual_address, options(nostack, preserves_flags));
    }
    Ok(())
}

/// Switch to a new four-level root while flushing global and non-global TLB entries.
///
/// # Safety
/// The new tables must map the current code, stack, GDT, IDT, TSS and any data
/// touched immediately after this instruction. Caller must run with interrupts
/// disabled and on a single CPU until all address spaces are synchronized.
pub unsafe fn activate_root(root: u64, physical_bits: u8) -> Result<(), MapError> {
    if !root.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::InvalidRoot);
    }
    if !(36..=52).contains(&physical_bits) {
        return Err(MapError::InvalidPhysicalWidth);
    }
    if root & !(((1u64 << physical_bits) - 1) & !(PAGE_SIZE - 1)) != 0 {
        return Err(MapError::PhysicalAddressOutOfRange);
    }
    let cr4: u64;
    let current_cr3: u64;
    // SAFETY: reading the current control registers is valid at ring 0.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, cr3", out(reg) current_cr3, options(nomem, nostack, preserves_flags));
    }
    if cr4 & (1 << 12) != 0 {
        return Err(MapError::UnsupportedPagingMode);
    }
    let pcide = 1u64 << 17;
    let pge = 1u64 << 7;
    if cr4 & pcide != 0 {
        // Clear the current PCID before disabling PCIDE, as required by x86.
        let current_root = current_cr3 & !0xfff;
        unsafe {
            core::arch::asm!("mov cr3, {}", in(reg) current_root, options(nostack, preserves_flags));
        }
    }
    let without_tlb_features = cr4 & !(pcide | pge);
    // SAFETY: turning off PCID and PGE invalidates cached translations before switching roots.
    unsafe {
        core::arch::asm!("mov cr4, {}", in(reg) without_tlb_features, options(nostack, preserves_flags));
        core::arch::asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
        core::arch::asm!("mov cr4, {}", in(reg) (cr4 & !pcide), options(nostack, preserves_flags));
    }
    Ok(())
}

pub const fn is_canonical_48(address: u64) -> bool {
    let upper = address >> 48;
    if (address >> 47) & 1 == 0 {
        upper == 0
    } else {
        upper == 0xffff
    }
}

fn cpu_supports_1g_pages() -> bool {
    let max_leaf = core::arch::x86_64::__cpuid(0x8000_0000).eax;
    max_leaf >= 0x8000_0001 && core::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 26) != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    struct FakeMemory {
        tables: Box<[PageTable; 16]>,
        next: usize,
    }

    unsafe impl TableMemory for FakeMemory {
        fn allocate_table_frame(&mut self) -> Option<u64> {
            self.next += 1;
            (self.next < self.tables.len()).then_some(self.next as u64 * PAGE_SIZE)
        }

        unsafe fn table_ptr(&mut self, frame: u64) -> Option<NonNull<PageTable>> {
            let index = usize::try_from(frame / PAGE_SIZE).ok()?;
            NonNull::new(self.tables.as_mut_ptr().wrapping_add(index))
                .filter(|_| index < self.tables.len())
        }
    }

    fn mapper(nx: bool) -> Mapper<FakeMemory> {
        let memory = FakeMemory {
            tables: Box::new([PageTable::zeroed(); 16]),
            next: 1,
        };
        // SAFETY: frame 1 (0x1000) is a live, zeroed page table in this test arena.
        unsafe { Mapper::new(PAGE_SIZE, 48, nx, memory).unwrap() }
    }

    #[test]
    fn canonical_addresses_split_into_four_levels() {
        let low = PageIndices::from_virtual(0x0000_1234_5678_9abc).unwrap();
        assert_eq!(
            (low.pml4, low.pdpt, low.pd, low.pt, low.offset),
            (36, 209, 179, 393, 0xabc)
        );
        let high = PageIndices::from_virtual(0xffff_8000_0000_0000).unwrap();
        assert_eq!((high.pml4, high.pdpt, high.pd, high.pt), (256, 0, 0, 0));
        assert_eq!(
            PageIndices::from_virtual(0x0000_8000_0000_0000),
            Err(MapError::NonCanonicalAddress)
        );
    }

    #[test]
    fn map_translate_and_unmap_a_kernel_page() {
        let mut mapper = mapper(true);
        let virtual_address = 0xffff_8000_1234_5000;
        let physical_address = 0x1234_5000;
        let flags = PageFlags::KERNEL_READ_WRITE | PageFlags::NO_EXECUTE;
        mapper
            .map_4k(virtual_address, physical_address, flags)
            .unwrap();
        let translated = mapper.translate(virtual_address + 0x321).unwrap();
        assert_eq!(translated.physical_address, physical_address + 0x321);
        assert_eq!(translated.page_size, PAGE_SIZE);
        assert!(translated.flags.contains(PageFlags::KERNEL_READ_WRITE));
        assert!(translated.flags.contains(PageFlags::NO_EXECUTE));
        assert_eq!(mapper.unmap_4k(virtual_address).unwrap(), physical_address);
        assert_eq!(mapper.translate(virtual_address), Err(MapError::NotMapped));
    }

    #[test]
    fn maps_and_translates_a_two_mib_huge_page() {
        let mut mapper = mapper(true);
        let virtual_address = 0xffff_9000_0020_0000;
        let physical_address = 0x2000_0000;
        let flags = PageFlags::KERNEL_READ_WRITE_NO_EXECUTE;
        mapper
            .map_2m(virtual_address, physical_address, flags)
            .unwrap();

        let translated = mapper.translate(virtual_address + 0x1_2345).unwrap();
        assert_eq!(translated.physical_address, physical_address + 0x1_2345);
        assert_eq!(translated.page_size, HUGE_2M_PAGE_SIZE);
        assert!(translated.flags.contains(PageFlags::KERNEL_READ_WRITE));
        assert!(translated.flags.contains(PageFlags::NO_EXECUTE));
        assert_eq!(
            mapper.map_2m(virtual_address, 0x4000_0000, flags),
            Err(MapError::AlreadyMapped)
        );
    }

    #[test]
    fn maps_translates_and_unmaps_a_one_gib_huge_page() {
        let mut mapper = mapper(true);
        // The fake page-table memory does not execute the translation, so
        // enable the feature explicitly to exercise its page-table encoding.
        mapper.one_gib_pages = true;
        let virtual_address = 0x8000_0000;
        let physical_address = 0x4000_0000;
        let flags = PageFlags::KERNEL_READ_WRITE_NO_EXECUTE;
        mapper
            .map_1g(virtual_address, physical_address, flags)
            .unwrap();

        let translated = mapper.translate(virtual_address + 0x1234_5678).unwrap();
        assert_eq!(translated.physical_address, physical_address + 0x1234_5678);
        assert_eq!(translated.page_size, HUGE_1G_PAGE_SIZE);
        assert!(translated.flags.contains(PageFlags::KERNEL_READ_WRITE));
        assert!(translated.flags.contains(PageFlags::NO_EXECUTE));
        assert_eq!(
            mapper.map_1g(virtual_address, 0x8000_0000, flags),
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(mapper.unmap_1g(virtual_address), Ok(physical_address));
        assert_eq!(mapper.translate(virtual_address), Err(MapError::NotMapped));
    }

    #[test]
    fn page_sizes_accept_explicit_pat_indices() {
        let mut small = mapper(true);
        small
            .map_4k_with_pat_index(0x1000, 0x3000, PageFlags::KERNEL_READ_WRITE, 6)
            .unwrap();
        assert_eq!(small.translate(0x1000).unwrap().pat_index, 6);
        assert_eq!(
            small.map_4k_with_pat_index(0x2000, 0x4000, PageFlags::KERNEL_READ_WRITE, 8),
            Err(MapError::InvalidFlags)
        );

        let mut medium = mapper(true);
        medium
            .map_2m_with_pat_index(
                HUGE_2M_PAGE_SIZE,
                2 * HUGE_2M_PAGE_SIZE,
                PageFlags::KERNEL_READ_WRITE,
                5,
            )
            .unwrap();
        assert_eq!(medium.translate(HUGE_2M_PAGE_SIZE).unwrap().pat_index, 5);

        let mut large = mapper(true);
        large.one_gib_pages = true;
        large
            .map_1g_with_pat_index(
                HUGE_1G_PAGE_SIZE,
                2 * HUGE_1G_PAGE_SIZE,
                PageFlags::KERNEL_READ_WRITE,
                3,
            )
            .unwrap();
        assert_eq!(large.translate(HUGE_1G_PAGE_SIZE).unwrap().pat_index, 3);
    }

    #[test]
    fn locates_free_upper_pml4_slots_and_respects_occupied_entries() {
        let mut mapper = mapper(true);
        assert_eq!(mapper.find_empty_kernel_pml4_run(1), Ok(Some(256)));
        assert_eq!(mapper.find_empty_kernel_pml4_run(256), Ok(Some(256)));
        assert_eq!(
            mapper.find_empty_kernel_pml4_run(0),
            Err(MapError::InvalidRange)
        );
        assert_eq!(
            mapper.find_empty_kernel_pml4_run(257),
            Err(MapError::InvalidRange)
        );

        mapper.memory.tables[1].entries[256] = PAGE_SIZE | PRESENT | WRITABLE;
        assert_eq!(mapper.find_empty_kernel_pml4_run(1), Ok(Some(257)));
        mapper.memory.tables[1].entries[300] = PAGE_SIZE | PRESENT | WRITABLE;
        assert_eq!(mapper.find_empty_kernel_pml4_run(256), Ok(None));
    }

    #[test]
    fn validates_pat_type_for_aliases_overlapping_a_physical_range() {
        const DEFAULT_PAT: u64 = 0x0007_0406_0007_0406;
        let mut mapper = mapper(true);
        let virtual_base = 0x4000_0000;
        let physical_base = 0x2000_0000;
        mapper
            .map_2m_with_pat_index(virtual_base, physical_base, PageFlags::KERNEL_READ_WRITE, 0)
            .unwrap();
        assert_eq!(
            mapper.validate_physical_range_pat_type(
                physical_base + PAGE_SIZE,
                PAGE_SIZE,
                4,
                DEFAULT_PAT,
            ),
            Ok(())
        );
        assert_eq!(
            mapper.validate_physical_range_pat_type(
                physical_base + PAGE_SIZE,
                PAGE_SIZE,
                3,
                DEFAULT_PAT,
            ),
            Err(MapError::CacheTypeConflict)
        );
        assert_eq!(
            mapper.validate_physical_range_pat_type(physical_base, 0, 0, DEFAULT_PAT),
            Err(MapError::InvalidRange)
        );
        assert_eq!(
            mapper.validate_physical_range_pat_type(physical_base, PAGE_SIZE, 8, DEFAULT_PAT),
            Err(MapError::InvalidFlags)
        );
    }

    #[test]
    fn one_gib_mappings_validate_alignment_and_cpu_support() {
        let mut mapper = mapper(true);
        mapper.one_gib_pages = false;
        assert_eq!(
            mapper.map_1g(0x8000_1000, 0x4000_0000, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::MisalignedAddress)
        );
        assert_eq!(
            mapper.map_1g(0x8000_0000, 0x4000_0000, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::Unsupported1GiBPage)
        );
        mapper.one_gib_pages = true;
        assert_eq!(
            mapper.map_1g(0x8000_0000, 1 << 48, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::PhysicalAddressOutOfRange)
        );
        assert_eq!(
            mapper.map_1g(0x8000_0000, 0x4000_0000, PageFlags::KERNEL_READ_WRITE),
            Ok(())
        );
        assert_eq!(
            mapper.unmap_1g(0x8000_1000),
            Err(MapError::MisalignedAddress)
        );
    }

    #[test]
    fn one_gib_leaf_is_rejected_when_cpu_feature_is_absent() {
        let mut mapper = mapper(true);
        mapper.one_gib_pages = false;
        mapper.memory.tables[1].entries[0] = 0x2000 | PRESENT | WRITABLE;
        mapper.memory.tables[2].entries[2] = 0x4000_0000 | PRESENT | WRITABLE | HUGE_PAGE;
        assert_eq!(
            mapper.translate(0x8000_0000),
            Err(MapError::Unsupported1GiBPage)
        );
    }

    #[test]
    fn map_mmio_uses_uncacheable_pat_and_repairs_only_the_target_page() {
        let mut mapper = mapper(true);
        let base = 0x2000_0000;
        let target = base + 7 * PAGE_SIZE;
        mapper
            .map_2m(base, base, PageFlags::KERNEL_READ_ONLY)
            .unwrap();
        mapper.map_mmio_4k(target, target, 3).unwrap();

        let mapped = mapper.translate(target).unwrap();
        assert_eq!(mapped.physical_address, target);
        assert_eq!(mapped.page_size, PAGE_SIZE);
        assert_eq!(mapped.pat_index, 3);
        assert!(mapped.flags.contains(PageFlags::KERNEL_READ_WRITE));
        assert!(mapped.flags.contains(PageFlags::NO_EXECUTE));

        let neighbor = mapper.translate(base + 8 * PAGE_SIZE).unwrap();
        assert_eq!(neighbor.physical_address, base + 8 * PAGE_SIZE);
        assert_eq!(neighbor.pat_index, 0);
        assert!(!neighbor.flags.contains(PageFlags::KERNEL_READ_WRITE));

        let unmapped = 0xfee0_0000;
        mapper.map_mmio_4k(unmapped, unmapped, 3).unwrap();
        let mapped = mapper.translate(unmapped).unwrap();
        assert_eq!(mapped.physical_address, unmapped);
        assert_eq!(mapped.pat_index, 3);
    }

    #[test]
    fn map_mmio_rejects_aliases_bad_alignment_and_invalid_pat_indices() {
        let mut target_mapper = mapper(true);
        let virtual_address = 0xfee0_0000;
        target_mapper
            .map_4k(
                virtual_address,
                virtual_address - PAGE_SIZE,
                PageFlags::KERNEL_READ_WRITE,
            )
            .unwrap();
        assert_eq!(
            target_mapper.map_mmio_4k(virtual_address, virtual_address, 3),
            Err(MapError::NonIdentityMapping)
        );
        assert_eq!(
            target_mapper.map_mmio_4k(virtual_address + 1, virtual_address + 1, 3),
            Err(MapError::MisalignedAddress)
        );
        assert_eq!(
            target_mapper.map_mmio_4k(virtual_address, virtual_address, 8),
            Err(MapError::InvalidFlags)
        );

        let physical_address = 0xfee0_0000;
        let alias = 0xffff_8000_0000_0000;
        let mut aliased_mapper = mapper(true);
        aliased_mapper
            .map_4k(alias, physical_address, PageFlags::KERNEL_READ_WRITE)
            .unwrap();
        assert_eq!(
            aliased_mapper.map_mmio_4k(physical_address, physical_address, 3),
            Err(MapError::AliasedPhysicalAddress)
        );
    }

    #[test]
    fn map_mmio_finds_and_splits_a_one_gib_alias() {
        let mut mapper = mapper(true);
        let base = 0x4000_0000;
        let target = base + 7 * PAGE_SIZE;
        let pml4_index = PageIndices::from_virtual(base).unwrap().pml4;
        let pdpt_index = PageIndices::from_virtual(base).unwrap().pdpt;
        mapper.memory.tables[1].entries[pml4_index] = 0x2000 | PRESENT | WRITABLE;
        mapper.memory.tables[2].entries[pdpt_index] =
            base | PRESENT | WRITABLE | HUGE_PAGE | PAT_LARGE_PAGE;
        mapper.memory.next = 2;

        let before = mapper.translate(target).unwrap();
        assert_eq!(before.physical_address, target);
        assert_eq!(before.page_size, 1 << 30);
        assert_eq!(before.pat_index, 4);

        assert_eq!(mapper.map_mmio_4k(target, target, 3), Ok(true));
        let mapped = mapper.translate(target).unwrap();
        assert_eq!(mapped.physical_address, target);
        assert_eq!(mapped.page_size, PAGE_SIZE);
        assert_eq!(mapped.pat_index, 3);

        let neighbor = mapper.translate(base + 8 * PAGE_SIZE).unwrap();
        assert_eq!(neighbor.physical_address, base + 8 * PAGE_SIZE);
        assert_eq!(neighbor.page_size, PAGE_SIZE);
        assert_eq!(neighbor.pat_index, 4);
    }

    #[test]
    fn set_pat_index_splits_huge_page_and_preserves_neighbor_mappings() {
        let mut mapper = mapper(true);
        let base = 0xffff_9000_0020_0000;
        let physical = 0x2000_0000;
        let target = base + 7 * PAGE_SIZE;
        mapper
            .map_2m(base, physical, PageFlags::KERNEL_READ_WRITE)
            .unwrap();

        mapper.set_pat_index_4k(target, 3).unwrap();
        let mapped = mapper.translate(target).unwrap();
        assert_eq!(mapped.physical_address, physical + 7 * PAGE_SIZE);
        assert_eq!(mapped.page_size, PAGE_SIZE);
        assert_eq!(mapped.pat_index, 3);
        assert!(mapped.flags.contains(PageFlags::WRITE_THROUGH));
        assert!(mapped.flags.contains(PageFlags::CACHE_DISABLE));

        let neighbor = mapper.translate(base + 8 * PAGE_SIZE).unwrap();
        assert_eq!(neighbor.physical_address, physical + 8 * PAGE_SIZE);
        assert_eq!(neighbor.page_size, PAGE_SIZE);
        assert_eq!(neighbor.pat_index, 0);
        assert!(!neighbor.flags.contains(PageFlags::WRITE_THROUGH));
        assert!(!neighbor.flags.contains(PageFlags::CACHE_DISABLE));

        assert_eq!(
            mapper.set_pat_index_4k(target + 1, 3),
            Err(MapError::MisalignedAddress)
        );
        assert_eq!(
            mapper.set_pat_index_4k(target, 8),
            Err(MapError::InvalidFlags)
        );
        assert_eq!(
            mapper.set_pat_index_4k(base + 4 * HUGE_2M_PAGE_SIZE, 3),
            Err(MapError::NotMapped)
        );
    }

    #[test]
    fn finds_an_uncacheable_pat_entry_without_assuming_its_index() {
        const DEFAULT_PAT: u64 = 0x0007_0406_0007_0406;
        assert_eq!(find_uncacheable_pat_index(DEFAULT_PAT), Some(3));
        assert_eq!(find_uncacheable_pat_index(u64::MAX), None);
    }

    #[test]
    fn finds_a_write_back_pat_entry_without_assuming_its_index() {
        const DEFAULT_PAT: u64 = 0x0007_0406_0007_0406;
        assert_eq!(find_write_back_pat_index(DEFAULT_PAT), Some(0));
        assert_eq!(find_write_back_pat_index(u64::MAX), None);
        assert_eq!(find_write_back_pat_index(0x0607_0707_0707_0707), Some(7));
    }

    #[test]
    fn unmaps_two_mib_huge_pages_without_touching_neighbor_mappings() {
        let mut mapper = mapper(true);
        let va = 0xffff_9000_0020_0000;
        let pa = 0x2000_0000;
        mapper
            .map_2m(va, pa, PageFlags::KERNEL_READ_WRITE_NO_EXECUTE)
            .unwrap();
        mapper
            .map_2m(
                va + HUGE_2M_PAGE_SIZE,
                pa + HUGE_2M_PAGE_SIZE,
                PageFlags::KERNEL_READ_WRITE,
            )
            .unwrap();

        assert_eq!(mapper.unmap_2m(va), Ok(pa));
        assert_eq!(mapper.translate(va), Err(MapError::NotMapped));
        assert_eq!(
            mapper
                .translate(va + HUGE_2M_PAGE_SIZE)
                .unwrap()
                .physical_address,
            pa + HUGE_2M_PAGE_SIZE
        );
        assert_eq!(mapper.unmap_2m(va), Err(MapError::NotMapped));
        assert_eq!(
            mapper.unmap_2m(va + PAGE_SIZE),
            Err(MapError::MisalignedAddress)
        );
    }

    #[test]
    fn rejects_invalid_two_mib_mapping_parameters() {
        let mut mapper = mapper(false);
        let va = 0xffff_9000_0020_0000;
        let flags = PageFlags::KERNEL_READ_WRITE;
        assert_eq!(
            mapper.map_2m(va + PAGE_SIZE, 0x2000_0000, flags),
            Err(MapError::MisalignedAddress)
        );
        assert_eq!(
            mapper.map_2m(va, 0x2000_1000, flags),
            Err(MapError::MisalignedAddress)
        );
        assert_eq!(
            mapper.map_2m(va, 1 << 48, flags),
            Err(MapError::PhysicalAddressOutOfRange)
        );
        assert_eq!(
            mapper.map_2m(va, 0x2000_0000, PageFlags::NO_EXECUTE),
            Err(MapError::UnsupportedNx)
        );
        assert_eq!(
            mapper.map_2m(0x0000_8000_0000_0000, 0x2000_0000, flags),
            Err(MapError::NonCanonicalAddress)
        );
    }

    #[test]
    fn huge_mapping_cannot_replace_a_smaller_existing_mapping() {
        let mut mapper = mapper(true);
        let va = 0xffff_9000_0020_0000;
        mapper
            .map_4k(va, 0x9000, PageFlags::KERNEL_READ_WRITE)
            .unwrap();
        assert_eq!(
            mapper.map_2m(va, 0x2000_0000, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(mapper.translate(va).unwrap().physical_address, 0x9000);
        assert_eq!(mapper.unmap_2m(va), Err(MapError::HugePageConflict));
    }

    #[test]
    fn user_pages_are_restricted_to_the_lower_canonical_half() {
        let mut mapper = mapper(true);
        let high = 0xffff_9000_0000_0000;
        let user_flags = PageFlags::USER_READ_WRITE;
        assert_eq!(
            mapper.map_4k(high, 0x9000, user_flags),
            Err(MapError::UserAddressOutOfRange)
        );
        assert_eq!(
            mapper.map_2m(high, 0x2000_0000, user_flags),
            Err(MapError::UserAddressOutOfRange)
        );

        mapper
            .map_4k(high, 0x9000, PageFlags::KERNEL_READ_WRITE)
            .unwrap();
        assert_eq!(
            mapper.protect_4k(high, PageFlags::USER_READ_ONLY),
            Err(MapError::UserAddressOutOfRange)
        );
        let translated = mapper.translate(high).unwrap();
        assert!(translated.flags.contains(PageFlags::KERNEL_READ_WRITE));
        assert!(!translated.flags.contains(PageFlags::USER_READ_ONLY));

        let low = 0x0000_4000_0000_0000;
        mapper.map_2m(low, 0x4000_0000, user_flags).unwrap();
        assert!(
            mapper
                .translate(low)
                .unwrap()
                .flags
                .contains(PageFlags::USER_READ_ONLY)
        );
    }

    #[test]
    fn changes_page_permissions_without_changing_the_physical_mapping() {
        let mut mapper = mapper(true);
        let virtual_address = 0xffff_8000_1234_5000;
        let physical_address = 0x1234_5000;
        mapper
            .map_4k(
                virtual_address,
                physical_address,
                PageFlags::KERNEL_READ_WRITE,
            )
            .unwrap();
        mapper
            .protect_4k(virtual_address, PageFlags::KERNEL_READ_ONLY_NO_EXECUTE)
            .unwrap();

        let translated = mapper.translate(virtual_address).unwrap();
        assert_eq!(translated.physical_address, physical_address);
        assert!(!translated.flags.contains(PageFlags::KERNEL_READ_WRITE));
        assert!(translated.flags.contains(PageFlags::NO_EXECUTE));
    }

    #[test]
    fn protecting_one_page_splits_a_huge_mapping_and_preserves_neighbors() {
        let mut memory = FakeMemory {
            tables: Box::new([PageTable::zeroed(); 16]),
            next: 4,
        };
        memory.tables[1].entries[0] = 0x2000 | PRESENT | WRITABLE;
        memory.tables[2].entries[1] = 0x3000 | PRESENT | WRITABLE;
        memory.tables[3].entries[0] = 0x4000_0000 | PRESENT | WRITABLE | HUGE_PAGE | PAGE_SIZE;
        // SAFETY: root and lower-level tables are live in the fake table arena.
        let mut mapper = unsafe { Mapper::new(0x1000, 48, true, memory).unwrap() };
        let target = 0x4000_1000;
        mapper
            .protect_4k(target, PageFlags::KERNEL_READ_WRITE_NO_EXECUTE)
            .unwrap();
        let protected = mapper.translate(target).unwrap();
        assert_eq!(protected.physical_address, target);
        assert_eq!(protected.page_size, PAGE_SIZE);
        assert!(protected.flags.contains(PageFlags::NO_EXECUTE));

        let neighbor = mapper.translate(target + PAGE_SIZE).unwrap();
        assert_eq!(neighbor.physical_address, target + PAGE_SIZE);
        assert_eq!(neighbor.page_size, PAGE_SIZE);
        assert!(neighbor.flags.contains(PageFlags::KERNEL_READ_WRITE));
        assert!(!neighbor.flags.contains(PageFlags::NO_EXECUTE));
    }

    #[test]
    fn translation_reports_effective_parent_permissions() {
        let mut mapper = mapper(true);
        let va = 0xffff_9000_0000_0000;
        mapper
            .map_4k(va, 0x9000, PageFlags::KERNEL_READ_WRITE)
            .unwrap();
        let indices = PageIndices::from_virtual(va).unwrap();
        mapper.memory.tables[1].entries[indices.pml4] &= !WRITABLE;
        let translated = mapper.translate(va).unwrap();
        assert!(!translated.flags.contains(PageFlags::KERNEL_READ_WRITE));
    }

    #[test]
    fn translation_reports_effective_user_and_nx_parent_permissions() {
        let mut mapper = mapper(true);
        let va = 0x0000_4000_0000_0000;
        mapper
            .map_4k(va, 0x9000, PageFlags::USER_READ_WRITE)
            .unwrap();
        let indices = PageIndices::from_virtual(va).unwrap();
        mapper.memory.tables[1].entries[indices.pml4] &= !USER;
        mapper.memory.tables[2].entries[indices.pdpt] |= NO_EXECUTE;

        let translated = mapper.translate(va).unwrap();
        assert!(!translated.flags.contains(PageFlags::USER_READ_ONLY));
        assert!(translated.flags.contains(PageFlags::KERNEL_READ_WRITE));
        assert!(translated.flags.contains(PageFlags::NO_EXECUTE));
    }

    #[test]
    fn translation_rejects_nx_entries_when_cpu_does_not_support_nx() {
        let mut mapper = mapper(false);
        let va = 0xffff_9000_0000_0000;
        mapper
            .map_4k(va, 0x9000, PageFlags::KERNEL_READ_WRITE)
            .unwrap();
        let pml4_index = PageIndices::from_virtual(va).unwrap().pml4;
        mapper.memory.tables[1].entries[pml4_index] |= NO_EXECUTE;
        assert_eq!(mapper.translate(va), Err(MapError::UnsupportedNx));
    }

    #[test]
    fn refuses_to_relax_a_shared_parent_for_user_mapping() {
        let mut mapper = mapper(true);
        let kernel_va = 0x0000_4000_0000_0000;
        mapper
            .map_4k(kernel_va, 0x9000, PageFlags::KERNEL_READ_WRITE)
            .unwrap();
        let user_va = kernel_va + (1 << 30);
        assert_eq!(
            mapper.map_4k(user_va, 0xa000, PageFlags::USER_READ_WRITE),
            Err(MapError::PermissionConflict)
        );
        assert_eq!(mapper.translate(user_va), Err(MapError::NotMapped));
        assert!(
            !mapper
                .translate(kernel_va)
                .unwrap()
                .flags
                .contains(PageFlags::USER_READ_ONLY)
        );
    }

    #[test]
    fn refuses_to_make_a_page_writable_through_a_read_only_parent() {
        let mut mapper = mapper(true);
        let va = 0xffff_9000_0000_0000;
        mapper
            .map_4k(va, 0x9000, PageFlags::KERNEL_READ_WRITE)
            .unwrap();
        let pml4_index = PageIndices::from_virtual(va).unwrap().pml4;
        mapper.memory.tables[1].entries[pml4_index] &= !WRITABLE;
        assert_eq!(
            mapper.protect_4k(va, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::PermissionConflict)
        );
        assert!(
            !mapper
                .translate(va)
                .unwrap()
                .flags
                .contains(PageFlags::KERNEL_READ_WRITE)
        );
    }

    #[test]
    fn rejects_overwrite_alignment_and_unsupported_nx() {
        let mut mapper = mapper(false);
        let va = 0xffff_9000_0000_0000;
        mapper
            .map_4k(va, 0x4000, PageFlags::KERNEL_READ_WRITE)
            .unwrap();
        assert_eq!(
            mapper.map_4k(va, 0x5000, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(
            mapper.map_4k(va + 1, 0x6000, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::MisalignedAddress)
        );
        assert_eq!(
            mapper.map_4k(va + PAGE_SIZE, 0x7000, PageFlags::NO_EXECUTE),
            Err(MapError::UnsupportedNx)
        );
        assert_eq!(
            mapper.map_4k(va + PAGE_SIZE, 1 << 48, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::PhysicalAddressOutOfRange)
        );
    }

    #[test]
    fn translates_existing_huge_pages() {
        let mut mapper = mapper(true);
        let va = 0x4000_0000;
        mapper.memory.tables[1].entries[0] = 0x2000 | PRESENT | WRITABLE;
        mapper.memory.tables[2].entries[1] = 0x3000 | PRESENT | WRITABLE;
        mapper.memory.tables[3].entries[0] =
            0x2000_0000 | PRESENT | WRITABLE | HUGE_PAGE | PAGE_SIZE;
        let translated = mapper.translate(va + 0x12345).unwrap();
        assert_eq!(translated.physical_address, 0x2001_2345);
        assert_eq!(translated.page_size, 1 << 21);
        assert_eq!(mapper.unmap_4k(va), Err(MapError::HugePageConflict));
    }

    #[test]
    fn mapping_inside_a_huge_page_splits_it_without_losing_neighbors() {
        let mut memory = FakeMemory {
            tables: Box::new([PageTable::zeroed(); 16]),
            next: 2,
        };
        memory.tables[1].entries[0] = 0x2000 | PRESENT | WRITABLE;
        memory.tables[2].entries[0] = 0x4000_0000 | PRESENT | WRITABLE | HUGE_PAGE | PAGE_SIZE;
        // SAFETY: root and huge leaf tables are live in the test arena.
        let mut mapper = unsafe { Mapper::new(0x1000, 48, true, memory).unwrap() };
        let target = 0x1234_5000;
        let neighbor = target + PAGE_SIZE;
        mapper
            .map_4k(
                target,
                0x9000_0000,
                PageFlags::KERNEL_READ_WRITE | PageFlags::NO_EXECUTE,
            )
            .unwrap();
        let mapped = mapper.translate(target).unwrap();
        assert_eq!(mapped.physical_address, 0x9000_0000);
        assert!(mapped.flags.contains(PageFlags::NO_EXECUTE));
        let preserved = mapper.translate(neighbor).unwrap();
        assert_eq!(preserved.physical_address, 0x5234_6000);
        assert!(!preserved.flags.contains(PageFlags::NO_EXECUTE));
    }

    #[test]
    fn malformed_table_address_is_reported_without_dereferencing_it() {
        let mut mapper = mapper(true);
        let va = 0x0000_1234_0000_0000;
        let index = PageIndices::from_virtual(va).unwrap().pml4;
        mapper.memory.tables[1].entries[index] = (1 << 48) | PRESENT | WRITABLE;
        assert_eq!(mapper.translate(va), Err(MapError::MalformedTableEntry));
    }

    #[test]
    fn cloned_root_preserves_existing_virtual_mappings() {
        let mut memory = FakeMemory {
            tables: Box::new([PageTable::zeroed(); 16]),
            next: 8,
        };
        memory.tables[1].entries[0] = 0x3000 | PRESENT | WRITABLE;
        memory.tables[3].entries[0] = 0x4000 | PRESENT | WRITABLE;
        memory.tables[4].entries[0] = 0x5000 | PRESENT | WRITABLE;
        memory.tables[5].entries[7] = 0x9000 | PRESENT | WRITABLE;
        // SAFETY: source root and descendants are valid tables in the fake arena.
        let mut cloned = unsafe { Mapper::clone_root_from(0x1000, 48, true, memory).unwrap() };
        assert_eq!(cloned.root_frame(), 0x9000);
        assert_eq!(
            cloned.translate(7 * PAGE_SIZE).unwrap().physical_address,
            0x9000
        );
    }

    #[test]
    fn clone_rejects_nx_entries_when_cpu_does_not_support_nx() {
        let mut memory = FakeMemory {
            tables: Box::new([PageTable::zeroed(); 16]),
            next: 1,
        };
        memory.tables[1].entries[0] = 0x2000 | PRESENT | WRITABLE | NO_EXECUTE;
        // SAFETY: source root and the referenced child table live in the test arena.
        assert_eq!(
            unsafe { Mapper::clone_root_from(0x1000, 48, false, memory) }.err(),
            Some(MapError::UnsupportedNx)
        );
    }

    #[test]
    fn cloned_root_retargets_recursive_pml4_entry() {
        let mut memory = FakeMemory {
            tables: Box::new([PageTable::zeroed(); 16]),
            next: 1,
        };
        memory.tables[1].entries[510] = 0x1000 | PRESENT | WRITABLE;
        // SAFETY: source root is a live table in the test arena.
        let mut cloned = unsafe { Mapper::clone_root_from(0x1000, 48, true, memory).unwrap() };
        assert_eq!(cloned.root_frame(), 0x2000);
        let recursive = 0xffff_ff7f_bfdfe000;
        let translated = cloned.translate(recursive).unwrap();
        assert_eq!(translated.physical_address, cloned.root_frame());
        let recursive_huge = recursive & !(HUGE_2M_PAGE_SIZE - 1);
        assert_eq!(
            cloned.map_4k(recursive, 0x9000, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::RecursiveMapping)
        );
        assert_eq!(
            cloned.map_2m(recursive_huge, 0x2000_0000, PageFlags::KERNEL_READ_WRITE),
            Err(MapError::RecursiveMapping)
        );
        assert_eq!(cloned.unmap_4k(recursive), Err(MapError::RecursiveMapping));
        assert_eq!(
            cloned.unmap_2m(recursive_huge),
            Err(MapError::RecursiveMapping)
        );
        assert_eq!(
            cloned.protect_4k(recursive, PageFlags::KERNEL_READ_ONLY),
            Err(MapError::RecursiveMapping)
        );
    }

    #[test]
    fn cloned_root_preserves_one_gib_huge_mapping() {
        let mut memory = FakeMemory {
            tables: Box::new([PageTable::zeroed(); 16]),
            next: 8,
        };
        memory.tables[1].entries[0] = 0x3000 | PRESENT | WRITABLE;
        memory.tables[3].entries[1] = 0x4000_0000 | PRESENT | WRITABLE | HUGE_PAGE | PAGE_SIZE;
        // SAFETY: source root and PDPT are valid tables in the fake arena.
        let mut cloned = unsafe { Mapper::clone_root_from(0x1000, 48, true, memory).unwrap() };
        let translated = cloned.translate(0x4000_0123).unwrap();
        assert_eq!(translated.physical_address, 0x4000_0123);
        assert_eq!(translated.page_size, 1 << 30);
    }

    #[test]
    fn parent_tables_are_user_accessible_for_user_leaves() {
        let mut mapper = mapper(true);
        let va = 0x0000_4000_0000_0000;
        mapper
            .map_4k(va, 0x8000, PageFlags::USER_READ_ONLY)
            .unwrap();
        let translated = mapper.translate(va).unwrap();
        assert!(translated.flags.contains(PageFlags::USER_READ_ONLY));
        assert!(!translated.flags.contains(PageFlags::KERNEL_READ_WRITE));
    }
}
