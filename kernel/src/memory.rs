//! Validation of the final UEFI memory map and setup of the physical allocator.
use crate::sync::SpinMutex;
use crate::{
    frame_allocator::{FRAME_SIZE, FrameAllocator, FrameError},
    paging::find_pat_index_for_memory_type,
};
use core::ptr;
use egl_format::{
    BOOT_INFO_HAS_FRAME_BITMAP, BOOT_INFO_HAS_MEMORY_MAP, BOOT_INFO_SIZE, BOOT_INFO_VERSION,
    BootInfo,
};

const UEFI_CONVENTIONAL_MEMORY: u32 = 7;
const UEFI_ACPI_RECLAIM_MEMORY: u32 = 9;
const UEFI_ACPI_NVS_MEMORY: u32 = 10;
const UEFI_MEMORY_MAPPED_IO: u32 = 11;
const UEFI_LOADER_DATA_MEMORY: u32 = 2;
const UEFI_MEMORY_UC: u64 = 1 << 0;
const UEFI_MEMORY_WC: u64 = 1 << 1;
const UEFI_MEMORY_WT: u64 = 1 << 2;
const UEFI_MEMORY_WB: u64 = 1 << 3;
const UEFI_MEMORY_UCE: u64 = 1 << 4;
const UEFI_CACHE_ATTRIBUTES: u64 =
    UEFI_MEMORY_UC | UEFI_MEMORY_WC | UEFI_MEMORY_WT | UEFI_MEMORY_WB | UEFI_MEMORY_UCE;
const MIN_DESCRIPTOR_SIZE: u64 = 40;
const MAX_DESCRIPTOR_SIZE: u64 = 4096;
const MAX_MAP_SIZE: u64 = 64 * 1024 * 1024;
const MAX_NONOVERLAP_VALIDATION_DESCRIPTORS: usize = 4096;
const WORD_BITS: u64 = u64::BITS as u64;
const UEFI_MEMORY_DESCRIPTOR_VERSION: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct UefiMemoryDescriptor {
    kind: u32,
    _padding: u32,
    physical_start: u64,
    _virtual_start: u64,
    pages: u64,
    attributes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub descriptors: usize,
    pub usable_bytes: u64,
    pub frame_count: u64,
}

/// A validated, half-open physical range from a UEFI ConventionalMemory
/// descriptor. Its cache attributes are retained for constructing aliases
/// without assuming a default memory type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhysicalRange {
    pub start: u64,
    pub end: u64,
    pub attributes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CachePolicy {
    Uncacheable,
    WriteCombining,
    WriteThrough,
    WriteBack,
}

/// Decode UEFI cacheability attributes, rejecting missing or contradictory
/// cache policies instead of guessing a memory type.
pub fn cache_policy_from_uefi_attributes(attributes: u64) -> Result<CachePolicy, MapError> {
    match attributes & UEFI_CACHE_ATTRIBUTES {
        UEFI_MEMORY_UC | UEFI_MEMORY_UCE => Ok(CachePolicy::Uncacheable),
        UEFI_MEMORY_WC => Ok(CachePolicy::WriteCombining),
        UEFI_MEMORY_WT => Ok(CachePolicy::WriteThrough),
        UEFI_MEMORY_WB => Ok(CachePolicy::WriteBack),
        _ => Err(MapError::UnsupportedCacheType),
    }
}

/// Resolve a UEFI cache policy to an existing PAT entry without assuming the
/// firmware's PAT layout or an index for any memory type.
pub fn pat_index_for_uefi_attributes(attributes: u64, pat_msr: u64) -> Result<u8, MapError> {
    let memory_type = match cache_policy_from_uefi_attributes(attributes)? {
        CachePolicy::Uncacheable => 0,
        CachePolicy::WriteCombining => 1,
        CachePolicy::WriteThrough => 4,
        CachePolicy::WriteBack => 6,
    };
    find_pat_index_for_memory_type(pat_msr, memory_type).ok_or(MapError::UnsupportedCacheType)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError {
    Missing,
    InvalidSize,
    InvalidAddress,
    InvalidDescriptor,
    InvalidBitmap,
    InvalidPhysicalWidth,
    AlreadyInitialized,
    AllocatorUnavailable,
    UnsupportedCacheType,
    Overflow,
    FrameAllocator(FrameError),
}

static FRAME_ALLOCATOR: SpinMutex<Option<FrameAllocator<'static>>> = SpinMutex::new(None);

pub fn summarize(info: &BootInfo) -> Result<Summary, MapError> {
    if info.version != BOOT_INFO_VERSION
        || info.size < BOOT_INFO_SIZE
        || info.memory_descriptor_version != UEFI_MEMORY_DESCRIPTOR_VERSION
    {
        return Err(MapError::InvalidSize);
    }
    let (address, stride, count) = validated_map(info)?;
    let mut usable_bytes = 0u64;
    let mut highest_conventional_end = 0u64;
    for index in 0..count {
        let descriptor = read_descriptor(address, stride, index)?;
        let bytes = descriptor
            .pages
            .checked_mul(FRAME_SIZE)
            .ok_or(MapError::Overflow)?;
        let end = descriptor
            .physical_start
            .checked_add(bytes)
            .ok_or(MapError::Overflow)?;
        if descriptor.kind == UEFI_CONVENTIONAL_MEMORY {
            usable_bytes = usable_bytes.checked_add(bytes).ok_or(MapError::Overflow)?;
            highest_conventional_end = highest_conventional_end.max(end);
        }
    }

    Ok(Summary {
        descriptors: count,
        usable_bytes,
        frame_count: highest_conventional_end / FRAME_SIZE,
    })
}

/// Visit ConventionalMemory ranges after validating the complete UEFI map.
/// Descriptors may appear in any order but must not overlap. Validation is
/// bounded to avoid untrusted maps causing excessive quadratic work; malformed
/// maps are rejected before the callback runs. A callback error can occur
/// after earlier ranges were visited, so callers that mutate page tables must
/// build into a private root and discard it if visitation fails.
pub fn for_each_conventional_range(
    info: &BootInfo,
    mut visit: impl FnMut(PhysicalRange) -> Result<(), MapError>,
) -> Result<(), MapError> {
    summarize(info)?;
    let (address, stride, count) = validated_map(info)?;
    if count > MAX_NONOVERLAP_VALIDATION_DESCRIPTORS {
        return Err(MapError::InvalidSize);
    }

    for left_index in 0..count {
        let left = read_descriptor(address, stride, left_index)?;
        let left_end = left
            .physical_start
            .checked_add(
                left.pages
                    .checked_mul(FRAME_SIZE)
                    .ok_or(MapError::Overflow)?,
            )
            .ok_or(MapError::Overflow)?;
        for right_index in left_index + 1..count {
            let right = read_descriptor(address, stride, right_index)?;
            let right_end = right
                .physical_start
                .checked_add(
                    right
                        .pages
                        .checked_mul(FRAME_SIZE)
                        .ok_or(MapError::Overflow)?,
                )
                .ok_or(MapError::Overflow)?;
            if left.physical_start < right_end && right.physical_start < left_end {
                return Err(MapError::InvalidDescriptor);
            }
        }
    }

    for index in 0..count {
        let descriptor = read_descriptor(address, stride, index)?;
        if descriptor.kind != UEFI_CONVENTIONAL_MEMORY {
            continue;
        }
        let size = descriptor
            .pages
            .checked_mul(FRAME_SIZE)
            .ok_or(MapError::Overflow)?;
        let end = descriptor
            .physical_start
            .checked_add(size)
            .ok_or(MapError::Overflow)?;
        visit(PhysicalRange {
            start: descriptor.physical_start,
            end,
            attributes: descriptor.attributes,
        })?;
    }
    Ok(())
}

/// Check that a byte range is covered by firmware-reserved descriptors rather
/// than ConventionalMemory. Reserved descriptors take precedence when a map
/// contains overlaps.
pub fn range_is_acpi_memory(info: &BootInfo, address: u64, size: u64) -> Result<bool, MapError> {
    if address == 0 || size == 0 {
        return Ok(false);
    }
    let end = address.checked_add(size).ok_or(MapError::Overflow)?;
    let (map_address, stride, count) = validated_map(info)?;
    let mut cursor = address;
    while cursor < end {
        let mut covered_end = cursor;
        for index in 0..count {
            let descriptor = read_descriptor(map_address, stride, index)?;
            if descriptor.kind != UEFI_ACPI_RECLAIM_MEMORY
                && descriptor.kind != UEFI_ACPI_NVS_MEMORY
            {
                continue;
            }
            let descriptor_size = descriptor
                .pages
                .checked_mul(FRAME_SIZE)
                .ok_or(MapError::Overflow)?;
            let descriptor_end = descriptor
                .physical_start
                .checked_add(descriptor_size)
                .ok_or(MapError::Overflow)?;
            if descriptor.physical_start <= cursor && descriptor_end > cursor {
                covered_end = covered_end.max(descriptor_end.min(end));
            }
        }
        if covered_end == cursor {
            return Ok(false);
        }
        cursor = covered_end;
    }
    Ok(true)
}

/// Verify that one page is fully covered by UEFI LoaderData and does not
/// overlap a descriptor of another memory type.
pub fn is_loader_data_page(info: &BootInfo, address: u64) -> Result<bool, MapError> {
    if address == 0 {
        return Ok(false);
    }
    if !address.is_multiple_of(FRAME_SIZE) {
        return Err(MapError::InvalidAddress);
    }
    let end = address.checked_add(FRAME_SIZE).ok_or(MapError::Overflow)?;
    let (map_address, stride, count) = validated_map(info)?;
    let mut loader_data_covers_page = false;
    for index in 0..count {
        let descriptor = read_descriptor(map_address, stride, index)?;
        let descriptor_size = descriptor
            .pages
            .checked_mul(FRAME_SIZE)
            .ok_or(MapError::Overflow)?;
        let descriptor_end = descriptor
            .physical_start
            .checked_add(descriptor_size)
            .ok_or(MapError::Overflow)?;
        if descriptor.kind != UEFI_LOADER_DATA_MEMORY
            && address < descriptor_end
            && descriptor.physical_start < end
        {
            return Ok(false);
        }
        if descriptor.kind == UEFI_LOADER_DATA_MEMORY
            && descriptor.physical_start <= address
            && descriptor_end >= end
        {
            loader_data_covers_page = true;
        }
    }
    Ok(loader_data_covers_page)
}

/// Check whether a physical byte range overlaps memory that the allocator may
/// use as ordinary RAM. MMIO mappings must never retag conventional frames.
pub fn range_overlaps_conventional_memory(
    info: &BootInfo,
    address: u64,
    size: u64,
) -> Result<bool, MapError> {
    if size == 0 {
        return Ok(false);
    }
    let end = address.checked_add(size).ok_or(MapError::Overflow)?;
    let (map_address, stride, count) = validated_map(info)?;
    for index in 0..count {
        let descriptor = read_descriptor(map_address, stride, index)?;
        if descriptor.kind != UEFI_CONVENTIONAL_MEMORY {
            continue;
        }
        let descriptor_size = descriptor
            .pages
            .checked_mul(FRAME_SIZE)
            .ok_or(MapError::Overflow)?;
        let descriptor_end = descriptor
            .physical_start
            .checked_add(descriptor_size)
            .ok_or(MapError::Overflow)?;
        if address < descriptor_end && descriptor.physical_start < end {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Verify that a physical range is fully covered by UEFI MMIO descriptors.
/// ACPI supplies the device address; the memory map confirms that firmware did
/// not describe the same range as ordinary or reserved system RAM.
pub fn range_is_mmio_memory(info: &BootInfo, address: u64, size: u64) -> Result<bool, MapError> {
    if address == 0 || size == 0 {
        return Ok(false);
    }
    let end = address.checked_add(size).ok_or(MapError::Overflow)?;
    let (map_address, stride, count) = validated_map(info)?;
    for index in 0..count {
        let descriptor = read_descriptor(map_address, stride, index)?;
        if descriptor.kind == UEFI_MEMORY_MAPPED_IO {
            continue;
        }
        let descriptor_size = descriptor
            .pages
            .checked_mul(FRAME_SIZE)
            .ok_or(MapError::Overflow)?;
        let descriptor_end = descriptor
            .physical_start
            .checked_add(descriptor_size)
            .ok_or(MapError::Overflow)?;
        if address < descriptor_end && descriptor.physical_start < end {
            return Ok(false);
        }
    }
    let mut cursor = address;
    while cursor < end {
        let mut covered_end = cursor;
        for index in 0..count {
            let descriptor = read_descriptor(map_address, stride, index)?;
            if descriptor.kind != UEFI_MEMORY_MAPPED_IO {
                continue;
            }
            let descriptor_size = descriptor
                .pages
                .checked_mul(FRAME_SIZE)
                .ok_or(MapError::Overflow)?;
            let descriptor_end = descriptor
                .physical_start
                .checked_add(descriptor_size)
                .ok_or(MapError::Overflow)?;
            if descriptor.physical_start <= cursor && descriptor_end > cursor {
                covered_end = covered_end.max(descriptor_end.min(end));
            }
        }
        if covered_end == cursor {
            return Ok(false);
        }
        cursor = covered_end;
    }
    Ok(true)
}

/// Construct the long-lived physical allocator over the bitmap pages reserved
/// by the UEFI loader. The final UEFI map is authoritative: every bitmap bit is
/// initially reserved and only ConventionalMemory ranges are released.
///
/// # Safety
/// The loader must provide an exclusively owned, writable, identity-mapped
/// bitmap allocation that remains mapped for the kernel's lifetime.
pub unsafe fn initialize_frame_allocator(
    info: &BootInfo,
    physical_bits: u8,
) -> Result<FrameAllocator<'static>, MapError> {
    if info.flags & BOOT_INFO_HAS_FRAME_BITMAP == 0 {
        return Err(MapError::InvalidBitmap);
    }
    let summary = summarize(info)?;
    if summary.frame_count == 0 || info.frame_count < summary.frame_count {
        return Err(MapError::InvalidBitmap);
    }
    let usable_frame_count = physical_frame_limit(info.frame_count, physical_bits)?;
    let bitmap_words_u64 = info.frame_count.div_ceil(WORD_BITS);
    let bitmap_words = usize::try_from(bitmap_words_u64).map_err(|_| MapError::InvalidBitmap)?;
    let allocator_words = usize::try_from(usable_frame_count.div_ceil(WORD_BITS))
        .map_err(|_| MapError::InvalidBitmap)?;
    let bitmap_bytes = bitmap_words_u64
        .checked_mul(2)
        .and_then(|count| count.checked_mul(core::mem::size_of::<u64>() as u64))
        .ok_or(MapError::Overflow)?;
    let address =
        usize::try_from(info.frame_bitmap_address).map_err(|_| MapError::InvalidAddress)?;
    let allocation_bytes =
        usize::try_from(info.frame_bitmap_bytes).map_err(|_| MapError::InvalidBitmap)?;
    if address == 0
        || !address.is_multiple_of(FRAME_SIZE as usize)
        || !info.frame_bitmap_bytes.is_multiple_of(FRAME_SIZE)
        || info.frame_bitmap_bytes < bitmap_bytes
        || info
            .frame_bitmap_address
            .checked_add(info.frame_bitmap_bytes)
            .is_none()
        || address.checked_add(allocation_bytes).is_none()
    {
        return Err(MapError::InvalidBitmap);
    }

    let (map_address, stride, count) = validated_map(info)?;
    let (map_start, map_end) = map_address_range(info)?;
    let bitmap_end = address
        .checked_add(allocation_bytes)
        .ok_or(MapError::Overflow)?;
    if address < map_end && map_start < bitmap_end {
        return Err(MapError::InvalidBitmap);
    }

    // SAFETY: the loader contract above guarantees a live, writable allocation;
    // checked sizing proves both slices fit within its reserved byte extent.
    let reserved = unsafe { core::slice::from_raw_parts_mut(address as *mut u64, allocator_words) };
    // SAFETY: the second bitmap begins immediately after the first and has the
    // same validated word count; the two mutable slices do not overlap.
    let allocated = unsafe {
        core::slice::from_raw_parts_mut((address as *mut u64).add(bitmap_words), allocator_words)
    };
    let mut allocator = FrameAllocator::new(reserved, allocated, usable_frame_count)
        .map_err(MapError::FrameAllocator)?;

    for index in 0..count {
        let descriptor = read_descriptor(map_address, stride, index)?;
        if descriptor.kind != UEFI_CONVENTIONAL_MEMORY {
            continue;
        }
        let mut first_frame = descriptor.physical_start / FRAME_SIZE;
        if first_frame >= usable_frame_count {
            continue;
        }
        let mut frame_count = descriptor.pages.min(usable_frame_count - first_frame);
        // Keep the null page unavailable even if unusual firmware describes it
        // as conventional memory.
        if first_frame == 0 {
            first_frame = 1;
            frame_count = frame_count
                .checked_sub(1)
                .ok_or(MapError::InvalidDescriptor)?;
            if frame_count == 0 {
                continue;
            }
        }
        allocator
            .make_available(first_frame, frame_count)
            .map_err(MapError::FrameAllocator)?;
    }

    // Reserved descriptors take precedence over ConventionalMemory if a
    // malformed firmware map overlaps entries. Keep such frames unavailable.
    for index in 0..count {
        let descriptor = read_descriptor(map_address, stride, index)?;
        if descriptor.kind == UEFI_CONVENTIONAL_MEMORY {
            continue;
        }
        let first_frame = descriptor.physical_start / FRAME_SIZE;
        if first_frame >= usable_frame_count {
            continue;
        }
        let frame_count = descriptor.pages.min(usable_frame_count - first_frame);
        allocator
            .reserve_unavailable_range(first_frame, frame_count)
            .map_err(MapError::FrameAllocator)?;
    }
    Ok(allocator)
}

/// Initialize the shared physical allocator once, using the loader's persistent
/// bitmap reservation.
///
/// # Safety
/// The loader must provide a live, exclusive, writable bitmap allocation that
/// remains mapped for the kernel's lifetime.
pub unsafe fn initialize_global_frame_allocator(
    info: &BootInfo,
    physical_bits: u8,
) -> Result<(), MapError> {
    let mut global = FRAME_ALLOCATOR.lock_irqsave();
    if global.is_some() {
        return Err(MapError::AlreadyInitialized);
    }
    // SAFETY: the caller promises valid, exclusive loader-owned bitmap storage;
    // the lock guarantees no other initializer can create overlapping slices.
    let allocator = unsafe { initialize_frame_allocator(info, physical_bits)? };
    *global = Some(allocator);
    Ok(())
}

pub fn available_frames() -> Result<u64, MapError> {
    FRAME_ALLOCATOR
        .lock_irqsave()
        .as_ref()
        .map(FrameAllocator::available_frames)
        .ok_or(MapError::AllocatorUnavailable)
}

pub fn allocate_frame() -> Result<Option<u64>, MapError> {
    FRAME_ALLOCATOR
        .lock_irqsave()
        .as_mut()
        .map(|allocator| allocator.allocate_frame())
        .ok_or(MapError::AllocatorUnavailable)
}

/// Allocate a physically contiguous frame range with a power-of-two alignment.
pub fn allocate_frames(count: u64, alignment_frames: u64) -> Result<Option<u64>, MapError> {
    FRAME_ALLOCATOR
        .lock_irqsave()
        .as_mut()
        .ok_or(MapError::AllocatorUnavailable)?
        .allocate_frames(count, alignment_frames)
        .map_err(MapError::FrameAllocator)
}

pub fn free_frame(address: u64) -> Result<(), MapError> {
    FRAME_ALLOCATOR
        .lock_irqsave()
        .as_mut()
        .ok_or(MapError::AllocatorUnavailable)?
        .free_frame(address)
        .map_err(MapError::FrameAllocator)
}

/// Free a previously allocated physically contiguous frame range.
pub fn free_frames(address: u64, count: u64) -> Result<(), MapError> {
    FRAME_ALLOCATOR
        .lock_irqsave()
        .as_mut()
        .ok_or(MapError::AllocatorUnavailable)?
        .free_frames(address, count)
        .map_err(MapError::FrameAllocator)
}

fn validated_map(info: &BootInfo) -> Result<(usize, usize, usize), MapError> {
    if info.flags & BOOT_INFO_HAS_MEMORY_MAP == 0 {
        return Err(MapError::Missing);
    }
    let map_size = info.memory_map_size;
    let stride = info.memory_descriptor_size;
    if map_size == 0
        || map_size > MAX_MAP_SIZE
        || !(MIN_DESCRIPTOR_SIZE..=MAX_DESCRIPTOR_SIZE).contains(&stride)
        || !map_size.is_multiple_of(stride)
    {
        return Err(MapError::InvalidSize);
    }
    let map_size = usize::try_from(map_size).map_err(|_| MapError::InvalidSize)?;
    let stride = usize::try_from(stride).map_err(|_| MapError::InvalidSize)?;
    let address = usize::try_from(info.memory_map_address).map_err(|_| MapError::InvalidAddress)?;
    if address == 0 || address.checked_add(map_size).is_none() {
        return Err(MapError::InvalidAddress);
    }
    let count = map_size.checked_div(stride).ok_or(MapError::InvalidSize)?;
    if count == 0 {
        return Err(MapError::InvalidSize);
    }
    Ok((address, stride, count))
}

fn physical_frame_limit(frame_count: u64, physical_bits: u8) -> Result<u64, MapError> {
    if !(36..=52).contains(&physical_bits) {
        return Err(MapError::InvalidPhysicalWidth);
    }
    let limit = (1u64 << physical_bits) / FRAME_SIZE;
    let frame_count = frame_count.min(limit);
    if frame_count == 0 {
        return Err(MapError::InvalidBitmap);
    }
    Ok(frame_count)
}

fn map_address_range(info: &BootInfo) -> Result<(usize, usize), MapError> {
    let (address, _, _) = validated_map(info)?;
    let size = usize::try_from(info.memory_map_size).map_err(|_| MapError::InvalidSize)?;
    let end = address.checked_add(size).ok_or(MapError::Overflow)?;
    Ok((address, end))
}

fn read_descriptor(
    address: usize,
    stride: usize,
    index: usize,
) -> Result<UefiMemoryDescriptor, MapError> {
    let offset = index.checked_mul(stride).ok_or(MapError::Overflow)?;
    let descriptor_address = address.checked_add(offset).ok_or(MapError::Overflow)?;
    // SAFETY: descriptor extent was validated against the map buffer; read_unaligned
    // handles firmware descriptor alignment and larger versioned strides.
    let descriptor =
        unsafe { ptr::read_unaligned(descriptor_address as *const UefiMemoryDescriptor) };
    if descriptor.pages == 0 || !descriptor.physical_start.is_multiple_of(FRAME_SIZE) {
        return Err(MapError::InvalidDescriptor);
    }
    descriptor
        .pages
        .checked_mul(FRAME_SIZE)
        .and_then(|bytes| descriptor.physical_start.checked_add(bytes))
        .ok_or(MapError::Overflow)?;
    Ok(descriptor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use egl_format::{
        BOOT_INFO_HAS_FRAME_BITMAP, BOOT_INFO_HAS_MEMORY_MAP, BOOT_INFO_SIZE, BOOT_INFO_VERSION,
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TestDescriptor {
        kind: u32,
        _padding: u32,
        physical_start: u64,
        virtual_start: u64,
        pages: u64,
        attributes: u64,
    }

    #[repr(align(4096))]
    struct BitmapPage {
        _storage: [u64; 512],
    }

    static mut BITMAP: BitmapPage = BitmapPage { _storage: [0; 512] };
    static mut OVERLAP_BITMAP: BitmapPage = BitmapPage { _storage: [0; 512] };

    fn boot_info(descriptor: &TestDescriptor, bitmap_address: u64) -> BootInfo {
        BootInfo {
            version: BOOT_INFO_VERSION,
            size: BOOT_INFO_SIZE,
            framebuffer_address: 0,
            framebuffer_size: 0,
            framebuffer_width: 0,
            framebuffer_height: 0,
            framebuffer_stride: 0,
            framebuffer_format: 0,
            memory_map_address: core::ptr::from_ref(descriptor) as u64,
            memory_map_size: core::mem::size_of::<TestDescriptor>() as u64,
            memory_descriptor_size: core::mem::size_of::<TestDescriptor>() as u64,
            memory_descriptor_version: UEFI_MEMORY_DESCRIPTOR_VERSION,
            frame_bitmap_address: bitmap_address,
            frame_bitmap_bytes: 4096,
            frame_count: 16,
            acpi_rsdp_address: 0,
            ap_trampoline_address: 0,
            flags: BOOT_INFO_HAS_MEMORY_MAP | BOOT_INFO_HAS_FRAME_BITMAP,
        }
    }

    #[test]
    fn initializes_only_conventional_memory_and_keeps_null_frame_reserved() {
        let descriptor = TestDescriptor {
            kind: UEFI_CONVENTIONAL_MEMORY,
            _padding: 0,
            physical_start: 0,
            virtual_start: 0,
            pages: 16,
            attributes: 0,
        };
        let bitmap_address = core::ptr::addr_of_mut!(BITMAP).cast::<u64>() as u64;
        let mut info = boot_info(&descriptor, bitmap_address);
        // UEFI may consume the highest conventional pages while allocating the
        // bitmap, so the original bitmap can legitimately cover a larger range.
        info.frame_count = 32;

        // SAFETY: the test bitmap is a separate, page-aligned static allocation
        // and the descriptor lives for the duration of this call.
        let mut allocator = unsafe { initialize_frame_allocator(&info, 48) }.unwrap();
        assert_eq!(allocator.available_frames(), 15);
        assert_eq!(allocator.allocate_frame(), Some(FRAME_SIZE));
    }

    #[test]
    fn enumerates_validated_conventional_ranges_with_cache_attributes() {
        let descriptors = [
            TestDescriptor {
                kind: 2, // LoaderData remains reserved but ordered before RAM.
                _padding: 0,
                physical_start: 0,
                virtual_start: 0,
                pages: 1,
                attributes: 0,
            },
            TestDescriptor {
                kind: UEFI_CONVENTIONAL_MEMORY,
                _padding: 0,
                physical_start: FRAME_SIZE,
                virtual_start: 0,
                pages: 4,
                attributes: 1 << 3, // EFI_MEMORY_WB
            },
            TestDescriptor {
                kind: UEFI_MEMORY_MAPPED_IO,
                _padding: 0,
                physical_start: 5 * FRAME_SIZE,
                virtual_start: 0,
                pages: 2,
                attributes: 1,
            },
        ];
        let mut info = boot_info(&descriptors[0], 0x8000);
        info.memory_map_size = core::mem::size_of_val(&descriptors) as u64;
        let mut ranges = std::vec::Vec::new();

        for_each_conventional_range(&info, |range| {
            ranges.push(range);
            Ok(())
        })
        .unwrap();

        assert_eq!(
            ranges,
            [PhysicalRange {
                start: FRAME_SIZE,
                end: 5 * FRAME_SIZE,
                attributes: 1 << 3,
            }]
        );
    }

    #[test]
    fn decodes_uefi_cache_policy_and_resolves_pat_index_without_guessing() {
        const DEFAULT_PAT: u64 = 0x0007_0406_0007_0406;
        assert_eq!(
            cache_policy_from_uefi_attributes(UEFI_MEMORY_UC),
            Ok(CachePolicy::Uncacheable)
        );
        assert_eq!(
            cache_policy_from_uefi_attributes(UEFI_MEMORY_UCE),
            Ok(CachePolicy::Uncacheable)
        );
        assert_eq!(
            cache_policy_from_uefi_attributes(UEFI_MEMORY_WC),
            Ok(CachePolicy::WriteCombining)
        );
        assert_eq!(
            cache_policy_from_uefi_attributes(UEFI_MEMORY_WT),
            Ok(CachePolicy::WriteThrough)
        );
        assert_eq!(
            cache_policy_from_uefi_attributes(UEFI_MEMORY_WB | (1 << 14)),
            Ok(CachePolicy::WriteBack)
        );
        assert_eq!(
            pat_index_for_uefi_attributes(UEFI_MEMORY_WB, DEFAULT_PAT),
            Ok(0)
        );
        assert_eq!(
            pat_index_for_uefi_attributes(UEFI_MEMORY_UC, DEFAULT_PAT),
            Ok(3)
        );
        assert_eq!(
            pat_index_for_uefi_attributes(UEFI_MEMORY_WC, DEFAULT_PAT),
            Err(MapError::UnsupportedCacheType)
        );
        assert_eq!(
            cache_policy_from_uefi_attributes(0),
            Err(MapError::UnsupportedCacheType)
        );
        assert_eq!(
            cache_policy_from_uefi_attributes(UEFI_MEMORY_WB | UEFI_MEMORY_UC),
            Err(MapError::UnsupportedCacheType)
        );
    }

    #[test]
    fn accepts_unsorted_nonoverlapping_maps_and_rejects_overlaps_before_visiting() {
        let conventional = TestDescriptor {
            kind: UEFI_CONVENTIONAL_MEMORY,
            _padding: 0,
            physical_start: 0x5000,
            virtual_start: 0,
            pages: 2,
            attributes: 1 << 3,
        };
        let reserved = TestDescriptor {
            kind: 2,
            _padding: 0,
            physical_start: 0x1000,
            virtual_start: 0,
            pages: 4,
            attributes: 0,
        };
        let unsorted = [conventional, reserved];
        let mut info = boot_info(&unsorted[0], 0x8000);
        info.memory_map_size = core::mem::size_of_val(&unsorted) as u64;
        let mut ranges = std::vec::Vec::new();
        assert_eq!(
            for_each_conventional_range(&info, |range| {
                ranges.push(range);
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(ranges[0].start, 0x5000);
        assert_eq!(ranges[0].end, 0x7000);

        let overlapping_conventional = TestDescriptor {
            physical_start: 0x2000,
            pages: 2,
            ..conventional
        };
        let overlapping = [reserved, overlapping_conventional];
        let mut info = boot_info(&overlapping[0], 0x8000);
        info.memory_map_size = core::mem::size_of_val(&overlapping) as u64;
        let mut visited = false;
        assert_eq!(
            for_each_conventional_range(&info, |_| {
                visited = true;
                Ok(())
            }),
            Err(MapError::InvalidDescriptor)
        );
        assert!(!visited);
    }

    #[test]
    fn caps_pairwise_memory_map_validation_work() {
        let descriptors: std::vec::Vec<_> = (0..=MAX_NONOVERLAP_VALIDATION_DESCRIPTORS)
            .map(|index| TestDescriptor {
                kind: 2,
                _padding: 0,
                physical_start: index as u64 * 2 * FRAME_SIZE,
                virtual_start: 0,
                pages: 1,
                attributes: 0,
            })
            .collect();
        let mut info = boot_info(&descriptors[0], 0x8000);
        info.memory_map_size = core::mem::size_of_val(descriptors.as_slice()) as u64;
        let mut visited = false;

        assert_eq!(
            for_each_conventional_range(&info, |_| {
                visited = true;
                Ok(())
            }),
            Err(MapError::InvalidSize)
        );
        assert!(!visited);
    }

    #[test]
    fn reserved_descriptors_override_overlapping_conventional_memory() {
        let descriptors = [
            TestDescriptor {
                kind: UEFI_CONVENTIONAL_MEMORY,
                _padding: 0,
                physical_start: 0,
                virtual_start: 0,
                pages: 16,
                attributes: 0,
            },
            TestDescriptor {
                kind: 2, // UEFI LoaderData
                _padding: 0,
                physical_start: 5 * FRAME_SIZE,
                virtual_start: 0,
                pages: 2,
                attributes: 0,
            },
        ];
        let bitmap_address = core::ptr::addr_of_mut!(OVERLAP_BITMAP).cast::<u64>() as u64;
        let mut info = boot_info(&descriptors[0], bitmap_address);
        info.memory_map_size = (core::mem::size_of::<TestDescriptor>() * descriptors.len()) as u64;

        // SAFETY: the descriptor array and its dedicated bitmap both remain
        // live and disjoint for the duration of allocator initialization.
        let mut allocator = unsafe { initialize_frame_allocator(&info, 48) }.unwrap();
        assert_eq!(allocator.available_frames(), 13);
        for _ in 0..4 {
            allocator.allocate_frame().unwrap();
        }
        assert_eq!(allocator.allocate_frame(), Some(7 * FRAME_SIZE));
    }

    #[test]
    fn recognizes_only_ranges_covered_by_acpi_memory_descriptors() {
        let descriptor = TestDescriptor {
            kind: 9, // UEFI ACPI reclaim memory
            _padding: 0,
            physical_start: 0x1000,
            virtual_start: 0,
            pages: 4,
            attributes: 0,
        };
        let info = boot_info(&descriptor, 0x8000);
        assert_eq!(range_is_acpi_memory(&info, 0x1800, 0x100), Ok(true));
        assert_eq!(range_is_acpi_memory(&info, 0x4fff, 2), Ok(false));
        assert_eq!(range_is_acpi_memory(&info, 0, 1), Ok(false));
    }

    #[test]
    fn recognizes_loader_data_reserved_for_the_ap_trampoline() {
        let descriptor = TestDescriptor {
            kind: UEFI_LOADER_DATA_MEMORY,
            _padding: 0,
            physical_start: 0x1000,
            virtual_start: 0,
            pages: 2,
            attributes: 0,
        };
        let info = boot_info(&descriptor, 0x8000);
        assert_eq!(is_loader_data_page(&info, 0x1000), Ok(true));
        assert_eq!(is_loader_data_page(&info, 0x2000), Ok(true));
        assert_eq!(is_loader_data_page(&info, 0x3000), Ok(false));

        let overlapping = [
            descriptor,
            TestDescriptor {
                kind: UEFI_CONVENTIONAL_MEMORY,
                _padding: 0,
                physical_start: 0x1000,
                virtual_start: 0,
                pages: 1,
                attributes: 0,
            },
        ];
        let mut overlapping_info = boot_info(&overlapping[0], 0x8000);
        overlapping_info.memory_map_size = core::mem::size_of_val(&overlapping) as u64;
        assert_eq!(is_loader_data_page(&overlapping_info, 0x1000), Ok(false));
    }

    #[test]
    fn detects_mmio_ranges_that_overlap_conventional_memory() {
        let descriptors = [
            TestDescriptor {
                kind: UEFI_CONVENTIONAL_MEMORY,
                _padding: 0,
                physical_start: 0x1000,
                virtual_start: 0,
                pages: 4,
                attributes: 0,
            },
            TestDescriptor {
                kind: 2, // UEFI LoaderData, reserved from the physical allocator.
                _padding: 0,
                physical_start: 0x5000,
                virtual_start: 0,
                pages: 2,
                attributes: 0,
            },
        ];
        let mut info = boot_info(&descriptors[0], 0x8000);
        info.memory_map_size = (core::mem::size_of_val(&descriptors)) as u64;

        assert_eq!(
            range_overlaps_conventional_memory(&info, 0x4ff0, 0x20),
            Ok(true)
        );
        assert_eq!(
            range_overlaps_conventional_memory(&info, 0x5000, 0x2000),
            Ok(false)
        );
        assert_eq!(
            range_overlaps_conventional_memory(&info, 0x8000, 0x1000),
            Ok(false)
        );
        assert_eq!(
            range_overlaps_conventional_memory(&info, u64::MAX - 3, 8),
            Err(MapError::Overflow)
        );
    }

    #[test]
    fn recognizes_only_ranges_fully_covered_by_mmio_descriptors() {
        let descriptors = [
            TestDescriptor {
                kind: 11, // UEFI MemoryMappedIO
                _padding: 0,
                physical_start: 0xfee0_0000,
                virtual_start: 0,
                pages: 1,
                attributes: 0,
            },
            TestDescriptor {
                kind: 11,
                _padding: 0,
                physical_start: 0xfec0_0000,
                virtual_start: 0,
                pages: 1,
                attributes: 0,
            },
            TestDescriptor {
                kind: 2, // A conflicting descriptor invalidates the MMIO claim.
                _padding: 0,
                physical_start: 0xfee0_0000,
                virtual_start: 0,
                pages: 1,
                attributes: 0,
            },
        ];
        let mut info = boot_info(&descriptors[0], 0x8000);
        info.memory_map_size = core::mem::size_of_val(&descriptors) as u64;

        assert_eq!(
            range_is_mmio_memory(&info, 0xfee0_0000, FRAME_SIZE),
            Ok(false)
        );
        let mut info = boot_info(&descriptors[0], 0x8000);
        info.memory_map_size = (2 * core::mem::size_of::<TestDescriptor>()) as u64;
        assert_eq!(
            range_is_mmio_memory(&info, 0xfee0_0000, FRAME_SIZE),
            Ok(true)
        );
        assert_eq!(
            range_is_mmio_memory(&info, 0xfee0_0000, FRAME_SIZE + 1),
            Ok(false)
        );
        assert_eq!(range_is_mmio_memory(&info, 0, FRAME_SIZE), Ok(false));
        assert_eq!(range_is_mmio_memory(&info, 0xfee0_0000, 0), Ok(false));
    }

    #[test]
    fn rejects_memory_descriptor_address_overflow() {
        let descriptor = TestDescriptor {
            kind: UEFI_CONVENTIONAL_MEMORY,
            _padding: 0,
            physical_start: u64::MAX & !(FRAME_SIZE - 1),
            virtual_start: 0,
            pages: 2,
            attributes: 0,
        };
        let info = boot_info(&descriptor, 0x1000);
        assert_eq!(summarize(&info), Err(MapError::Overflow));
    }

    #[test]
    fn rejects_unknown_uefi_descriptor_layout_version() {
        let descriptor = TestDescriptor {
            kind: UEFI_CONVENTIONAL_MEMORY,
            _padding: 0,
            physical_start: 0x1000,
            virtual_start: 0,
            pages: 4,
            attributes: 0,
        };
        let mut info = boot_info(&descriptor, 0x1000);
        info.memory_descriptor_version = 2;
        assert_eq!(summarize(&info), Err(MapError::InvalidSize));
    }

    #[test]
    fn rejects_incompatible_or_truncated_boot_info() {
        let descriptor = TestDescriptor {
            kind: UEFI_CONVENTIONAL_MEMORY,
            _padding: 0,
            physical_start: 0x1000,
            virtual_start: 0,
            pages: 4,
            attributes: 0,
        };
        let mut info = boot_info(&descriptor, 0x1000);
        info.version = BOOT_INFO_VERSION + 1;
        assert_eq!(summarize(&info), Err(MapError::InvalidSize));
        info.version = BOOT_INFO_VERSION;
        info.size = BOOT_INFO_SIZE - 1;
        assert_eq!(summarize(&info), Err(MapError::InvalidSize));
    }

    #[test]
    fn caps_physical_frames_to_the_cpu_address_width() {
        let architectural_limit = (1u64 << 36) / FRAME_SIZE;
        assert_eq!(
            physical_frame_limit(architectural_limit + 12, 36),
            Ok(architectural_limit)
        );
        assert_eq!(
            physical_frame_limit(64, 53),
            Err(MapError::InvalidPhysicalWidth)
        );
    }
}
