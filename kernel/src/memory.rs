//! Validation of the final UEFI memory map and setup of the physical allocator.
use crate::frame_allocator::{FRAME_SIZE, FrameAllocator, FrameError};
use crate::sync::SpinMutex;
use core::ptr;
use egl_format::{
    BOOT_INFO_HAS_FRAME_BITMAP, BOOT_INFO_HAS_MEMORY_MAP, BOOT_INFO_SIZE, BOOT_INFO_VERSION,
    BootInfo,
};

const UEFI_CONVENTIONAL_MEMORY: u32 = 7;
const UEFI_ACPI_RECLAIM_MEMORY: u32 = 9;
const UEFI_ACPI_NVS_MEMORY: u32 = 10;
const UEFI_MEMORY_MAPPED_IO: u32 = 11;
const MIN_DESCRIPTOR_SIZE: u64 = 40;
const MAX_DESCRIPTOR_SIZE: u64 = 4096;
const MAX_MAP_SIZE: u64 = 64 * 1024 * 1024;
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
    _attributes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub descriptors: usize,
    pub usable_bytes: u64,
    pub frame_count: u64,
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
