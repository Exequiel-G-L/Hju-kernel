//! Reusable 4 KiB physical-frame allocator backed by caller-owned bitmap memory.
//!
//! All frames start reserved. The kernel releases only ranges identified as
//! usable by its boot memory-map parser. This allocator is single-owner; SMP
//! callers must protect it with a lock or per-core allocator.

pub const FRAME_SIZE: u64 = 4096;
const WORD_BITS: u64 = u64::BITS as u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    Empty,
    BitmapTooSmall,
    PhysicalRangeTooLarge,
    InvalidRange,
    InvalidAlignment,
    AlreadyAvailable,
    AlreadyReserved,
    MisalignedAddress,
    DoubleFree,
    Overflow,
}

pub struct FrameAllocator<'a> {
    reserved: &'a mut [u64],
    allocated: &'a mut [u64],
    frame_count: u64,
    free_count: u64,
    search_hint: u64,
}

impl<'a> FrameAllocator<'a> {
    /// Build an allocator over `frame_count` physical frame numbers.
    /// Every frame is initially reserved; release usable memory ranges with
    /// `make_available` after applying the firmware memory map.
    pub fn new(
        reserved: &'a mut [u64],
        allocated: &'a mut [u64],
        frame_count: u64,
    ) -> Result<Self, FrameError> {
        if frame_count == 0 {
            return Err(FrameError::Empty);
        }
        let max_frames = u64::MAX / FRAME_SIZE + 1;
        if frame_count > max_frames {
            return Err(FrameError::PhysicalRangeTooLarge);
        }
        let words = frame_count / WORD_BITS + u64::from(!frame_count.is_multiple_of(WORD_BITS));
        let words = usize::try_from(words).map_err(|_| FrameError::PhysicalRangeTooLarge)?;
        if reserved.len() < words || allocated.len() < words {
            return Err(FrameError::BitmapTooSmall);
        }
        reserved[..words].fill(u64::MAX);
        allocated[..words].fill(0);
        Ok(Self {
            reserved,
            allocated,
            frame_count,
            free_count: 0,
            search_hint: 0,
        })
    }

    pub const fn frame_count(&self) -> u64 {
        self.frame_count
    }

    pub const fn available_frames(&self) -> u64 {
        self.free_count
    }

    /// Release a range reported usable by the firmware map, in frame units.
    pub fn make_available(&mut self, first_frame: u64, count: u64) -> Result<(), FrameError> {
        let end = self.checked_end(first_frame, count)?;
        let first_word = first_frame / WORD_BITS;
        let end_word = end.div_ceil(WORD_BITS);
        for word_index in first_word..end_word {
            let word =
                usize::try_from(word_index).map_err(|_| FrameError::PhysicalRangeTooLarge)?;
            let mask = word_range_mask(first_frame, end, word_index);
            let reserved = *self.reserved.get(word).ok_or(FrameError::BitmapTooSmall)?;
            let allocated = *self.allocated.get(word).ok_or(FrameError::BitmapTooSmall)?;
            if reserved & mask != mask || allocated & mask != 0 {
                return Err(FrameError::AlreadyAvailable);
            }
        }
        self.free_count = self
            .free_count
            .checked_add(count)
            .ok_or(FrameError::Overflow)?;
        for word_index in first_word..end_word {
            let word =
                usize::try_from(word_index).map_err(|_| FrameError::PhysicalRangeTooLarge)?;
            let mask = word_range_mask(first_frame, end, word_index);
            *self
                .reserved
                .get_mut(word)
                .ok_or(FrameError::BitmapTooSmall)? &= !mask;
        }
        self.search_hint = self.search_hint.min(first_frame);
        Ok(())
    }

    /// Reserve a currently free range for the kernel or a device mapping.
    pub fn reserve_range(&mut self, first_frame: u64, count: u64) -> Result<(), FrameError> {
        let end = self.checked_end(first_frame, count)?;
        let first_word = first_frame / WORD_BITS;
        let end_word = end.div_ceil(WORD_BITS);
        for word_index in first_word..end_word {
            let word =
                usize::try_from(word_index).map_err(|_| FrameError::PhysicalRangeTooLarge)?;
            let mask = word_range_mask(first_frame, end, word_index);
            let reserved = *self.reserved.get(word).ok_or(FrameError::BitmapTooSmall)?;
            let allocated = *self.allocated.get(word).ok_or(FrameError::BitmapTooSmall)?;
            if reserved & mask != 0 || allocated & mask != 0 {
                return Err(FrameError::AlreadyReserved);
            }
        }
        self.free_count = self
            .free_count
            .checked_sub(count)
            .ok_or(FrameError::Overflow)?;
        for word_index in first_word..end_word {
            let word =
                usize::try_from(word_index).map_err(|_| FrameError::PhysicalRangeTooLarge)?;
            let mask = word_range_mask(first_frame, end, word_index);
            *self
                .reserved
                .get_mut(word)
                .ok_or(FrameError::BitmapTooSmall)? |= mask;
        }
        self.search_hint = self.search_hint.min(first_frame);
        Ok(())
    }

    /// Make a range unavailable, including frames previously released by a
    /// conflicting firmware descriptor. Existing allocations remain marked
    /// allocated. This is intended for applying reserved memory-map entries.
    pub fn reserve_unavailable_range(
        &mut self,
        first_frame: u64,
        count: u64,
    ) -> Result<(), FrameError> {
        let end = self.checked_end(first_frame, count)?;
        let first_word = first_frame / WORD_BITS;
        let end_word = end.div_ceil(WORD_BITS);
        let mut newly_reserved = 0u64;
        for word_index in first_word..end_word {
            let word =
                usize::try_from(word_index).map_err(|_| FrameError::PhysicalRangeTooLarge)?;
            let mask = word_range_mask(first_frame, end, word_index);
            let reserved = *self.reserved.get(word).ok_or(FrameError::BitmapTooSmall)?;
            let allocated = *self.allocated.get(word).ok_or(FrameError::BitmapTooSmall)?;
            newly_reserved += (!reserved & !allocated & mask).count_ones() as u64;
        }
        self.free_count = self
            .free_count
            .checked_sub(newly_reserved)
            .ok_or(FrameError::Overflow)?;
        for word_index in first_word..end_word {
            let word =
                usize::try_from(word_index).map_err(|_| FrameError::PhysicalRangeTooLarge)?;
            let mask = word_range_mask(first_frame, end, word_index);
            *self
                .reserved
                .get_mut(word)
                .ok_or(FrameError::BitmapTooSmall)? |= mask;
        }
        self.search_hint = self.search_hint.min(first_frame);
        Ok(())
    }

    /// Return the lowest-address available physical frame at or after the hint.
    pub fn allocate_frame(&mut self) -> Option<u64> {
        self.allocate_frames(1, 1).ok().flatten()
    }

    /// Allocate a physically contiguous run of frames whose first frame obeys
    /// `alignment_frames`. The alignment must be a nonzero power of two.
    pub fn allocate_frames(
        &mut self,
        count: u64,
        alignment_frames: u64,
    ) -> Result<Option<u64>, FrameError> {
        if count == 0 {
            return Err(FrameError::InvalidRange);
        }
        if alignment_frames == 0 || !alignment_frames.is_power_of_two() {
            return Err(FrameError::InvalidAlignment);
        }
        if count > self.free_count || count > self.frame_count {
            return Ok(None);
        }

        let first_frame = self
            .find_free_run(self.search_hint..self.frame_count, count, alignment_frames)
            .or_else(|| self.find_free_run(0..self.frame_count, count, alignment_frames));
        let Some(first_frame) = first_frame else {
            return Ok(None);
        };
        let end = self.checked_end(first_frame, count)?;
        let free_count = self
            .free_count
            .checked_sub(count)
            .ok_or(FrameError::Overflow)?;
        let physical_address = first_frame
            .checked_mul(FRAME_SIZE)
            .ok_or(FrameError::Overflow)?;

        update_bitmap_range(self.reserved, first_frame, end, true);
        update_bitmap_range(self.allocated, first_frame, end, true);
        self.free_count = free_count;
        self.search_hint = if end == self.frame_count { 0 } else { end };
        Ok(Some(physical_address))
    }

    /// Return a previously allocated physical frame to the available set.
    pub fn free_frame(&mut self, physical_address: u64) -> Result<(), FrameError> {
        self.free_frames(physical_address, 1)
    }

    /// Free a physically contiguous run. The operation validates the whole
    /// range before changing either bitmap, so partial frees cannot occur.
    pub fn free_frames(&mut self, physical_address: u64, count: u64) -> Result<(), FrameError> {
        if !physical_address.is_multiple_of(FRAME_SIZE) {
            return Err(FrameError::MisalignedAddress);
        }
        let first_frame = physical_address / FRAME_SIZE;
        let end = self.checked_end(first_frame, count)?;
        let first_word = first_frame / WORD_BITS;
        let end_word = end.div_ceil(WORD_BITS);
        for word_index in first_word..end_word {
            let word =
                usize::try_from(word_index).map_err(|_| FrameError::PhysicalRangeTooLarge)?;
            let mask = word_range_mask(first_frame, end, word_index);
            let reserved = *self.reserved.get(word).ok_or(FrameError::BitmapTooSmall)?;
            let allocated = *self.allocated.get(word).ok_or(FrameError::BitmapTooSmall)?;
            if reserved & mask != mask || allocated & mask != mask {
                return Err(FrameError::DoubleFree);
            }
        }
        let free_count = self
            .free_count
            .checked_add(count)
            .filter(|&free_count| free_count <= self.frame_count)
            .ok_or(FrameError::Overflow)?;
        update_bitmap_range(self.reserved, first_frame, end, false);
        update_bitmap_range(self.allocated, first_frame, end, false);
        self.free_count = free_count;
        self.search_hint = self.search_hint.min(first_frame);
        Ok(())
    }

    fn find_free_run(
        &self,
        range: core::ops::Range<u64>,
        count: u64,
        alignment_frames: u64,
    ) -> Option<u64> {
        if range.start >= range.end || count > range.end - range.start {
            return None;
        }
        let mut candidate = align_up(range.start, alignment_frames)?;
        loop {
            let end = candidate.checked_add(count)?;
            if end > range.end {
                return None;
            }
            let mut cursor = candidate;
            while cursor < end {
                let word_index = cursor / WORD_BITS;
                let word_start = word_index * WORD_BITS;
                let chunk_end = end.min(word_start + WORD_BITS);
                let word = usize::try_from(word_index).ok()?;
                let reserved = *self.reserved.get(word)?;
                let allocated = *self.allocated.get(word)?;
                let mask = word_range_mask(cursor, chunk_end, word_index);
                let occupied = (reserved | allocated) & mask;
                if occupied != 0 {
                    let first_occupied = word_start + u64::from(occupied.trailing_zeros());
                    candidate = align_up(first_occupied.checked_add(1)?, alignment_frames)?;
                    break;
                }
                cursor = chunk_end;
            }
            if cursor == end {
                return Some(candidate);
            }
        }
    }

    fn checked_end(&self, first_frame: u64, count: u64) -> Result<u64, FrameError> {
        if count == 0 {
            return Err(FrameError::InvalidRange);
        }
        let end = first_frame.checked_add(count).ok_or(FrameError::Overflow)?;
        if end > self.frame_count {
            return Err(FrameError::InvalidRange);
        }
        Ok(end)
    }
}

fn align_up(value: u64, alignment: u64) -> Option<u64> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
}

fn update_bitmap_range(bitmap: &mut [u64], first_frame: u64, end: u64, set: bool) {
    let first_word = first_frame / WORD_BITS;
    let end_word = end.div_ceil(WORD_BITS);
    for word_index in first_word..end_word {
        let word = word_index as usize;
        let mask = word_range_mask(first_frame, end, word_index);
        if set {
            bitmap[word] |= mask;
        } else {
            bitmap[word] &= !mask;
        }
    }
}

fn word_range_mask(first_frame: u64, end_frame: u64, word_index: u64) -> u64 {
    let word_start = word_index * WORD_BITS;
    let low = first_frame.saturating_sub(word_start).min(WORD_BITS);
    let high = end_frame.saturating_sub(word_start).min(WORD_BITS);
    if low >= high {
        return 0;
    }
    let lower_mask = u64::MAX << low;
    let upper_mask = if high == WORD_BITS {
        u64::MAX
    } else {
        (1u64 << high) - 1
    };
    lower_mask & upper_mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_and_reuses_frames() {
        let mut reserved = [0u64; 1];
        let mut allocated = [0u64; 1];
        let mut allocator = FrameAllocator::new(&mut reserved, &mut allocated, 8).unwrap();
        allocator.make_available(1, 4).unwrap();
        assert_eq!(allocator.available_frames(), 4);
        assert_eq!(allocator.allocate_frame(), Some(FRAME_SIZE));
        assert_eq!(allocator.allocate_frame(), Some(FRAME_SIZE * 2));
        allocator.free_frame(FRAME_SIZE).unwrap();
        assert_eq!(
            allocator.free_frame(FRAME_SIZE),
            Err(FrameError::DoubleFree)
        );
        assert_eq!(allocator.allocate_frame(), Some(FRAME_SIZE));
        assert_eq!(allocator.available_frames(), 2);
    }

    #[test]
    fn prevents_duplicate_ranges_and_double_free() {
        let mut reserved = [0u64; 1];
        let mut allocated = [0u64; 1];
        let mut allocator = FrameAllocator::new(&mut reserved, &mut allocated, 32).unwrap();
        allocator.make_available(4, 3).unwrap();
        assert_eq!(
            allocator.make_available(5, 2),
            Err(FrameError::AlreadyAvailable)
        );
        allocator.reserve_range(5, 1).unwrap();
        assert_eq!(
            allocator.reserve_range(5, 1),
            Err(FrameError::AlreadyReserved)
        );
        assert_eq!(
            allocator.free_frame(5 * FRAME_SIZE),
            Err(FrameError::DoubleFree)
        );
    }

    #[test]
    fn rejects_bad_ranges_and_bitmap_sizes() {
        let mut small = [0u64; 1];
        let mut other = [0u64; 2];
        assert!(matches!(
            FrameAllocator::new(&mut small, &mut other, 0),
            Err(FrameError::Empty)
        ));
        assert!(matches!(
            FrameAllocator::new(&mut small, &mut other, 65),
            Err(FrameError::BitmapTooSmall)
        ));
        let mut enough = [0u64; 2];
        let mut enough_allocated = [0u64; 2];
        let mut allocator = FrameAllocator::new(&mut enough, &mut enough_allocated, 65).unwrap();
        assert_eq!(
            allocator.make_available(64, 2),
            Err(FrameError::InvalidRange)
        );
        assert_eq!(allocator.free_frame(1), Err(FrameError::MisalignedAddress));
        assert_eq!(
            allocator.free_frame(65 * FRAME_SIZE),
            Err(FrameError::InvalidRange)
        );
    }

    #[test]
    fn unavailable_tail_frames_never_allocate() {
        let mut reserved = [0u64; 1];
        let mut allocated = [0u64; 1];
        let mut allocator = FrameAllocator::new(&mut reserved, &mut allocated, 5).unwrap();
        allocator.make_available(0, 5).unwrap();
        for frame in 0..5 {
            assert_eq!(allocator.allocate_frame(), Some(frame * FRAME_SIZE));
        }
        assert_eq!(allocator.allocate_frame(), None);
        assert_eq!(allocator.available_frames(), 0);
    }

    #[test]
    fn bulk_range_updates_cross_bitmap_word_boundaries() {
        let mut reserved = [0u64; 3];
        let mut allocated = [0u64; 3];
        let mut allocator = FrameAllocator::new(&mut reserved, &mut allocated, 131).unwrap();
        allocator.make_available(61, 70).unwrap();
        assert_eq!(allocator.available_frames(), 70);
        allocator.reserve_range(63, 66).unwrap();
        assert_eq!(allocator.available_frames(), 4);
        assert_eq!(allocator.allocate_frame(), Some(61 * FRAME_SIZE));
        assert_eq!(allocator.allocate_frame(), Some(62 * FRAME_SIZE));
        assert_eq!(allocator.allocate_frame(), Some(129 * FRAME_SIZE));
        assert_eq!(allocator.allocate_frame(), Some(130 * FRAME_SIZE));
        assert_eq!(allocator.allocate_frame(), None);
    }

    #[test]
    fn allocates_aligned_contiguous_frames_across_bitmap_words() {
        let mut reserved = [0u64; 3];
        let mut allocated = [0u64; 3];
        let mut allocator = FrameAllocator::new(&mut reserved, &mut allocated, 131).unwrap();
        allocator.make_available(56, 24).unwrap();

        let address = allocator.allocate_frames(16, 8).unwrap().unwrap();
        assert_eq!(address, 56 * FRAME_SIZE);
        assert_eq!(allocator.available_frames(), 8);

        // The failed range includes an unallocated frame and must not partially free.
        assert_eq!(
            allocator.free_frames(address, 17),
            Err(FrameError::DoubleFree)
        );
        assert_eq!(allocator.available_frames(), 8);
        allocator.free_frames(address, 16).unwrap();
        assert_eq!(allocator.available_frames(), 24);
        assert_eq!(allocator.allocate_frames(16, 8).unwrap(), Some(address));
    }

    #[test]
    fn contiguous_allocator_respects_alignment_and_fragmentation() {
        let mut reserved = [0u64; 2];
        let mut allocated = [0u64; 2];
        let mut allocator = FrameAllocator::new(&mut reserved, &mut allocated, 80).unwrap();
        allocator.make_available(2, 20).unwrap();
        allocator.reserve_range(8, 1).unwrap();

        assert_eq!(allocator.allocate_frames(8, 8), Ok(None));
        assert_eq!(allocator.available_frames(), 19);
        let address = allocator.allocate_frames(8, 1).unwrap().unwrap();
        assert_eq!(address, 9 * FRAME_SIZE);
        allocator.free_frames(address, 8).unwrap();
        assert_eq!(allocator.available_frames(), 19);
    }

    #[test]
    fn contiguous_allocator_rejects_invalid_requests_without_changing_state() {
        let mut reserved = [0u64; 1];
        let mut allocated = [0u64; 1];
        let mut allocator = FrameAllocator::new(&mut reserved, &mut allocated, 32).unwrap();
        allocator.make_available(4, 8).unwrap();

        assert_eq!(
            allocator.allocate_frames(0, 1),
            Err(FrameError::InvalidRange)
        );
        assert_eq!(
            allocator.allocate_frames(1, 3),
            Err(FrameError::InvalidAlignment)
        );
        assert_eq!(allocator.allocate_frames(9, 1), Ok(None));
        assert_eq!(allocator.available_frames(), 8);
        assert_eq!(
            allocator.free_frames(FRAME_SIZE * 4 + 1, 2),
            Err(FrameError::MisalignedAddress)
        );
    }
}
