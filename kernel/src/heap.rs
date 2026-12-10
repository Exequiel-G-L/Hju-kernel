//! Fixed-size bootstrap heap with an address-ordered free list.
use crate::sync::SpinMutex;
use core::{
    alloc::{GlobalAlloc, Layout},
    mem::{align_of, size_of},
    ptr::null_mut,
};

pub const BOOT_HEAP_SIZE: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeapError {
    InvalidRegion,
    AlreadyInitialized,
    Overflow,
}

#[repr(C)]
struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

#[repr(C)]
struct AllocationHeader {
    block_start: *mut u8,
    block_size: usize,
}

pub struct Heap {
    free_head: *mut FreeBlock,
    start: usize,
    end: usize,
}

// SAFETY: the heap's raw pointers reference only its owned memory region;
// access to a shared heap is serialized by `SpinMutex`.
unsafe impl Send for Heap {}

impl Heap {
    pub const fn empty() -> Self {
        Self {
            free_head: null_mut(),
            start: 0,
            end: 0,
        }
    }

    /// Initialize over exclusively owned, writable, stable memory.
    ///
    /// # Safety
    /// `start..start + size` must remain writable and reserved for this heap
    /// for its entire lifetime and must not alias another allocator.
    pub unsafe fn initialize(&mut self, start: *mut u8, size: usize) -> Result<(), HeapError> {
        if !self.free_head.is_null() || self.start != 0 || self.end != 0 {
            return Err(HeapError::AlreadyInitialized);
        }
        let raw_start = start as usize;
        if raw_start == 0 {
            return Err(HeapError::InvalidRegion);
        }
        let raw_end = raw_start.checked_add(size).ok_or(HeapError::Overflow)?;
        let aligned_start =
            align_up(raw_start, align_of::<FreeBlock>()).ok_or(HeapError::Overflow)?;
        let aligned_end = raw_end & !(align_of::<FreeBlock>() - 1);
        let usable_size = aligned_end
            .checked_sub(aligned_start)
            .ok_or(HeapError::InvalidRegion)?;
        if usable_size < size_of::<FreeBlock>() {
            return Err(HeapError::InvalidRegion);
        }

        self.start = aligned_start;
        self.end = aligned_end;
        self.free_head = aligned_start as *mut FreeBlock;
        // SAFETY: the caller supplied a writable, aligned region large enough
        // to hold a `FreeBlock`; this initialization is performed only once.
        unsafe {
            self.free_head.write(FreeBlock {
                size: usable_size,
                next: null_mut(),
            });
        }
        Ok(())
    }

    fn allocate(&mut self, layout: Layout) -> *mut u8 {
        if self.free_head.is_null() {
            return null_mut();
        }
        let size = layout.size().max(1);
        let alignment = layout.align().max(align_of::<AllocationHeader>());
        let mut previous: *mut FreeBlock = null_mut();
        let mut current = self.free_head;

        while !current.is_null() {
            // SAFETY: each free-list node lies in the initialized heap and the
            // list is maintained exclusively through this `&mut self`.
            let (block_size, next) = unsafe { ((*current).size, (*current).next) };
            let block_start = current as usize;
            let Some(block_end) = block_start.checked_add(block_size) else {
                return null_mut();
            };
            let Some(user_start) = block_start
                .checked_add(size_of::<AllocationHeader>())
                .and_then(|value| align_up(value, alignment))
            else {
                previous = current;
                current = next;
                continue;
            };
            let Some(user_end) = user_start.checked_add(size) else {
                previous = current;
                current = next;
                continue;
            };
            let Some(allocation_end) = align_up(user_end, align_of::<FreeBlock>()) else {
                previous = current;
                current = next;
                continue;
            };
            if allocation_end > block_end {
                previous = current;
                current = next;
                continue;
            }

            let remainder = block_end - allocation_end;
            let allocated_size = if remainder >= size_of::<FreeBlock>() {
                let tail = allocation_end as *mut FreeBlock;
                // SAFETY: the aligned remainder is large enough for a node and
                // does not overlap the returned allocation.
                unsafe {
                    tail.write(FreeBlock {
                        size: remainder,
                        next,
                    });
                    if previous.is_null() {
                        self.free_head = tail;
                    } else {
                        (*previous).next = tail;
                    }
                }
                allocation_end - block_start
            } else {
                // SAFETY: unlinking replaces the consumed free node with its
                // successor; the allocation header is written below.
                unsafe {
                    if previous.is_null() {
                        self.free_head = next;
                    } else {
                        (*previous).next = next;
                    }
                }
                block_size
            };

            let header = (user_start - size_of::<AllocationHeader>()) as *mut AllocationHeader;
            // SAFETY: the header lies inside the consumed block prefix and the
            // returned pointer satisfies the requested alignment.
            unsafe {
                header.write(AllocationHeader {
                    block_start: block_start as *mut u8,
                    block_size: allocated_size,
                });
            }
            return user_start as *mut u8;
        }
        null_mut()
    }

    /// Return a pointer obtained from this heap's allocator.
    ///
    /// # Safety
    /// `pointer` must be a live allocation returned by this heap and must not
    /// have been deallocated already.
    unsafe fn deallocate(&mut self, pointer: *mut u8) {
        if pointer.is_null() {
            return;
        }
        let header = unsafe {
            pointer
                .sub(size_of::<AllocationHeader>())
                .cast::<AllocationHeader>()
                .read()
        };
        let block_start = header.block_start as usize;
        let Some(block_end) = block_start.checked_add(header.block_size) else {
            return;
        };
        if block_start < self.start
            || block_end > self.end
            || header.block_size < size_of::<FreeBlock>()
            || !block_start.is_multiple_of(align_of::<FreeBlock>())
        {
            return;
        }
        // SAFETY: the allocation header came from this allocator and the range
        // checks prove the released block is inside the heap.
        unsafe { self.insert_free_block(block_start, header.block_size) };
    }

    unsafe fn insert_free_block(&mut self, start: usize, size: usize) {
        let Some(end) = start.checked_add(size) else {
            return;
        };
        let mut previous: *mut FreeBlock = null_mut();
        let mut current = self.free_head;
        while !current.is_null() && (current as usize) < start {
            previous = current;
            // SAFETY: `current` is a node in this heap's valid free list.
            current = unsafe { (*current).next };
        }

        if !previous.is_null() {
            // SAFETY: `previous` is a valid node preceding `start`.
            let previous_end = unsafe { (previous as usize).checked_add((*previous).size) };
            if previous_end.is_none_or(|previous_end| previous_end > start) {
                return;
            }
        }
        if !current.is_null() && end > current as usize {
            return;
        }

        let block = start as *mut FreeBlock;
        // SAFETY: the released allocation is suitably aligned and large enough
        // to host a free-list node, and overlap checks protect the list.
        unsafe {
            block.write(FreeBlock {
                size,
                next: current,
            });
            if previous.is_null() {
                self.free_head = block;
            } else {
                (*previous).next = block;
            }

            if !current.is_null() && end == current as usize {
                (*block).size += (*current).size;
                (*block).next = (*current).next;
            }
            if !previous.is_null() {
                let previous_end = previous as usize + (*previous).size;
                if previous_end == block as usize {
                    (*previous).size += (*block).size;
                    (*previous).next = (*block).next;
                }
            }
        }
    }

    #[cfg(test)]
    fn free_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut current = self.free_head;
        while !current.is_null() {
            // SAFETY: tests inspect the valid list built by heap operations.
            let (size, next) = unsafe { ((*current).size, (*current).next) };
            total += size;
            current = next;
        }
        total
    }
}

pub struct LockedHeap(SpinMutex<Heap>);

impl LockedHeap {
    pub const fn empty() -> Self {
        Self(SpinMutex::new(Heap::empty()))
    }

    /// Initialize the global heap exactly once over a reserved memory region.
    ///
    /// # Safety
    /// The region must remain writable, exclusively owned, and mapped for the
    /// kernel lifetime. No other allocator may use it.
    pub unsafe fn initialize(&self, start: *mut u8, size: usize) -> Result<(), HeapError> {
        // SAFETY: the caller provides the exclusive stable backing region.
        unsafe { self.0.lock_irqsave().initialize(start, size) }
    }
}

// SAFETY: all heap state is protected by an IRQ-safe SMP mutex. Deallocation
// uses metadata written by the corresponding allocation and checks bounds.
unsafe impl GlobalAlloc for LockedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.lock_irqsave().allocate(layout)
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _layout: Layout) {
        if !pointer.is_null() {
            // SAFETY: GlobalAlloc's caller contract requires a live allocation
            // from this allocator with its original layout.
            unsafe { self.0.lock_irqsave().deallocate(pointer) };
        }
    }
}

fn align_up(value: usize, alignment: usize) -> Option<usize> {
    debug_assert!(alignment.is_power_of_two());
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
}

#[cfg(test)]
mod tests {
    use super::{Heap, HeapError};
    use core::alloc::{GlobalAlloc, Layout};
    use std::{boxed::Box, sync::Arc};

    const TEST_HEAP_SIZE: usize = 64 * 1024;

    #[repr(align(4096))]
    struct TestMemory([u8; TEST_HEAP_SIZE]);

    fn initialized_heap(memory: &mut TestMemory) -> Heap {
        let mut heap = Heap::empty();
        // SAFETY: the test memory remains live, writable, and exclusively
        // assigned to this heap for the duration of each test.
        unsafe {
            heap.initialize(memory.0.as_mut_ptr(), memory.0.len())
                .unwrap();
        }
        heap
    }

    #[test]
    fn allocations_honor_alignment_and_coalesce_after_free() {
        let mut memory = TestMemory([0; TEST_HEAP_SIZE]);
        let mut heap = initialized_heap(&mut memory);
        let initial_free = heap.free_bytes();
        let layouts = [
            Layout::from_size_align(33, 1).unwrap(),
            Layout::from_size_align(777, 256).unwrap(),
            Layout::from_size_align(9, 4096).unwrap(),
        ];
        let mut pointers = [core::ptr::null_mut(); 3];
        for (index, layout) in layouts.iter().copied().enumerate() {
            let pointer = heap.allocate(layout);
            assert!(!pointer.is_null());
            assert_eq!(pointer as usize % layout.align(), 0);
            // SAFETY: the allocation is at least `layout.size()` bytes long.
            unsafe { core::ptr::write_bytes(pointer, 0xA5, layout.size()) };
            pointers[index] = pointer;
        }
        // Free out of order so each coalescing direction is exercised.
        unsafe {
            heap.deallocate(pointers[1]);
            heap.deallocate(pointers[0]);
            heap.deallocate(pointers[2]);
        }
        assert_eq!(heap.free_bytes(), initial_free);
    }

    #[test]
    fn zero_sized_and_exhausted_allocations_are_handled() {
        let mut memory = TestMemory([0; TEST_HEAP_SIZE]);
        let mut heap = initialized_heap(&mut memory);
        let zero = Layout::from_size_align(0, 8).unwrap();
        let first = heap.allocate(zero);
        let second = heap.allocate(zero);
        assert!(!first.is_null());
        assert!(!second.is_null());
        assert_ne!(first, second);

        let too_large = Layout::from_size_align(TEST_HEAP_SIZE * 2, 8).unwrap();
        assert!(heap.allocate(too_large).is_null());
        unsafe {
            heap.deallocate(first);
            heap.deallocate(second);
        }
    }

    #[test]
    fn mixed_fragmentation_returns_the_full_heap_after_reverse_free() {
        const ALLOCATION_COUNT: usize = 64;
        let mut memory = TestMemory([0; TEST_HEAP_SIZE]);
        let mut heap = initialized_heap(&mut memory);
        let initial_free = heap.free_bytes();
        let mut layouts = [Layout::from_size_align(1, 1).unwrap(); ALLOCATION_COUNT];
        let mut pointers = [core::ptr::null_mut(); ALLOCATION_COUNT];

        for index in 0..ALLOCATION_COUNT {
            let size = (index * 37 % 511) + 1;
            let alignment = 1 << (index % 9);
            let layout = Layout::from_size_align(size, alignment).unwrap();
            let pointer = heap.allocate(layout);
            assert!(!pointer.is_null(), "allocation {index} failed");
            assert_eq!(pointer as usize % alignment, 0);
            layouts[index] = layout;
            pointers[index] = pointer;
        }
        for left in 0..ALLOCATION_COUNT {
            let left_start = pointers[left] as usize;
            let left_end = left_start + layouts[left].size();
            for right in left + 1..ALLOCATION_COUNT {
                let right_start = pointers[right] as usize;
                let right_end = right_start + layouts[right].size();
                assert!(left_end <= right_start || right_end <= left_start);
            }
        }
        for index in (0..ALLOCATION_COUNT).rev() {
            // SAFETY: each pointer is a distinct live allocation from this heap.
            unsafe { heap.deallocate(pointers[index]) };
        }
        assert_eq!(heap.free_bytes(), initial_free);
    }

    #[test]
    fn locked_global_allocator_serializes_parallel_allocations() {
        let mut memory = Box::new(TestMemory([0; TEST_HEAP_SIZE]));
        let allocator = Arc::new(super::LockedHeap::empty());
        // SAFETY: the boxed test region stays at a stable address until all
        // scoped worker threads finish, and only this allocator owns it.
        unsafe {
            allocator
                .initialize(memory.0.as_mut_ptr(), memory.0.len())
                .unwrap();
        }

        std::thread::scope(|scope| {
            for worker in 0..4 {
                let allocator = Arc::clone(&allocator);
                scope.spawn(move || {
                    for iteration in 0..200 {
                        let size = 32 + worker * 7 + iteration % 13;
                        let layout = Layout::from_size_align(size, 16).unwrap();
                        // SAFETY: each allocation is paired with one free using
                        // the same layout after its bytes have been accessed.
                        let pointer = unsafe { allocator.alloc(layout) };
                        assert!(!pointer.is_null());
                        unsafe {
                            core::ptr::write_bytes(pointer, worker as u8, size);
                            allocator.dealloc(pointer, layout);
                        }
                    }
                });
            }
        });
        assert_eq!(allocator.0.lock().free_bytes(), TEST_HEAP_SIZE);
        drop(memory);
    }

    #[test]
    fn rejects_reinitializing_the_same_heap() {
        let mut memory = TestMemory([0; TEST_HEAP_SIZE]);
        let mut heap = initialized_heap(&mut memory);
        // SAFETY: this attempts to initialize the same still-live region again;
        // the allocator must reject it before touching the memory.
        let result = unsafe { heap.initialize(memory.0.as_mut_ptr(), memory.0.len()) };
        assert_eq!(result, Err(HeapError::AlreadyInitialized));
    }
}
