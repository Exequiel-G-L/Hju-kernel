#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod acpi;
pub mod apic;
pub mod frame_allocator;
pub mod heap;
pub mod interrupts;
pub mod ioapic;
pub mod memory;
pub mod paging;
pub mod smp;
pub mod sync;
pub mod syscall_abi;
pub mod xstate;
