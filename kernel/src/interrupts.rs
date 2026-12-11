//! Interrupt routing policy shared by the ACPI and APIC layers.
//!
//! These routines resolve legacy ISA IRQ overrides and select the I/O APIC
//! entry covering a Global System Interrupt. They do not unmask hardware.

use crate::acpi::MadtInterruptOverride;

const ISA_BUS_ID: u8 = 0;
const ISA_IRQ_COUNT: u8 = 16;
const MAX_IO_APIC_REDIRECTIONS: u16 = 120;
pub const FIRST_DEVICE_VECTOR: u8 = 0x40;
pub const LAST_DEVICE_VECTOR: u8 = 0xef;
const DEVICE_VECTOR_COUNT: usize = (LAST_DEVICE_VECTOR - FIRST_DEVICE_VECTOR + 1) as usize;
const VECTOR_BITMAP_WORDS: usize = DEVICE_VECTOR_COUNT.div_ceil(u64::BITS as usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterruptPolarity {
    ActiveHigh,
    ActiveLow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterruptTrigger {
    Edge,
    Level,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IsaIrqRoute {
    pub global_interrupt: u32,
    pub polarity: InterruptPolarity,
    pub trigger: InterruptTrigger,
    pub overridden: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterruptRouteError {
    InvalidIsaIrq,
    DuplicateOverride,
    ReservedFlagBits,
    InvalidPolarityEncoding,
    InvalidTriggerEncoding,
    InvalidIoApicRange,
    GsiRangeOverflow,
    OverlappingGsiRanges,
    GsiNotCovered,
    InvalidVector,
    DestinationOutOfRange,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VectorAllocationError {
    Exhausted,
    ReservedVector,
    NotAllocated,
}

/// Fixed bitmap for device vectors, excluding exceptions, early kernel vectors
/// and the 0xf0-0xff local-APIC/system range.
pub struct VectorAllocator {
    allocated: [u64; VECTOR_BITMAP_WORDS],
}

impl VectorAllocator {
    pub const fn new() -> Self {
        Self {
            allocated: [0; VECTOR_BITMAP_WORDS],
        }
    }

    pub fn allocate(&mut self) -> Result<u8, VectorAllocationError> {
        for slot in 0..DEVICE_VECTOR_COUNT {
            let word = slot / u64::BITS as usize;
            let bit = 1u64 << (slot % u64::BITS as usize);
            if self.allocated[word] & bit == 0 {
                self.allocated[word] |= bit;
                return Ok(FIRST_DEVICE_VECTOR + slot as u8);
            }
        }
        Err(VectorAllocationError::Exhausted)
    }

    pub fn release(&mut self, vector: u8) -> Result<(), VectorAllocationError> {
        if !(FIRST_DEVICE_VECTOR..=LAST_DEVICE_VECTOR).contains(&vector) {
            return Err(VectorAllocationError::ReservedVector);
        }
        let slot = usize::from(vector - FIRST_DEVICE_VECTOR);
        let word = slot / u64::BITS as usize;
        let bit = 1u64 << (slot % u64::BITS as usize);
        if self.allocated[word] & bit == 0 {
            return Err(VectorAllocationError::NotAllocated);
        }
        self.allocated[word] &= !bit;
        Ok(())
    }
}

impl Default for VectorAllocator {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolve an ISA bus IRQ using its ACPI MADT override when present.
///
/// ACPI's conforming electrical settings for ISA are active high and edge
/// triggered. Overrides on buses other than ISA are retained by ACPI parsing
/// but are outside this legacy IRQ resolver.
pub fn resolve_isa_irq(
    source: u8,
    overrides: &[MadtInterruptOverride],
) -> Result<IsaIrqRoute, InterruptRouteError> {
    if source >= ISA_IRQ_COUNT {
        return Err(InterruptRouteError::InvalidIsaIrq);
    }

    let mut matched = None;
    for entry in overrides
        .iter()
        .filter(|entry| entry.bus == ISA_BUS_ID && entry.source == source)
    {
        if matched.replace(*entry).is_some() {
            return Err(InterruptRouteError::DuplicateOverride);
        }
    }

    let flags = matched.map_or(0, |entry| entry.flags);
    if flags & !0x0f != 0 {
        return Err(InterruptRouteError::ReservedFlagBits);
    }
    let polarity = match flags & 0b11 {
        0 | 1 => InterruptPolarity::ActiveHigh,
        2 => return Err(InterruptRouteError::InvalidPolarityEncoding),
        3 => InterruptPolarity::ActiveLow,
        _ => unreachable!(),
    };
    let trigger = match (flags >> 2) & 0b11 {
        0 | 1 => InterruptTrigger::Edge,
        2 => return Err(InterruptRouteError::InvalidTriggerEncoding),
        3 => InterruptTrigger::Level,
        _ => unreachable!(),
    };

    Ok(IsaIrqRoute {
        global_interrupt: matched.map_or(u32::from(source), |entry| entry.global_interrupt),
        polarity,
        trigger,
        overridden: matched.is_some(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IoApicGsiRange {
    pub global_interrupt_base: u32,
    pub redirection_entries: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IoApicTarget {
    pub controller_index: usize,
    pub redirection_index: u16,
}

/// Build a redirection value that remains masked until the caller has
/// installed an interrupt handler and explicitly enables the input.
pub fn encode_masked_io_apic_route(
    vector: u8,
    destination_apic_id: u32,
    polarity: InterruptPolarity,
    trigger: InterruptTrigger,
) -> Result<u64, InterruptRouteError> {
    if !(FIRST_DEVICE_VECTOR..=LAST_DEVICE_VECTOR).contains(&vector) {
        return Err(InterruptRouteError::InvalidVector);
    }
    if destination_apic_id > u32::from(u8::MAX) {
        return Err(InterruptRouteError::DestinationOutOfRange);
    }

    let polarity_bit = match polarity {
        InterruptPolarity::ActiveHigh => 0,
        InterruptPolarity::ActiveLow => 1 << 13,
    };
    let trigger_bit = match trigger {
        InterruptTrigger::Edge => 0,
        InterruptTrigger::Level => 1 << 15,
    };
    let low = u64::from(vector) | (1 << 16) | polarity_bit | trigger_bit;
    let high = u64::from(destination_apic_id) << 56;
    Ok(high | low)
}

/// Find the controller and redirection index for one GSI after checking that
/// all advertised controller ranges are bounded and disjoint.
pub fn locate_io_apic_target(
    ranges: &[IoApicGsiRange],
    global_interrupt: u32,
) -> Result<IoApicTarget, InterruptRouteError> {
    for (index, range) in ranges.iter().enumerate() {
        if range.redirection_entries == 0 || range.redirection_entries > MAX_IO_APIC_REDIRECTIONS {
            return Err(InterruptRouteError::InvalidIoApicRange);
        }
        let end = range
            .global_interrupt_base
            .checked_add(u32::from(range.redirection_entries))
            .ok_or(InterruptRouteError::GsiRangeOverflow)?;
        for other in &ranges[..index] {
            if other.redirection_entries == 0
                || other.redirection_entries > MAX_IO_APIC_REDIRECTIONS
            {
                return Err(InterruptRouteError::InvalidIoApicRange);
            }
            let other_end = other
                .global_interrupt_base
                .checked_add(u32::from(other.redirection_entries))
                .ok_or(InterruptRouteError::GsiRangeOverflow)?;
            if range.global_interrupt_base < other_end && other.global_interrupt_base < end {
                return Err(InterruptRouteError::OverlappingGsiRanges);
            }
        }
    }

    for (controller_index, range) in ranges.iter().enumerate() {
        let end = range
            .global_interrupt_base
            .checked_add(u32::from(range.redirection_entries))
            .ok_or(InterruptRouteError::GsiRangeOverflow)?;
        if (range.global_interrupt_base..end).contains(&global_interrupt) {
            return Ok(IoApicTarget {
                controller_index,
                redirection_index: (global_interrupt - range.global_interrupt_base) as u16,
            });
        }
    }

    Err(InterruptRouteError::GsiNotCovered)
}

#[cfg(test)]
mod tests {
    use super::{
        FIRST_DEVICE_VECTOR, InterruptPolarity, InterruptRouteError, InterruptTrigger,
        IoApicGsiRange, LAST_DEVICE_VECTOR, VectorAllocationError, VectorAllocator,
        encode_masked_io_apic_route, locate_io_apic_target, resolve_isa_irq,
    };
    use crate::acpi::MadtInterruptOverride;

    fn override_entry(
        bus: u8,
        source: u8,
        global_interrupt: u32,
        flags: u16,
    ) -> MadtInterruptOverride {
        MadtInterruptOverride {
            bus,
            source,
            global_interrupt,
            flags,
        }
    }

    #[test]
    fn isa_routes_default_to_high_edge_and_overrides_decode_polarity_and_trigger() {
        assert_eq!(
            resolve_isa_irq(1, &[]),
            Ok(super::IsaIrqRoute {
                global_interrupt: 1,
                polarity: InterruptPolarity::ActiveHigh,
                trigger: InterruptTrigger::Edge,
                overridden: false,
            })
        );

        assert_eq!(
            resolve_isa_irq(9, &[override_entry(0, 9, 20, 0x0f)]),
            Ok(super::IsaIrqRoute {
                global_interrupt: 20,
                polarity: InterruptPolarity::ActiveLow,
                trigger: InterruptTrigger::Level,
                overridden: true,
            })
        );
    }

    #[test]
    fn irq_resolution_rejects_invalid_sources_and_reserved_encodings() {
        assert_eq!(
            resolve_isa_irq(16, &[]),
            Err(InterruptRouteError::InvalidIsaIrq)
        );
        assert_eq!(
            resolve_isa_irq(1, &[override_entry(0, 1, 1, 0x02)]),
            Err(InterruptRouteError::InvalidPolarityEncoding)
        );
        assert_eq!(
            resolve_isa_irq(1, &[override_entry(0, 1, 1, 0x08)]),
            Err(InterruptRouteError::InvalidTriggerEncoding)
        );
        assert_eq!(
            resolve_isa_irq(1, &[override_entry(0, 1, 1, 0x10)]),
            Err(InterruptRouteError::ReservedFlagBits)
        );
        assert_eq!(
            resolve_isa_irq(
                1,
                &[override_entry(0, 1, 10, 0), override_entry(0, 1, 11, 0)]
            ),
            Err(InterruptRouteError::DuplicateOverride)
        );
    }

    #[test]
    fn locates_a_gsi_at_controller_boundaries() {
        let ranges = [
            IoApicGsiRange {
                global_interrupt_base: 0,
                redirection_entries: 24,
            },
            IoApicGsiRange {
                global_interrupt_base: 32,
                redirection_entries: 16,
            },
        ];
        assert_eq!(
            locate_io_apic_target(&ranges, 0),
            Ok(super::IoApicTarget {
                controller_index: 0,
                redirection_index: 0,
            })
        );
        assert_eq!(
            locate_io_apic_target(&ranges, 23),
            Ok(super::IoApicTarget {
                controller_index: 0,
                redirection_index: 23,
            })
        );
        assert_eq!(
            locate_io_apic_target(&ranges, 32),
            Ok(super::IoApicTarget {
                controller_index: 1,
                redirection_index: 0,
            })
        );
        assert_eq!(
            locate_io_apic_target(&ranges, 48),
            Err(InterruptRouteError::GsiNotCovered)
        );
    }

    #[test]
    fn refuses_ambiguous_or_unsafe_io_apic_ranges() {
        assert_eq!(
            locate_io_apic_target(
                &[
                    IoApicGsiRange {
                        global_interrupt_base: 0,
                        redirection_entries: 24,
                    },
                    IoApicGsiRange {
                        global_interrupt_base: 23,
                        redirection_entries: 8,
                    },
                ],
                23,
            ),
            Err(InterruptRouteError::OverlappingGsiRanges)
        );
        assert_eq!(
            locate_io_apic_target(
                &[IoApicGsiRange {
                    global_interrupt_base: 0,
                    redirection_entries: 0,
                }],
                0,
            ),
            Err(InterruptRouteError::InvalidIoApicRange)
        );
        assert_eq!(
            locate_io_apic_target(
                &[IoApicGsiRange {
                    global_interrupt_base: u32::MAX,
                    redirection_entries: 1,
                }],
                u32::MAX,
            ),
            Err(InterruptRouteError::GsiRangeOverflow)
        );
    }

    #[test]
    fn vector_allocator_uses_only_device_vectors_and_reuses_released_slots() {
        let mut allocator = VectorAllocator::new();
        let vectors: std::vec::Vec<_> =
            (0..usize::from(LAST_DEVICE_VECTOR - FIRST_DEVICE_VECTOR + 1))
                .map(|_| allocator.allocate().unwrap())
                .collect();
        assert_eq!(vectors[0], FIRST_DEVICE_VECTOR);
        assert_eq!(vectors.last().copied(), Some(LAST_DEVICE_VECTOR));
        assert_eq!(allocator.allocate(), Err(VectorAllocationError::Exhausted));
        assert_eq!(allocator.release(FIRST_DEVICE_VECTOR), Ok(()));
        assert_eq!(allocator.allocate(), Ok(FIRST_DEVICE_VECTOR));
        assert_eq!(allocator.release(FIRST_DEVICE_VECTOR), Ok(()));
        assert_eq!(
            allocator.release(FIRST_DEVICE_VECTOR),
            Err(VectorAllocationError::NotAllocated)
        );
        assert_eq!(
            allocator.release(0xff),
            Err(VectorAllocationError::ReservedVector)
        );
    }

    #[test]
    fn masked_route_encodes_vector_electrical_mode_and_destination() {
        assert_eq!(
            encode_masked_io_apic_route(
                0x40,
                2,
                InterruptPolarity::ActiveLow,
                InterruptTrigger::Level,
            ),
            Ok(0x0200_0000_0001_a040)
        );
        assert_eq!(
            encode_masked_io_apic_route(
                0xff,
                0,
                InterruptPolarity::ActiveHigh,
                InterruptTrigger::Edge,
            ),
            Err(InterruptRouteError::InvalidVector)
        );
        assert_eq!(
            encode_masked_io_apic_route(
                0x40,
                256,
                InterruptPolarity::ActiveHigh,
                InterruptTrigger::Edge,
            ),
            Err(InterruptRouteError::DestinationOutOfRange)
        );
    }
}
