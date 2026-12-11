//! Interrupt routing policy shared by the ACPI and APIC layers.
//!
//! These routines resolve legacy ISA IRQ overrides and select the I/O APIC
//! entry covering a Global System Interrupt. They do not unmask hardware.

use crate::acpi::MadtInterruptOverride;

const ISA_BUS_ID: u8 = 0;
const ISA_IRQ_COUNT: u8 = 16;
const MAX_IO_APIC_REDIRECTIONS: u16 = 120;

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
        InterruptPolarity, InterruptRouteError, InterruptTrigger, IoApicGsiRange,
        locate_io_apic_target, resolve_isa_irq,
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
}
