//! I/O APIC capability checks and safe early interrupt quiescing.
//!
//! The kernel keeps external interrupt inputs masked until it has installed
//! handlers and can route interrupts to an initialized Local APIC.

pub const IOAPIC_REG_ID: u8 = 0x00;
pub const IOAPIC_REG_VERSION: u8 = 0x01;
pub const IOAPIC_REG_REDIR_BASE: u16 = 0x10;
pub const IOAPIC_REDIR_MASKED: u32 = 1 << 16;
const IOAPIC_MAX_REDIR_ENTRY: u8 = 119;

/// Access to one I/O APIC's index/data register pair.
///
/// Implementations must serialize selector and data accesses. The boot-time
/// MMIO implementation is used by the BSP with interrupts disabled and before
/// any application processor is started.
pub trait IoApicRegisters {
    fn read(&mut self, register: u8) -> u32;
    fn write(&mut self, register: u8, value: u32);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IoApicInitError {
    InvalidBaseAddress,
    InvalidVersion,
    UnsupportedRedirectionCount,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IoApicInfo {
    pub id: u8,
    pub version: u8,
    pub max_redirection_entry: u8,
    pub redirection_entries: u16,
}

/// Validate the controller's version and mask every redirection input.
///
/// Each redirection low word is read-modify-written, preserving firmware's
/// vector and electrical configuration while preventing delivery before the
/// kernel has installed interrupt handlers.
pub fn mask_all_redirections<R: IoApicRegisters>(
    registers: &mut R,
) -> Result<IoApicInfo, IoApicInitError> {
    let version_register = registers.read(IOAPIC_REG_VERSION);
    let version = version_register as u8;
    if version == 0 || version == u8::MAX {
        return Err(IoApicInitError::InvalidVersion);
    }

    let max_redirection_entry = ((version_register >> 16) & 0xff) as u8;
    if max_redirection_entry > IOAPIC_MAX_REDIR_ENTRY {
        return Err(IoApicInitError::UnsupportedRedirectionCount);
    }

    for entry in 0..=u16::from(max_redirection_entry) {
        let register = (IOAPIC_REG_REDIR_BASE + entry * 2) as u8;
        let low = registers.read(register);
        registers.write(register, low | IOAPIC_REDIR_MASKED);
    }

    let id = ((registers.read(IOAPIC_REG_ID) >> 24) & 0x0f) as u8;
    Ok(IoApicInfo {
        id,
        version,
        max_redirection_entry,
        redirection_entries: u16::from(max_redirection_entry) + 1,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        IOAPIC_REG_ID, IOAPIC_REG_REDIR_BASE, IOAPIC_REG_VERSION, IoApicInitError, IoApicRegisters,
        mask_all_redirections,
    };
    use std::vec::Vec;

    struct FakeIoApic {
        registers: [u32; 256],
        writes: Vec<(u8, u32)>,
    }

    impl FakeIoApic {
        fn new(version: u8, max_redirection_entry: u8) -> Self {
            let mut registers = [0; 256];
            registers[usize::from(IOAPIC_REG_VERSION)] =
                u32::from(version) | (u32::from(max_redirection_entry) << 16);
            registers[usize::from(IOAPIC_REG_ID)] = 7 << 24;
            Self {
                registers,
                writes: Vec::new(),
            }
        }
    }

    impl IoApicRegisters for FakeIoApic {
        fn read(&mut self, register: u8) -> u32 {
            self.registers[usize::from(register)]
        }

        fn write(&mut self, register: u8, value: u32) {
            self.registers[usize::from(register)] = value;
            self.writes.push((register, value));
        }
    }

    #[test]
    fn masks_every_route_without_changing_other_low_word_bits() {
        let mut apic = FakeIoApic::new(0x20, 23);
        for entry in 0..24u16 {
            let register = (IOAPIC_REG_REDIR_BASE + entry * 2) as u8;
            apic.registers[usize::from(register)] = 0x0000_00a5;
        }

        let info = mask_all_redirections(&mut apic).unwrap();

        assert_eq!(info.id, 7);
        assert_eq!(info.version, 0x20);
        assert_eq!(info.max_redirection_entry, 23);
        assert_eq!(info.redirection_entries, 24);
        assert_eq!(apic.writes.len(), 24);
        for (register, value) in apic.writes {
            assert_eq!(value, 0x0001_00a5);
            assert_eq!(apic.registers[usize::from(register)], value);
        }
    }

    #[test]
    fn supports_the_largest_index_encodable_by_the_selector() {
        let mut apic = FakeIoApic::new(0x11, 119);
        let info = mask_all_redirections(&mut apic).unwrap();
        assert_eq!(info.redirection_entries, 120);
        assert_eq!(apic.writes.len(), 120);
        assert_eq!(apic.writes.last().unwrap().0, 0xfe);
    }

    #[test]
    fn rejects_invalid_versions_and_unsupported_redirection_ranges() {
        let mut absent = FakeIoApic::new(0, 0);
        assert_eq!(
            mask_all_redirections(&mut absent),
            Err(IoApicInitError::InvalidVersion)
        );

        let mut invalid = FakeIoApic::new(u8::MAX, 0);
        assert_eq!(
            mask_all_redirections(&mut invalid),
            Err(IoApicInitError::InvalidVersion)
        );

        let mut unsupported = FakeIoApic::new(0x20, 120);
        assert_eq!(
            mask_all_redirections(&mut unsupported),
            Err(IoApicInitError::UnsupportedRedirectionCount)
        );
        assert!(unsupported.writes.is_empty());
    }
}
