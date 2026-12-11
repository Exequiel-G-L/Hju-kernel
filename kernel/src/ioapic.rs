//! I/O APIC capability checks and safe early interrupt quiescing.
//!
//! The kernel keeps external interrupt inputs masked until it has installed
//! handlers and can route interrupts to an initialized Local APIC.

pub const IOAPIC_REG_ID: u8 = 0x00;
pub const IOAPIC_REG_VERSION: u8 = 0x01;
pub const IOAPIC_REG_REDIR_BASE: u16 = 0x10;
pub const IOAPIC_REDIR_MASKED: u32 = 1 << 16;
const IOAPIC_MAX_REDIR_ENTRY: u8 = 119;
const IOAPIC_REDIR_ALLOWED_LOW: u32 = 0xff | (1 << 13) | (1 << 15) | IOAPIC_REDIR_MASKED;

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
    InvalidRedirectionIndex,
    InvalidRedirectionValue,
    HandlerNotRegistered,
    LocalApicUnavailable,
    RedirectionAlreadyUnmasked,
    RedirectionVectorMismatch,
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

/// Program one redirection entry while keeping it masked throughout the update.
pub fn program_masked_redirection<R: IoApicRegisters>(
    registers: &mut R,
    redirection_index: u16,
    value: u64,
) -> Result<(), IoApicInitError> {
    if redirection_index > u16::from(IOAPIC_MAX_REDIR_ENTRY) {
        return Err(IoApicInitError::InvalidRedirectionIndex);
    }
    let version_register = registers.read(IOAPIC_REG_VERSION);
    let version = version_register as u8;
    if version == 0 || version == u8::MAX {
        return Err(IoApicInitError::InvalidVersion);
    }
    let max_redirection_entry = ((version_register >> 16) & 0xff) as u8;
    if max_redirection_entry > IOAPIC_MAX_REDIR_ENTRY {
        return Err(IoApicInitError::UnsupportedRedirectionCount);
    }
    if redirection_index > u16::from(max_redirection_entry) {
        return Err(IoApicInitError::InvalidRedirectionIndex);
    }
    let low = value as u32;
    let high = (value >> 32) as u32;
    let vector = (low & 0xff) as u8;
    if low & !IOAPIC_REDIR_ALLOWED_LOW != 0
        || low & IOAPIC_REDIR_MASKED == 0
        || !(0x40..=0xef).contains(&vector)
        || high & 0x00ff_ffff != 0
    {
        return Err(IoApicInitError::InvalidRedirectionValue);
    }

    let low_register = IOAPIC_REG_REDIR_BASE + redirection_index * 2;
    let high_register = low_register + 1;
    let old_low = registers.read(low_register as u8);
    registers.write(low_register as u8, old_low | IOAPIC_REDIR_MASKED);
    registers.write(high_register as u8, high);
    registers.write(low_register as u8, low | IOAPIC_REDIR_MASKED);
    Ok(())
}

/// Unmask a configured route only after its matching device handler exists.
///
/// # Safety
/// The Local APIC and target CPU must be initialized, and this entry must have
/// been programmed with `program_masked_redirection`. The device must be ready
/// to interrupt. Serialize I/O APIC selector/data transactions and keep the
/// matching handler registered for as long as this input can deliver; the
/// handler must be safe in hard-interrupt context.
pub unsafe fn unmask_redirection<R: IoApicRegisters>(
    registers: &mut R,
    redirection_index: u16,
    vector: u8,
) -> Result<(), IoApicInitError> {
    if !crate::interrupts::device_irq_handler_registered(vector) {
        return Err(IoApicInitError::HandlerNotRegistered);
    }
    if redirection_index > u16::from(IOAPIC_MAX_REDIR_ENTRY) {
        return Err(IoApicInitError::InvalidRedirectionIndex);
    }

    let version_register = registers.read(IOAPIC_REG_VERSION);
    let version = version_register as u8;
    if version == 0 || version == u8::MAX {
        return Err(IoApicInitError::InvalidVersion);
    }
    let max_redirection_entry = ((version_register >> 16) & 0xff) as u8;
    if max_redirection_entry > IOAPIC_MAX_REDIR_ENTRY {
        return Err(IoApicInitError::UnsupportedRedirectionCount);
    }
    if redirection_index > u16::from(max_redirection_entry) {
        return Err(IoApicInitError::InvalidRedirectionIndex);
    }

    let low_register = (IOAPIC_REG_REDIR_BASE + redirection_index * 2) as u8;
    let low = registers.read(low_register);
    if low & IOAPIC_REDIR_MASKED == 0 {
        return Err(IoApicInitError::RedirectionAlreadyUnmasked);
    }
    let readonly_low = (1 << 12) | (1 << 14);
    if low & !(IOAPIC_REDIR_ALLOWED_LOW | readonly_low) != 0
        || !(0x40..=0xef).contains(&((low & 0xff) as u8))
    {
        return Err(IoApicInitError::InvalidRedirectionValue);
    }
    if (low & 0xff) as u8 != vector {
        return Err(IoApicInitError::RedirectionVectorMismatch);
    }
    let high_register = low_register + 1;
    if registers.read(high_register) & 0x00ff_ffff != 0 {
        return Err(IoApicInitError::InvalidRedirectionValue);
    }
    registers.write(low_register, low & !IOAPIC_REDIR_MASKED);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        IOAPIC_REDIR_MASKED, IOAPIC_REG_ID, IOAPIC_REG_REDIR_BASE, IOAPIC_REG_VERSION,
        IoApicInitError, IoApicRegisters, mask_all_redirections, program_masked_redirection,
        unmask_redirection,
    };
    use crate::interrupts::{register_device_irq_handler, unregister_device_irq_handler};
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

    extern "C" fn test_device_handler(_: u8) {}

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

    #[test]
    fn programs_route_with_old_entry_masked_until_new_value_is_complete() {
        let mut apic = FakeIoApic::new(0x20, 23);
        let low_register = (IOAPIC_REG_REDIR_BASE + 2 * 2) as u8;
        apic.registers[usize::from(low_register)] = 0x45;
        let route = 0x0200_0000_0001_a040;

        assert_eq!(program_masked_redirection(&mut apic, 2, route), Ok(()));
        assert_eq!(
            apic.writes,
            [
                (low_register, 0x0001_0045),
                (low_register + 1, 0x0200_0000),
                (low_register, 0x0001_a040),
            ]
        );
        assert_eq!(
            apic.registers[usize::from(low_register)] & IOAPIC_REDIR_MASKED,
            IOAPIC_REDIR_MASKED
        );
    }

    #[test]
    fn rejects_unmasked_or_out_of_range_redirection_updates() {
        let mut apic = FakeIoApic::new(0x20, 23);
        assert_eq!(
            program_masked_redirection(&mut apic, 120, 0x0001_0040),
            Err(IoApicInitError::InvalidRedirectionIndex)
        );
        assert_eq!(
            program_masked_redirection(&mut apic, 24, 0x0001_0040),
            Err(IoApicInitError::InvalidRedirectionIndex)
        );
        assert_eq!(
            program_masked_redirection(&mut apic, 0, 0x0000_0040),
            Err(IoApicInitError::InvalidRedirectionValue)
        );
        assert_eq!(
            program_masked_redirection(&mut apic, 0, 0x0001_00ff),
            Err(IoApicInitError::InvalidRedirectionValue)
        );
        assert!(apic.writes.is_empty());
    }

    #[test]
    fn only_unmasks_a_matching_route_with_a_registered_handler() {
        let mut apic = FakeIoApic::new(0x20, 23);
        let vector = 0x45;
        let low_register = (IOAPIC_REG_REDIR_BASE + 2 * 2) as u8;
        let high_register = low_register + 1;
        apic.registers[usize::from(low_register)] = IOAPIC_REDIR_MASKED | u32::from(vector);
        apic.registers[usize::from(high_register)] = 2 << 24;

        // SAFETY: the fake controller has no physical interrupt source.
        assert_eq!(
            unsafe { unmask_redirection(&mut apic, 2, vector) },
            Err(IoApicInitError::HandlerNotRegistered)
        );
        assert!(apic.writes.is_empty());

        // SAFETY: route remains masked and the test handler is static and IRQ-safe.
        assert_eq!(
            unsafe { register_device_irq_handler(vector, test_device_handler) },
            Ok(())
        );
        apic.registers[usize::from(low_register)] = IOAPIC_REDIR_MASKED | 0x46;
        // SAFETY: fake controller has no physical source and the handler remains registered.
        assert_eq!(
            unsafe { unmask_redirection(&mut apic, 2, vector) },
            Err(IoApicInitError::RedirectionVectorMismatch)
        );
        assert!(apic.writes.is_empty());

        apic.registers[usize::from(low_register)] = IOAPIC_REDIR_MASKED | u32::from(vector);
        // SAFETY: test-only fake route is initialized and the registered static
        // handler remains in place for the full unmask operation.
        assert_eq!(unsafe { unmask_redirection(&mut apic, 2, vector) }, Ok(()));
        assert_eq!(apic.registers[usize::from(low_register)], u32::from(vector));
        assert_eq!(apic.writes, [(low_register, u32::from(vector))]);
        // SAFETY: fake route is masked again and there can be no in-flight CPU handler.
        apic.registers[usize::from(low_register)] |= IOAPIC_REDIR_MASKED;
        assert_eq!(
            unsafe { unregister_device_irq_handler(vector, test_device_handler) },
            Ok(())
        );
    }
}
