//! Local APIC capability and firmware-state validation for x86_64.
//!
//! This module only decodes architectural state. It does not change APIC mode
//! or access MMIO, so callers can validate firmware configuration before
//! installing an interrupt controller driver.

const CPUID_APIC: u32 = 1 << 9;
const CPUID_X2APIC: u32 = 1 << 21;
const APIC_BASE_ADDRESS: u64 = 0x0000_000f_ffff_f000;
const APIC_BASE_BSP: u64 = 1 << 8;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_DEFINED: u64 =
    APIC_BASE_ADDRESS | APIC_BASE_BSP | APIC_BASE_X2APIC | APIC_BASE_ENABLE;
pub const IA32_APIC_BASE_MSR: u32 = 0x1b;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApicError {
    LocalApicUnsupported,
    X2ApicUnsupported,
    InvalidPhysicalAddressWidth,
    InvalidRegisterState,
    InvalidBaseAddress,
    MadtAddressMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApicCapabilities {
    pub local_apic: bool,
    pub x2apic: bool,
}

impl ApicCapabilities {
    /// Decode the APIC feature flags from CPUID leaf 1 ECX and EDX.
    pub const fn from_cpuid_leaf1(ecx: u32, edx: u32) -> Self {
        Self {
            local_apic: edx & CPUID_APIC != 0,
            x2apic: ecx & CPUID_X2APIC != 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApicMode {
    Disabled,
    XApic,
    X2Apic,
}

impl ApicMode {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::XApic => "xAPIC",
            Self::X2Apic => "x2APIC",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApicState {
    pub mode: ApicMode,
    /// The IA32_APIC_BASE physical address field. x2APIC uses MSRs instead of
    /// this MMIO window, but firmware still reports the field in the MSR.
    pub physical_base: u64,
    pub bootstrap_processor: bool,
}

/// Decode CPUID capabilities and IA32_APIC_BASE without modifying hardware.
pub fn decode_apic_state(
    capabilities: ApicCapabilities,
    base_msr: u64,
    physical_address_bits: u8,
) -> Result<ApicState, ApicError> {
    if !(36..=52).contains(&physical_address_bits) {
        return Err(ApicError::InvalidPhysicalAddressWidth);
    }
    if !capabilities.local_apic {
        return Err(ApicError::LocalApicUnsupported);
    }
    if !capabilities.x2apic && base_msr & APIC_BASE_X2APIC != 0 {
        return Err(ApicError::X2ApicUnsupported);
    }
    if base_msr & !APIC_BASE_DEFINED != 0 {
        return Err(ApicError::InvalidRegisterState);
    }

    let enabled = base_msr & APIC_BASE_ENABLE != 0;
    let x2apic = base_msr & APIC_BASE_X2APIC != 0;
    if x2apic && !enabled {
        return Err(ApicError::InvalidRegisterState);
    }

    let physical_base = base_msr & APIC_BASE_ADDRESS;
    let physical_mask = (1u64 << physical_address_bits) - 1;
    if physical_base & !physical_mask != 0 {
        return Err(ApicError::InvalidBaseAddress);
    }
    let mode = if !enabled {
        ApicMode::Disabled
    } else if x2apic {
        ApicMode::X2Apic
    } else {
        if physical_base == 0 {
            return Err(ApicError::InvalidBaseAddress);
        }
        ApicMode::XApic
    };

    Ok(ApicState {
        mode,
        physical_base,
        bootstrap_processor: base_msr & APIC_BASE_BSP != 0,
    })
}

/// Check the MADT's Local APIC address against the CPU MSR when xAPIC mode
/// actually uses the physical MMIO address. The address is informational in
/// x2APIC mode and is not compared there.
pub fn validate_madt_address(state: ApicState, madt_address: u64) -> Result<(), ApicError> {
    if madt_address == 0 || !madt_address.is_multiple_of(4096) {
        return Err(ApicError::InvalidBaseAddress);
    }
    if state.mode == ApicMode::XApic && state.physical_base != madt_address {
        return Err(ApicError::MadtAddressMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ApicCapabilities, ApicError, ApicMode, ApicState, decode_apic_state, validate_madt_address,
    };

    const APIC: u32 = 1 << 9;
    const X2APIC: u32 = 1 << 21;
    const APIC_ENABLE: u64 = 1 << 11;
    const X2APIC_ENABLE: u64 = 1 << 10;
    const BSP: u64 = 1 << 8;
    const APIC_BASE: u64 = 0xfee0_0000;

    fn capabilities() -> ApicCapabilities {
        ApicCapabilities::from_cpuid_leaf1(X2APIC, APIC)
    }

    #[test]
    fn decodes_cpuid_apic_capabilities() {
        assert_eq!(
            ApicCapabilities::from_cpuid_leaf1(0, 0),
            ApicCapabilities {
                local_apic: false,
                x2apic: false,
            }
        );
        assert_eq!(
            capabilities(),
            ApicCapabilities {
                local_apic: true,
                x2apic: true,
            }
        );
    }

    #[test]
    fn decodes_disabled_xapic_and_x2apic_states() {
        let caps = capabilities();
        assert_eq!(
            decode_apic_state(caps, APIC_BASE, 36).unwrap(),
            ApicState {
                mode: ApicMode::Disabled,
                physical_base: APIC_BASE,
                bootstrap_processor: false,
            }
        );
        assert_eq!(
            decode_apic_state(caps, APIC_BASE | APIC_ENABLE | BSP, 36).unwrap(),
            ApicState {
                mode: ApicMode::XApic,
                physical_base: APIC_BASE,
                bootstrap_processor: true,
            }
        );
        assert_eq!(
            decode_apic_state(caps, APIC_BASE | APIC_ENABLE | X2APIC_ENABLE | BSP, 36,)
                .unwrap()
                .mode,
            ApicMode::X2Apic
        );
    }

    #[test]
    fn rejects_unsupported_and_inconsistent_apic_state() {
        let no_apic = ApicCapabilities::from_cpuid_leaf1(0, 0);
        assert_eq!(
            decode_apic_state(no_apic, 0, 36),
            Err(ApicError::LocalApicUnsupported)
        );
        let xapic_only = ApicCapabilities::from_cpuid_leaf1(0, APIC);
        assert_eq!(
            decode_apic_state(xapic_only, APIC_BASE | APIC_ENABLE | X2APIC_ENABLE, 36),
            Err(ApicError::X2ApicUnsupported)
        );
        assert_eq!(
            decode_apic_state(capabilities(), APIC_BASE | X2APIC_ENABLE, 36),
            Err(ApicError::InvalidRegisterState)
        );
        assert_eq!(
            decode_apic_state(capabilities(), APIC_BASE | APIC_ENABLE | (1 << 9), 36),
            Err(ApicError::InvalidRegisterState)
        );
        assert_eq!(
            decode_apic_state(capabilities(), APIC_BASE | APIC_ENABLE, 35),
            Err(ApicError::InvalidPhysicalAddressWidth)
        );
    }

    #[test]
    fn validates_xapic_madt_address_but_not_unused_x2apic_base() {
        let xapic = decode_apic_state(capabilities(), APIC_BASE | APIC_ENABLE, 36).unwrap();
        assert_eq!(validate_madt_address(xapic, APIC_BASE), Ok(()));
        assert_eq!(
            validate_madt_address(xapic, 0xfec0_0000),
            Err(ApicError::MadtAddressMismatch)
        );
        assert_eq!(
            validate_madt_address(xapic, APIC_BASE + 1),
            Err(ApicError::InvalidBaseAddress)
        );

        let x2apic =
            decode_apic_state(capabilities(), APIC_BASE | APIC_ENABLE | X2APIC_ENABLE, 36).unwrap();
        assert_eq!(validate_madt_address(x2apic, APIC_BASE), Ok(()));
        assert_eq!(validate_madt_address(x2apic, 0xfec0_0000), Ok(()));
    }
}
