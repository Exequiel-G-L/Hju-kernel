//! Local APIC capability and firmware-state validation for x86_64.
//!
//! This module decodes architectural state and provides testable Local APIC
//! setup policy over a register interface. Privileged MSR and MMIO access lives
//! in the kernel's x86_64 architecture layer.

const CPUID_APIC: u32 = 1 << 9;
const CPUID_X2APIC: u32 = 1 << 21;
const APIC_BASE_ADDRESS: u64 = 0x0000_000f_ffff_f000;
const APIC_BASE_BSP: u64 = 1 << 8;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_DEFINED: u64 =
    APIC_BASE_ADDRESS | APIC_BASE_BSP | APIC_BASE_X2APIC | APIC_BASE_ENABLE;
pub const IA32_APIC_BASE_MSR: u32 = 0x1b;

pub const APIC_REG_VERSION: u16 = 0x030;
pub const APIC_REG_ID: u16 = 0x020;
pub const APIC_REG_TASK_PRIORITY: u16 = 0x080;
pub const APIC_REG_EOI: u16 = 0x0b0;
pub const APIC_REG_SPURIOUS_VECTOR: u16 = 0x0f0;
pub const APIC_REG_ERROR_STATUS: u16 = 0x280;
pub const APIC_REG_ICR_LOW: u16 = 0x300;
pub const APIC_REG_ICR_HIGH: u16 = 0x310;
pub const APIC_REG_LVT_TIMER: u16 = 0x320;
pub const APIC_REG_LVT_THERMAL: u16 = 0x330;
pub const APIC_REG_LVT_PERFORMANCE: u16 = 0x340;
pub const APIC_REG_LVT_ERROR: u16 = 0x370;
pub const APIC_SPURIOUS_VECTOR: u8 = 0xff;
pub const APIC_ICR_DELIVERY_STATUS: u32 = 1 << 12;
const APIC_ICR_LEVEL_ASSERT: u32 = 1 << 14;
const APIC_ICR_TRIGGER_LEVEL: u32 = 1 << 15;
const APIC_ICR_SHORTHAND_SHIFT: u32 = 18;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpiKind {
    Fixed { vector: u8 },
    Nmi,
    Init,
    Startup { vector: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpiTarget {
    ApicId(u32),
    AllExcludingSelf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpiCommand {
    pub kind: IpiKind,
    pub target: IpiTarget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpiEncodingError {
    InvalidVector,
    XApicDestinationOutOfRange,
}

/// Encode one physical-destination IPI for xAPIC's split ICR registers.
pub fn encode_xapic_ipi(command: IpiCommand) -> Result<(u32, u32), IpiEncodingError> {
    let low = encode_ipi_low(command)?;
    let high = match command.target {
        IpiTarget::ApicId(apic_id) if apic_id <= u32::from(u8::MAX) => apic_id << 24,
        IpiTarget::ApicId(_) => return Err(IpiEncodingError::XApicDestinationOutOfRange),
        IpiTarget::AllExcludingSelf => 0,
    };
    Ok((high, low))
}

/// Encode one physical-destination IPI for the x2APIC 64-bit ICR MSR.
pub fn encode_x2apic_ipi(command: IpiCommand) -> Result<u64, IpiEncodingError> {
    let low = u64::from(encode_ipi_low(command)?);
    let destination = match command.target {
        IpiTarget::ApicId(apic_id) => u64::from(apic_id) << 32,
        IpiTarget::AllExcludingSelf => 0,
    };
    Ok(destination | low)
}

fn encode_ipi_low(command: IpiCommand) -> Result<u32, IpiEncodingError> {
    let (vector, delivery, level, trigger) = match command.kind {
        IpiKind::Fixed { vector } if vector >= 16 => (u32::from(vector), 0, 0, 0),
        IpiKind::Fixed { .. } => return Err(IpiEncodingError::InvalidVector),
        IpiKind::Nmi => (0, 4 << 8, 0, 0),
        IpiKind::Init => (0, 5 << 8, APIC_ICR_LEVEL_ASSERT, APIC_ICR_TRIGGER_LEVEL),
        IpiKind::Startup { vector } if vector != 0 => {
            (u32::from(vector), 6 << 8, APIC_ICR_LEVEL_ASSERT, 0)
        }
        IpiKind::Startup { .. } => return Err(IpiEncodingError::InvalidVector),
    };
    let shorthand = match command.target {
        IpiTarget::ApicId(_) => 0,
        IpiTarget::AllExcludingSelf => 3 << APIC_ICR_SHORTHAND_SHIFT,
    };
    Ok(vector | delivery | level | trigger | shorthand)
}

const APIC_LVT_MASKED: u32 = 1 << 16;
const APIC_SVR_SOFTWARE_ENABLE: u32 = 1 << 8;
const APIC_VERSION_MASK: u32 = 0xff;
const APIC_MAX_LVT_SHIFT: u32 = 16;
const APIC_MAX_LVT_MASK: u32 = 0xff;
const SPURIOUS_VECTOR_MIN: u8 = 32;

pub trait LocalApicRegisters {
    fn read(&mut self, register: u16) -> u32;
    fn write(&mut self, register: u16, value: u32);
    fn apic_id(&mut self) -> u32;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApicInitError {
    InvalidSpuriousVector,
    InvalidVersion,
    InvalidBaseAddress,
    NotBootstrapProcessor,
    NotApplicationProcessor,
    ApicModeUnsupported,
    ApicIdNotInMadt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApicVersion {
    pub version: u8,
    pub max_lvt_entry: u8,
    pub apic_id: u32,
}

/// Put the local APIC into a quiescent software-enabled state while the kernel
/// keeps IF clear. Timer-like LVT sources without handlers stay masked. LINT0
/// and LINT1 are preserved because firmware may configure them for NMI.
pub fn initialize_local_apic<R: LocalApicRegisters>(
    registers: &mut R,
    spurious_vector: u8,
) -> Result<ApicVersion, ApicInitError> {
    if spurious_vector < SPURIOUS_VECTOR_MIN {
        return Err(ApicInitError::InvalidSpuriousVector);
    }

    let version_register = registers.read(APIC_REG_VERSION);
    let version = (version_register & APIC_VERSION_MASK) as u8;
    let max_lvt_entry = ((version_register >> APIC_MAX_LVT_SHIFT) & APIC_MAX_LVT_MASK) as u8;
    if version == 0 || version == u8::MAX {
        return Err(ApicInitError::InvalidVersion);
    }

    registers.write(APIC_REG_TASK_PRIORITY, 0);
    registers.write(APIC_REG_LVT_TIMER, APIC_LVT_MASKED);
    if max_lvt_entry >= 3 {
        registers.write(APIC_REG_LVT_PERFORMANCE, APIC_LVT_MASKED);
    }
    if max_lvt_entry >= 4 {
        registers.write(APIC_REG_LVT_THERMAL, APIC_LVT_MASKED);
    }
    if max_lvt_entry >= 5 {
        registers.write(APIC_REG_LVT_ERROR, APIC_LVT_MASKED);
        // The architectural error status register is cleared by writing zero;
        // read it back between writes to complete the APIC transaction.
        registers.write(APIC_REG_ERROR_STATUS, 0);
        let _ = registers.read(APIC_REG_ERROR_STATUS);
        registers.write(APIC_REG_ERROR_STATUS, 0);
        let _ = registers.read(APIC_REG_ERROR_STATUS);
    }
    registers.write(
        APIC_REG_SPURIOUS_VECTOR,
        u32::from(spurious_vector) | APIC_SVR_SOFTWARE_ENABLE,
    );

    Ok(ApicVersion {
        version,
        max_lvt_entry,
        apic_id: registers.apic_id(),
    })
}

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
        APIC_REG_ERROR_STATUS, APIC_REG_LVT_ERROR, APIC_REG_LVT_PERFORMANCE, APIC_REG_LVT_THERMAL,
        APIC_REG_LVT_TIMER, APIC_REG_SPURIOUS_VECTOR, APIC_REG_TASK_PRIORITY, APIC_REG_VERSION,
        ApicCapabilities, ApicError, ApicInitError, ApicMode, ApicState, IpiCommand,
        IpiEncodingError, IpiKind, IpiTarget, LocalApicRegisters, decode_apic_state,
        encode_x2apic_ipi, encode_xapic_ipi, initialize_local_apic, validate_madt_address,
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

    #[derive(Default)]
    struct FakeApic {
        version: u32,
        id: u32,
        writes: std::vec::Vec<(u16, u32)>,
        reads: std::vec::Vec<u16>,
    }

    impl LocalApicRegisters for FakeApic {
        fn read(&mut self, register: u16) -> u32 {
            self.reads.push(register);
            if register == APIC_REG_VERSION {
                self.version
            } else {
                0
            }
        }

        fn write(&mut self, register: u16, value: u32) {
            self.writes.push((register, value));
        }

        fn apic_id(&mut self) -> u32 {
            self.id
        }
    }

    #[test]
    fn initializes_apic_masks_unhandled_lvt_and_preserves_lint() {
        let mut apic = FakeApic {
            version: 0x14 | (5 << 16),
            id: 0x31,
            ..FakeApic::default()
        };

        assert_eq!(
            initialize_local_apic(&mut apic, 0xff),
            Ok(super::ApicVersion {
                version: 0x14,
                max_lvt_entry: 5,
                apic_id: 0x31,
            })
        );
        assert_eq!(apic.writes[0], (APIC_REG_TASK_PRIORITY, 0));
        assert_eq!(apic.writes[1], (APIC_REG_LVT_TIMER, 1 << 16));
        assert_eq!(apic.writes[2], (APIC_REG_LVT_PERFORMANCE, 1 << 16));
        assert_eq!(apic.writes[3], (APIC_REG_LVT_THERMAL, 1 << 16));
        assert_eq!(apic.writes[4], (APIC_REG_LVT_ERROR, 1 << 16));
        assert_eq!(
            &apic.writes[5..7],
            &[(APIC_REG_ERROR_STATUS, 0), (APIC_REG_ERROR_STATUS, 0)]
        );
        assert_eq!(apic.writes[7], (APIC_REG_SPURIOUS_VECTOR, 0x1ff));
        assert_eq!(
            apic.reads,
            [
                APIC_REG_VERSION,
                APIC_REG_ERROR_STATUS,
                APIC_REG_ERROR_STATUS
            ]
        );
        assert!(!apic.writes.iter().any(|(register, _)| *register == 0x350)); // LINT0
        assert!(!apic.writes.iter().any(|(register, _)| *register == 0x360)); // LINT1
    }

    #[test]
    fn initializes_older_apic_versions_only_using_supported_lvt_entries() {
        let mut apic = FakeApic {
            version: 0x10 | (2 << 16),
            ..FakeApic::default()
        };
        initialize_local_apic(&mut apic, 0xff).unwrap();
        assert!(
            !apic
                .writes
                .iter()
                .any(|(register, _)| *register == APIC_REG_LVT_PERFORMANCE)
        );
        assert!(
            !apic
                .writes
                .iter()
                .any(|(register, _)| *register == APIC_REG_LVT_THERMAL)
        );
        assert!(
            !apic
                .writes
                .iter()
                .any(|(register, _)| *register == APIC_REG_LVT_ERROR)
        );
        assert_eq!(
            apic.writes
                .iter()
                .filter(|(register, _)| *register == APIC_REG_LVT_TIMER)
                .count(),
            1
        );
    }

    #[test]
    fn initializes_performance_and_thermal_lvt_at_their_architectural_limits() {
        for (max_lvt, performance, thermal) in [(3, true, false), (4, true, true)] {
            let mut apic = FakeApic {
                version: 0x14 | (max_lvt << 16),
                ..FakeApic::default()
            };
            initialize_local_apic(&mut apic, 0xff).unwrap();
            assert_eq!(
                apic.writes
                    .iter()
                    .any(|(register, _)| *register == APIC_REG_LVT_PERFORMANCE),
                performance
            );
            assert_eq!(
                apic.writes
                    .iter()
                    .any(|(register, _)| *register == APIC_REG_LVT_THERMAL),
                thermal
            );
            assert!(
                !apic
                    .writes
                    .iter()
                    .any(|(register, _)| *register == APIC_REG_LVT_ERROR)
            );
        }
    }

    #[test]
    fn rejects_invalid_spurious_vector_and_apic_version() {
        let mut apic = FakeApic::default();
        assert_eq!(
            initialize_local_apic(&mut apic, 31),
            Err(ApicInitError::InvalidSpuriousVector)
        );
        apic.version = 0;
        assert_eq!(
            initialize_local_apic(&mut apic, 0xff),
            Err(ApicInitError::InvalidVersion)
        );
        apic.version = 0xff;
        assert_eq!(
            initialize_local_apic(&mut apic, 0xff),
            Err(ApicInitError::InvalidVersion)
        );
    }

    #[test]
    fn encodes_fixed_init_and_startup_ipis_for_both_apic_modes() {
        let fixed = IpiCommand {
            kind: IpiKind::Fixed { vector: 0xf1 },
            target: IpiTarget::ApicId(0x2a),
        };
        assert_eq!(encode_xapic_ipi(fixed), Ok((0x2a00_0000, 0xf1)));
        assert_eq!(encode_x2apic_ipi(fixed), Ok((0x2a_u64 << 32) | 0xf1));

        let init = IpiCommand {
            kind: IpiKind::Init,
            target: IpiTarget::AllExcludingSelf,
        };
        assert_eq!(encode_xapic_ipi(init), Ok((0, 0x000c_c500)));
        assert_eq!(encode_x2apic_ipi(init), Ok(0x000c_c500));

        let stop = IpiCommand {
            kind: IpiKind::Nmi,
            target: IpiTarget::AllExcludingSelf,
        };
        assert_eq!(encode_xapic_ipi(stop), Ok((0, 0x000c_0400)));
        assert_eq!(encode_x2apic_ipi(stop), Ok(0x000c_0400));

        let startup = IpiCommand {
            kind: IpiKind::Startup { vector: 8 },
            target: IpiTarget::ApicId(0x1234_5678),
        };
        assert_eq!(
            encode_x2apic_ipi(startup),
            Ok((0x1234_5678_u64 << 32) | 0x0000_4608)
        );
    }

    #[test]
    fn rejects_invalid_ipi_vectors_and_unrepresentable_xapic_ids() {
        assert_eq!(
            encode_xapic_ipi(IpiCommand {
                kind: IpiKind::Fixed { vector: 15 },
                target: IpiTarget::ApicId(1),
            }),
            Err(IpiEncodingError::InvalidVector)
        );
        assert_eq!(
            encode_x2apic_ipi(IpiCommand {
                kind: IpiKind::Startup { vector: 0 },
                target: IpiTarget::ApicId(1),
            }),
            Err(IpiEncodingError::InvalidVector)
        );
        assert_eq!(
            encode_xapic_ipi(IpiCommand {
                kind: IpiKind::Init,
                target: IpiTarget::ApicId(256),
            }),
            Err(IpiEncodingError::XApicDestinationOutOfRange)
        );
    }
}
