//! Pure selection and sizing of per-thread x86 extended processor state.
//!
//! User execution must preserve all enabled x87/SSE/AVX state. CPUID inputs
//! stay explicit so selection can be validated without privileged instructions.

use alloc::alloc::{alloc_zeroed, dealloc};
use core::{alloc::Layout, ptr::NonNull, slice};

pub const CPUID_FXSR: u32 = 1 << 24;
pub const CPUID_XSAVE: u32 = 1 << 26;
pub const CPUID_AVX: u32 = 1 << 28;
pub const CPUID_AVX512F: u32 = 1 << 16;

pub const XSTATE_X87: u64 = 1 << 0;
pub const XSTATE_SSE: u64 = 1 << 1;
pub const XSTATE_AVX: u64 = 1 << 2;
pub const XSTATE_AVX512_OPMASK: u64 = 1 << 5;
pub const XSTATE_AVX512_ZMM_HI256: u64 = 1 << 6;
pub const XSTATE_AVX512_HI16_ZMM: u64 = 1 << 7;
const XSTATE_LEGACY: u64 = XSTATE_X87 | XSTATE_SSE;
const XSTATE_AVX512: u64 = XSTATE_AVX512_OPMASK | XSTATE_AVX512_ZMM_HI256 | XSTATE_AVX512_HI16_ZMM;
const XSTATE_SUPPORTED_BY_KERNEL: u64 = XSTATE_LEGACY | XSTATE_AVX | XSTATE_AVX512;
const FXSAVE_AREA_SIZE: usize = 512;
const MIN_XSAVE_AREA_SIZE: usize = 576;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SaveMode {
    Fxsave,
    Xsave,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XstatePlan {
    pub mode: SaveMode,
    /// State components to enable in XCR0; zero for legacy FXSAVE.
    pub xcr0_mask: u64,
    /// Buffer size before the required 64-byte alignment.
    pub area_size: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XstateError {
    FxsaveUnavailable,
    MissingLegacyComponents,
    InvalidAreaSize,
    UnsupportedRequestedState,
    AreaTooSmall,
    InvalidPlan,
    AllocationFailed,
}

/// Owned, 64-byte-aligned storage initialized for the selected xstate format.
/// A task can own one buffer; mutable Rust access requires an exclusive borrow.
pub struct XstateBuffer {
    pointer: NonNull<u8>,
    layout: Layout,
    plan: XstatePlan,
}

impl XstateBuffer {
    pub fn new(plan: XstatePlan) -> Result<Self, XstateError> {
        validate_plan(plan)?;
        let layout = Layout::from_size_align(plan.area_size, 64)
            .map_err(|_| XstateError::InvalidAreaSize)?;
        // SAFETY: layout is valid and this allocation is exclusively owned.
        let pointer =
            NonNull::new(unsafe { alloc_zeroed(layout) }).ok_or(XstateError::AllocationFailed)?;
        let mut buffer = Self {
            pointer,
            layout,
            plan,
        };
        initialize_area(plan, buffer.as_mut_slice())?;
        Ok(buffer)
    }

    pub const fn plan(&self) -> XstatePlan {
        self.plan
    }

    pub const fn len(&self) -> usize {
        self.layout.size()
    }

    pub const fn is_empty(&self) -> bool {
        false
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.pointer.as_ptr()
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.pointer.as_ptr()
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the allocation is live and shared access is immutable.
        unsafe { slice::from_raw_parts(self.pointer.as_ptr(), self.layout.size()) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: &mut self uniquely borrows this allocation.
        unsafe { slice::from_raw_parts_mut(self.pointer.as_ptr(), self.layout.size()) }
    }
}

impl Drop for XstateBuffer {
    fn drop(&mut self) {
        // SAFETY: pointer and layout are the original live allocation.
        unsafe { dealloc(self.pointer.as_ptr(), self.layout) };
    }
}

/// Whether a processor can honor the kernel-wide state plan selected by the
/// bootstrap CPU. Area size is verified after setting XCR0 because component
/// layout and enabled-area size are enumerated by each processor.
pub fn supports(required: XstatePlan, candidate: XstatePlan) -> bool {
    match required.mode {
        SaveMode::Fxsave => true,
        SaveMode::Xsave => {
            candidate.mode == SaveMode::Xsave
                && candidate.xcr0_mask & required.xcr0_mask == required.xcr0_mask
        }
    }
}

/// Select a user-state set from CPUID leaves 1, 7.0, and 0D.0.
/// `supported_xstate` is EDX:EAX from CPUID.0D.0. `maximum_area_size` is ECX
/// from that leaf, the storage required for all user components supported by
/// the CPU; it remains a safe size when this plan enables only a subset.
pub fn plan(
    cpuid1_ecx: u32,
    cpuid1_edx: u32,
    cpuid7_ebx: u32,
    supported_xstate: u64,
    maximum_area_size: u32,
) -> Result<XstatePlan, XstateError> {
    if cpuid1_edx & CPUID_FXSR == 0 {
        return Err(XstateError::FxsaveUnavailable);
    }
    if cpuid1_ecx & CPUID_XSAVE == 0 {
        return Ok(XstatePlan {
            mode: SaveMode::Fxsave,
            xcr0_mask: 0,
            area_size: FXSAVE_AREA_SIZE,
        });
    }
    if supported_xstate & XSTATE_LEGACY != XSTATE_LEGACY {
        return Err(XstateError::MissingLegacyComponents);
    }
    let area_size = usize::try_from(maximum_area_size).map_err(|_| XstateError::InvalidAreaSize)?;
    if area_size < MIN_XSAVE_AREA_SIZE {
        return Err(XstateError::InvalidAreaSize);
    }

    let mut xcr0_mask = XSTATE_LEGACY;
    let avx_available = cpuid1_ecx & CPUID_AVX != 0 && supported_xstate & XSTATE_AVX != 0;
    if avx_available {
        xcr0_mask |= XSTATE_AVX;
        if cpuid7_ebx & CPUID_AVX512F != 0 && supported_xstate & XSTATE_AVX512 == XSTATE_AVX512 {
            xcr0_mask |= XSTATE_AVX512;
        }
    }
    Ok(XstatePlan {
        mode: SaveMode::Xsave,
        xcr0_mask,
        area_size,
    })
}

/// Initialize one aligned save area into the processor's architectural reset
/// state. XSAVE uses a zeroed header (all components in init state); FXSAVE
/// requires explicit x87 control-word and MXCSR defaults.
pub fn initialize_area(plan: XstatePlan, area: &mut [u8]) -> Result<(), XstateError> {
    validate_plan(plan)?;
    if area.len() < plan.area_size {
        return Err(XstateError::AreaTooSmall);
    }
    let area = &mut area[..plan.area_size];
    area.fill(0);
    if plan.mode == SaveMode::Fxsave {
        area[..2].copy_from_slice(&0x037fu16.to_le_bytes());
        area[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
    }
    Ok(())
}

fn validate_plan(plan: XstatePlan) -> Result<(), XstateError> {
    match plan.mode {
        SaveMode::Fxsave if plan.xcr0_mask != 0 || plan.area_size < FXSAVE_AREA_SIZE => {
            Err(XstateError::InvalidPlan)
        }
        SaveMode::Xsave
            if !valid_xcr0_mask(plan.xcr0_mask) || plan.area_size < MIN_XSAVE_AREA_SIZE =>
        {
            Err(XstateError::InvalidPlan)
        }
        _ => Ok(()),
    }
}

fn valid_xcr0_mask(mask: u64) -> bool {
    let avx512_mask = mask & XSTATE_AVX512;
    mask & XSTATE_LEGACY == XSTATE_LEGACY
        && mask & !XSTATE_SUPPORTED_BY_KERNEL == 0
        && (avx512_mask == 0 || (avx512_mask == XSTATE_AVX512 && mask & XSTATE_AVX != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_fxsave_as_a_fallback_when_xsave_is_absent() {
        assert_eq!(
            plan(0, CPUID_FXSR, 0, 0, 0),
            Ok(XstatePlan {
                mode: SaveMode::Fxsave,
                xcr0_mask: 0,
                area_size: FXSAVE_AREA_SIZE,
            })
        );
    }

    #[test]
    fn requires_fxsave_and_both_legacy_xstate_components() {
        assert_eq!(plan(0, 0, 0, 0, 0), Err(XstateError::FxsaveUnavailable));
        assert_eq!(
            plan(CPUID_XSAVE, CPUID_FXSR, 0, XSTATE_X87, 832),
            Err(XstateError::MissingLegacyComponents)
        );
    }

    #[test]
    fn enables_avx_only_when_the_cpu_and_xcr0_support_ymm_state() {
        let selected = plan(
            CPUID_XSAVE | CPUID_AVX,
            CPUID_FXSR,
            0,
            XSTATE_LEGACY | XSTATE_AVX,
            832,
        )
        .unwrap();
        assert_eq!(selected.mode, SaveMode::Xsave);
        assert_eq!(selected.xcr0_mask, XSTATE_LEGACY | XSTATE_AVX);
        assert_eq!(selected.area_size, 832);

        let no_ymm = plan(CPUID_XSAVE | CPUID_AVX, CPUID_FXSR, 0, XSTATE_LEGACY, 832).unwrap();
        assert_eq!(no_ymm.xcr0_mask, XSTATE_LEGACY);
        let no_cpu_avx = plan(CPUID_XSAVE, CPUID_FXSR, 0, XSTATE_LEGACY | XSTATE_AVX, 832).unwrap();
        assert_eq!(no_cpu_avx.xcr0_mask, XSTATE_LEGACY);
    }

    #[test]
    fn selects_avx512_only_with_feature_and_complete_state_components() {
        let complete = plan(
            CPUID_XSAVE | CPUID_AVX,
            CPUID_FXSR,
            CPUID_AVX512F,
            XSTATE_LEGACY | XSTATE_AVX | XSTATE_AVX512,
            2688,
        )
        .unwrap();
        assert_eq!(
            complete.xcr0_mask,
            XSTATE_LEGACY | XSTATE_AVX | XSTATE_AVX512
        );

        let partial = plan(
            CPUID_XSAVE | CPUID_AVX,
            CPUID_FXSR,
            CPUID_AVX512F,
            XSTATE_LEGACY | XSTATE_AVX | XSTATE_AVX512_OPMASK,
            2688,
        )
        .unwrap();
        assert_eq!(partial.xcr0_mask, XSTATE_LEGACY | XSTATE_AVX);

        let no_avx512f = plan(
            CPUID_XSAVE | CPUID_AVX,
            CPUID_FXSR,
            0,
            XSTATE_LEGACY | XSTATE_AVX | XSTATE_AVX512,
            2688,
        )
        .unwrap();
        assert_eq!(no_avx512f.xcr0_mask, XSTATE_LEGACY | XSTATE_AVX);
    }

    #[test]
    fn checks_ap_support_against_the_bootstrap_xstate_plan() {
        let fxsave = XstatePlan {
            mode: SaveMode::Fxsave,
            xcr0_mask: 0,
            area_size: FXSAVE_AREA_SIZE,
        };
        let avx = XstatePlan {
            mode: SaveMode::Xsave,
            xcr0_mask: XSTATE_LEGACY | XSTATE_AVX,
            area_size: 832,
        };
        let avx512 = XstatePlan {
            mode: SaveMode::Xsave,
            xcr0_mask: XSTATE_LEGACY | XSTATE_AVX | XSTATE_AVX512,
            area_size: 2688,
        };
        assert!(supports(fxsave, fxsave));
        assert!(supports(fxsave, avx));
        assert!(supports(avx, avx512));
        assert!(!supports(avx512, avx));
        assert!(!supports(avx, fxsave));
    }

    #[test]
    fn rejects_xsave_areas_smaller_than_the_architectural_header() {
        assert_eq!(
            plan(CPUID_XSAVE, CPUID_FXSR, 0, XSTATE_LEGACY, 575),
            Err(XstateError::InvalidAreaSize)
        );
        assert_eq!(
            plan(CPUID_XSAVE, CPUID_FXSR, 0, XSTATE_LEGACY, 0),
            Err(XstateError::InvalidAreaSize)
        );
    }

    #[test]
    fn initializes_fxsave_and_xsave_buffers_to_valid_reset_state() {
        let fxsave = XstatePlan {
            mode: SaveMode::Fxsave,
            xcr0_mask: 0,
            area_size: FXSAVE_AREA_SIZE,
        };
        let mut legacy_area = [0xff; FXSAVE_AREA_SIZE];
        initialize_area(fxsave, &mut legacy_area).unwrap();
        assert_eq!(&legacy_area[0..2], &0x037fu16.to_le_bytes());
        assert_eq!(&legacy_area[24..28], &0x1f80u32.to_le_bytes());
        assert!(legacy_area[2..24].iter().all(|byte| *byte == 0));

        let xsave = XstatePlan {
            mode: SaveMode::Xsave,
            xcr0_mask: XSTATE_LEGACY | XSTATE_AVX,
            area_size: 832,
        };
        let mut extended_area = [0xff; 832];
        initialize_area(xsave, &mut extended_area).unwrap();
        assert!(extended_area.iter().all(|byte| *byte == 0));
        assert_eq!(
            initialize_area(xsave, &mut [0; 831]),
            Err(XstateError::AreaTooSmall)
        );
    }

    #[test]
    fn rejects_malformed_plans_without_mutating_the_buffer() {
        let invalid_plans = [
            XstatePlan {
                mode: SaveMode::Fxsave,
                xcr0_mask: XSTATE_LEGACY,
                area_size: FXSAVE_AREA_SIZE,
            },
            XstatePlan {
                mode: SaveMode::Xsave,
                xcr0_mask: XSTATE_X87,
                area_size: MIN_XSAVE_AREA_SIZE,
            },
            XstatePlan {
                mode: SaveMode::Xsave,
                xcr0_mask: XSTATE_LEGACY,
                area_size: FXSAVE_AREA_SIZE,
            },
            XstatePlan {
                mode: SaveMode::Xsave,
                xcr0_mask: XSTATE_LEGACY | XSTATE_AVX | XSTATE_AVX512_OPMASK,
                area_size: MIN_XSAVE_AREA_SIZE,
            },
            XstatePlan {
                mode: SaveMode::Xsave,
                xcr0_mask: XSTATE_LEGACY | (1 << 12),
                area_size: MIN_XSAVE_AREA_SIZE,
            },
        ];

        for plan in invalid_plans {
            let mut area = [0xa5; FXSAVE_AREA_SIZE];
            assert_eq!(
                initialize_area(plan, &mut area),
                Err(XstateError::InvalidPlan)
            );
            assert!(area.iter().all(|byte| *byte == 0xa5));
        }
    }

    #[test]
    fn owned_buffers_are_aligned_sized_and_initialized() {
        for plan in [
            XstatePlan {
                mode: SaveMode::Fxsave,
                xcr0_mask: 0,
                area_size: FXSAVE_AREA_SIZE,
            },
            XstatePlan {
                mode: SaveMode::Xsave,
                xcr0_mask: XSTATE_LEGACY | XSTATE_AVX,
                area_size: 832,
            },
        ] {
            let buffer = XstateBuffer::new(plan).unwrap();
            assert_eq!(buffer.plan(), plan);
            assert_eq!(buffer.len(), plan.area_size);
            assert!(!buffer.is_empty());
            assert_eq!(buffer.as_ptr() as usize % 64, 0);
            match plan.mode {
                SaveMode::Fxsave => {
                    assert_eq!(&buffer.as_slice()[..2], &0x037fu16.to_le_bytes());
                    assert_eq!(&buffer.as_slice()[24..28], &0x1f80u32.to_le_bytes());
                }
                SaveMode::Xsave => assert!(buffer.as_slice().iter().all(|byte| *byte == 0)),
            }
        }
    }
}
