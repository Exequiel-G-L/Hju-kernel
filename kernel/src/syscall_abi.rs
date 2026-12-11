//! Stable, hardware-independent Hjú x86-64 process and syscall ABI primitives.
//!
//! This module defines the v1 register convention and validates user addresses
//! and return state. The privileged SYSCALL entry path and dispatcher are not
//! wired yet; keeping these contracts pure makes them testable before user mode
//! is enabled.

pub const ABI_MAJOR: u16 = 1;
pub const ABI_MINOR: u16 = 0;
pub const ABI_VERSION_WORD: u64 = (ABI_MAJOR as u64) << 32 | ABI_MINOR as u64;

/// Syscall number used by a future dispatcher to query this ABI version.
pub const SYS_ABI_VERSION: u64 = 0;

/// Highest canonical user virtual address for the kernel's current four-level
/// paging mode (48-bit virtual addresses).
pub const MAX_USER_ADDRESS: u64 = 0x0000_7fff_ffff_ffff;
pub const MAX_SYSCALL_ERRNO: u16 = 4095;
/// Ring-3 selectors in the kernel GDT: data slot 5 and code slot 6.
pub const USER_DATA_SELECTOR: u16 = (5 << 3) | 3;
pub const USER_CODE_SELECTOR: u16 = (6 << 3) | 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnknownSyscall(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum SyscallNumber {
    AbiVersion = SYS_ABI_VERSION,
}

impl TryFrom<u64> for SyscallNumber {
    type Error = UnknownSyscall;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            SYS_ABI_VERSION => Ok(Self::AbiVersion),
            _ => Err(UnknownSyscall(value)),
        }
    }
}

/// Arguments as received by the x86-64 SYSCALL instruction.
///
/// The number is in RAX. Arguments are in RDI, RSI, RDX, R10, R8, R9; RCX and
/// R11 are clobbered by the instruction. This matches the established x86-64
/// syscall register convention.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct SyscallArguments {
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
}

impl SyscallArguments {
    pub const fn from_registers(rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> Self {
        Self {
            arg0: rdi,
            arg1: rsi,
            arg2: rdx,
            arg3: r10,
            arg4: r8,
            arg5: r9,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Errno {
    OperationNotPermitted = 1,
    NoSuchFileOrDirectory = 2,
    Interrupted = 4,
    Io = 5,
    BadFileDescriptor = 9,
    TryAgain = 11,
    OutOfMemory = 12,
    PermissionDenied = 13,
    Fault = 14,
    Busy = 16,
    InvalidArgument = 22,
    NotImplemented = 38,
}

/// Raw value returned in RAX. Errors use the conventional negative errno
/// encoding in the inclusive range -1 through -4095.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct SyscallReturn(u64);

impl SyscallReturn {
    pub const fn success(value: u64) -> Self {
        Self(value)
    }

    pub const fn failure(error: Errno) -> Self {
        Self((-(error as i64)) as u64)
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub fn error_code(self) -> Option<u16> {
        let value = self.0 as i64;
        if value < 0 && value >= -(MAX_SYSCALL_ERRNO as i64) {
            Some((-value) as u16)
        } else {
            None
        }
    }
}

/// Dispatch the syscall operations implemented by the current ABI layer.
///
/// This is a pure kernel-side dispatcher; the privileged x86-64 entry stub is
/// not connected yet. Keeping dispatch semantics independent of CPU state
/// makes operation numbering and error behavior testable.
pub fn dispatch_syscall(number: u64, _arguments: SyscallArguments) -> SyscallReturn {
    match SyscallNumber::try_from(number) {
        Ok(SyscallNumber::AbiVersion) => SyscallReturn::success(ABI_VERSION_WORD),
        Err(UnknownSyscall(_)) => SyscallReturn::failure(Errno::NotImplemented),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserRangeError {
    EmptyRange,
    NullAddress,
    OutsideUserRange,
    Overflow,
}

/// A checked, non-empty byte range contained in the user half of the current
/// 48-bit virtual address space. This checks arithmetic and canonicality only;
/// callers must still verify that every covered page is mapped with the
/// required permissions before accessing the memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserAddressRange {
    start: u64,
    end_exclusive: u64,
}

impl UserAddressRange {
    pub fn new(start: u64, length: u64) -> Result<Self, UserRangeError> {
        if length == 0 {
            return Err(UserRangeError::EmptyRange);
        }
        if start == 0 {
            return Err(UserRangeError::NullAddress);
        }
        let last = start
            .checked_add(length - 1)
            .ok_or(UserRangeError::Overflow)?;
        if last > MAX_USER_ADDRESS {
            return Err(UserRangeError::OutsideUserRange);
        }
        Ok(Self {
            start,
            end_exclusive: last + 1,
        })
    }

    pub const fn start(self) -> u64 {
        self.start
    }

    /// The one-past-the-end value may equal MAX_USER_ADDRESS + 1.
    pub const fn end_exclusive(self) -> u64 {
        self.end_exclusive
    }

    pub const fn contains(self, address: u64) -> bool {
        address >= self.start && address < self.end_exclusive
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserContextError {
    InstructionPointerOutsideUserRange,
    StackPointerOutsideUserRange,
    InvalidCodeSelector,
    InvalidStackSelector,
    InvalidRflags,
}

/// Register state accepted for a future return to CPL 3.
///
/// Reserved bits are rejected. IOPL, NT, and VM are never accepted. The fixed
/// bit 1 is required; user-modifiable arithmetic, tracing, direction,
/// interrupt, resume, alignment-check, and ID bits may be preserved. Kernel
/// entry code must still clear DF (and AC when SMAP is enabled) before calling
/// Rust code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserReturnState {
    pub instruction_pointer: u64,
    pub stack_pointer: u64,
    pub rflags: u64,
}

/// Five-word IRETQ frame for entering a validated 64-bit ring-3 context.
/// Place these fields in this exact order on the current kernel stack.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct UserIretFrame {
    pub instruction_pointer: u64,
    pub code_segment: u64,
    pub rflags: u64,
    pub stack_pointer: u64,
    pub stack_segment: u64,
}

/// Register save area expected by a future x86-64 SYSCALL entry stub.
///
/// Fields are ordered from the top of the saved kernel stack. The first 15
/// words are general-purpose registers; the trailing five words are the
/// IRETQ frame. The entry stub must save these fields in exactly this order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct SyscallFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub user: UserIretFrame,
}

impl SyscallFrame {
    pub const fn arguments(&self) -> SyscallArguments {
        SyscallArguments::from_registers(self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9)
    }

    pub fn dispatch(&mut self) -> SyscallReturn {
        let result = dispatch_syscall(self.rax, self.arguments());
        self.rax = result.raw();
        result
    }

    pub fn validated_user_return(&self) -> Result<UserReturnState, UserContextError> {
        if self.user.code_segment != u64::from(USER_CODE_SELECTOR) {
            return Err(UserContextError::InvalidCodeSelector);
        }
        if self.user.stack_segment != u64::from(USER_DATA_SELECTOR) {
            return Err(UserContextError::InvalidStackSelector);
        }
        UserReturnState {
            instruction_pointer: self.user.instruction_pointer,
            stack_pointer: self.user.stack_pointer,
            rflags: self.user.rflags,
        }
        .validate()
    }
}

const RFLAGS_FIXED_ONE: u64 = 1 << 1;
const RFLAGS_USER_MUTABLE: u64 = (1 << 0)  // CF
    | (1 << 2)  // PF
    | (1 << 4)  // AF
    | (1 << 6)  // ZF
    | (1 << 7)  // SF
    | (1 << 8)  // TF
    | (1 << 9)  // IF
    | (1 << 10) // DF
    | (1 << 11) // OF
    | (1 << 16) // RF
    | (1 << 18) // AC
    | (1 << 21); // ID
const RFLAGS_USER_ALLOWED: u64 = RFLAGS_FIXED_ONE | RFLAGS_USER_MUTABLE;

impl UserReturnState {
    pub fn iret_frame(self) -> Result<UserIretFrame, UserContextError> {
        let state = self.validate()?;
        Ok(UserIretFrame {
            instruction_pointer: state.instruction_pointer,
            code_segment: u64::from(USER_CODE_SELECTOR),
            rflags: state.rflags,
            stack_pointer: state.stack_pointer,
            stack_segment: u64::from(USER_DATA_SELECTOR),
        })
    }

    pub fn validate(self) -> Result<Self, UserContextError> {
        if !is_user_address(self.instruction_pointer) {
            return Err(UserContextError::InstructionPointerOutsideUserRange);
        }
        if !is_user_address(self.stack_pointer) {
            return Err(UserContextError::StackPointerOutsideUserRange);
        }
        if self.rflags & RFLAGS_FIXED_ONE == 0 || self.rflags & !RFLAGS_USER_ALLOWED != 0 {
            return Err(UserContextError::InvalidRflags);
        }
        Ok(self)
    }
}

const fn is_user_address(address: u64) -> bool {
    address != 0 && address <= MAX_USER_ADDRESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_arguments_follow_the_x86_64_register_order() {
        assert_eq!(
            SyscallArguments::from_registers(1, 2, 3, 4, 5, 6),
            SyscallArguments {
                arg0: 1,
                arg1: 2,
                arg2: 3,
                arg3: 4,
                arg4: 5,
                arg5: 6,
            }
        );
    }

    #[test]
    fn syscall_number_decoder_rejects_unassigned_numbers() {
        assert_eq!(
            SyscallNumber::try_from(SYS_ABI_VERSION),
            Ok(SyscallNumber::AbiVersion)
        );
        assert_eq!(SyscallNumber::try_from(1), Err(UnknownSyscall(1)));
        assert_eq!(
            SyscallNumber::try_from(u64::MAX),
            Err(UnknownSyscall(u64::MAX))
        );
    }

    #[test]
    fn syscall_returns_encode_errno_and_only_classify_the_reserved_error_range() {
        let failure = SyscallReturn::failure(Errno::NotImplemented);
        assert_eq!(failure.raw(), (-38i64) as u64);
        assert_eq!(failure.error_code(), Some(38));
        assert_eq!(SyscallReturn::success(0).error_code(), None);
        assert_eq!(
            SyscallReturn::from_raw((-4095i64) as u64).error_code(),
            Some(4095)
        );
        assert_eq!(
            SyscallReturn::from_raw((-4096i64) as u64).error_code(),
            None
        );
    }

    #[test]
    fn dispatcher_returns_the_version_or_enosys_for_unknown_numbers() {
        let args = SyscallArguments::from_registers(9, 8, 7, 6, 5, 4);
        assert_eq!(
            dispatch_syscall(SYS_ABI_VERSION, args).raw(),
            ABI_VERSION_WORD
        );
        assert_eq!(ABI_VERSION_WORD >> 32, u64::from(ABI_MAJOR));
        assert_eq!(
            dispatch_syscall(u64::MAX, args).error_code(),
            Some(Errno::NotImplemented as u16)
        );
    }

    #[test]
    fn user_ranges_check_empty_null_overflow_and_the_upper_boundary() {
        assert_eq!(
            UserAddressRange::new(0x1000, 0),
            Err(UserRangeError::EmptyRange)
        );
        assert_eq!(
            UserAddressRange::new(0, 1),
            Err(UserRangeError::NullAddress)
        );
        assert_eq!(
            UserAddressRange::new(u64::MAX, 2),
            Err(UserRangeError::Overflow)
        );
        assert_eq!(
            UserAddressRange::new(MAX_USER_ADDRESS, 2),
            Err(UserRangeError::OutsideUserRange)
        );

        let last_byte = UserAddressRange::new(MAX_USER_ADDRESS, 1).unwrap();
        assert_eq!(last_byte.start(), MAX_USER_ADDRESS);
        assert_eq!(last_byte.end_exclusive(), MAX_USER_ADDRESS + 1);
        assert!(last_byte.contains(MAX_USER_ADDRESS));
        assert!(!last_byte.contains(MAX_USER_ADDRESS + 1));
    }

    #[test]
    fn user_iret_frame_has_the_expected_layout_and_ring3_selectors() {
        assert_eq!(core::mem::size_of::<UserIretFrame>(), 40);
        assert_eq!(core::mem::align_of::<UserIretFrame>(), 8);
        assert_eq!(core::mem::offset_of!(UserIretFrame, instruction_pointer), 0);
        assert_eq!(core::mem::offset_of!(UserIretFrame, code_segment), 8);
        assert_eq!(core::mem::offset_of!(UserIretFrame, rflags), 16);
        assert_eq!(core::mem::offset_of!(UserIretFrame, stack_pointer), 24);
        assert_eq!(core::mem::offset_of!(UserIretFrame, stack_segment), 32);

        let state = UserReturnState {
            instruction_pointer: 0x400000,
            stack_pointer: 0x700000,
            rflags: RFLAGS_FIXED_ONE | (1 << 9),
        };
        let frame = state.iret_frame().unwrap();
        assert_eq!(frame.instruction_pointer, state.instruction_pointer);
        assert_eq!(frame.code_segment, 0x33);
        assert_eq!(frame.rflags, state.rflags);
        assert_eq!(frame.stack_pointer, state.stack_pointer);
        assert_eq!(frame.stack_segment, 0x2b);
        assert_eq!(
            UserReturnState {
                stack_pointer: 0,
                ..state
            }
            .iret_frame(),
            Err(UserContextError::StackPointerOutsideUserRange)
        );
    }

    #[test]
    fn syscall_frame_layout_maps_register_arguments_and_validates_iret_selectors() {
        assert_eq!(core::mem::size_of::<SyscallFrame>(), 160);
        assert_eq!(core::mem::align_of::<SyscallFrame>(), 8);
        assert_eq!(core::mem::offset_of!(SyscallFrame, r15), 0);
        assert_eq!(core::mem::offset_of!(SyscallFrame, rax), 112);
        assert_eq!(core::mem::offset_of!(SyscallFrame, user), 120);

        let mut frame = SyscallFrame {
            rax: SYS_ABI_VERSION,
            rdi: 1,
            rsi: 2,
            rdx: 3,
            r10: 4,
            r8: 5,
            r9: 6,
            user: UserIretFrame {
                instruction_pointer: 0x400000,
                code_segment: u64::from(USER_CODE_SELECTOR),
                rflags: RFLAGS_FIXED_ONE | (1 << 9),
                stack_pointer: 0x700000,
                stack_segment: u64::from(USER_DATA_SELECTOR),
            },
            ..SyscallFrame::default()
        };
        assert_eq!(
            frame.arguments(),
            SyscallArguments::from_registers(1, 2, 3, 4, 5, 6)
        );
        assert_eq!(
            frame.validated_user_return().unwrap().instruction_pointer,
            0x400000
        );
        assert_eq!(frame.dispatch().raw(), ABI_VERSION_WORD);
        assert_eq!(frame.rax, ABI_VERSION_WORD);

        let mut bad_code = frame;
        bad_code.user.code_segment = 0x23;
        assert_eq!(
            bad_code.validated_user_return(),
            Err(UserContextError::InvalidCodeSelector)
        );
        let mut bad_stack = frame;
        bad_stack.user.stack_segment = 0x23;
        assert_eq!(
            bad_stack.validated_user_return(),
            Err(UserContextError::InvalidStackSelector)
        );
    }

    #[test]
    fn user_return_state_rejects_kernel_addresses_and_privileged_flags() {
        let valid = UserReturnState {
            instruction_pointer: 0x400000,
            stack_pointer: 0x7fff_ffff_f000,
            rflags: RFLAGS_FIXED_ONE | (1 << 9),
        };
        assert_eq!(valid.validate(), Ok(valid));

        assert_eq!(
            UserReturnState {
                instruction_pointer: 0xffff_8000_0000_0000,
                ..valid
            }
            .validate(),
            Err(UserContextError::InstructionPointerOutsideUserRange)
        );
        assert_eq!(
            UserReturnState {
                stack_pointer: 0,
                ..valid
            }
            .validate(),
            Err(UserContextError::StackPointerOutsideUserRange)
        );
        assert_eq!(
            UserReturnState {
                rflags: RFLAGS_FIXED_ONE | (3 << 12),
                ..valid
            }
            .validate(),
            Err(UserContextError::InvalidRflags)
        );
        assert_eq!(
            UserReturnState {
                rflags: RFLAGS_FIXED_ONE | (1 << 17),
                ..valid
            }
            .validate(),
            Err(UserContextError::InvalidRflags)
        );
        assert_eq!(
            UserReturnState {
                rflags: 1 << 9,
                ..valid
            }
            .validate(),
            Err(UserContextError::InvalidRflags)
        );
    }
}
