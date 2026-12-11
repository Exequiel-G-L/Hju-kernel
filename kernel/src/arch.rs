//! x86_64 CPU tables owned by the kernel.
use alloc::alloc::{alloc_zeroed, dealloc};
use core::{
    alloc::Layout,
    arch::{
        asm, global_asm,
        x86_64::{__cpuid, __cpuid_count},
    },
    mem::size_of,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
};
use egl_kernel::apic::{
    self, ApicCapabilities, ApicError, ApicInitError, ApicState, ApicVersion, LocalApicRegisters,
    initialize_local_apic as initialize_apic_registers,
};
use egl_kernel::interrupts::dispatch_device_irq;
use egl_kernel::ioapic::{
    IoApicInfo, IoApicInitError, IoApicRegisters, mask_all_redirections as mask_io_apic_inputs,
    unmask_redirection as unmask_io_apic_input,
};
use egl_kernel::smp::{self, TLB_SHOOTDOWN_VECTOR};
use egl_kernel::syscall_abi::{USER_CODE_SELECTOR, USER_DATA_SELECTOR};
use egl_kernel::xstate::{self, SaveMode, XstatePlan};

global_asm!(
    ".macro HJU_OUT",
    "mov r11b, al",
    "mov ecx, 100000",
    "8:",
    "mov dx, 0x3fd",
    "in al, dx",
    "test al, 0x20",
    "jnz 9f",
    "loop 8b",
    "9:",
    "mov dx, 0x3f8",
    "mov al, r11b",
    "out dx, al",
    ".endm",
    ".macro HJU_PRINT_HEX64 value",
    "mov r15, \\value",
    "mov r14d, 16",
    ".Lhju_hex\\@:",
    "mov rax, r15",
    "shr rax, 60",
    "and al, 0x0f",
    "add al, '0'",
    "cmp al, '9'",
    "jbe .Lhju_hex_digit\\@",
    "add al, 7",
    ".Lhju_hex_digit\\@:",
    "HJU_OUT",
    "shl r15, 4",
    "dec r14d",
    "jnz .Lhju_hex\\@",
    ".endm",
    ".macro HJU_EXCEPTION n, error_code",
    ".global hju_exception_\\n",
    "hju_exception_\\n:",
    "cli",
    "mov r12d, \\n",
    ".if \\error_code",
    "mov r9, [rsp]",
    "mov r8, [rsp + 8]",
    "mov r10, [rsp + 24]",
    ".else",
    "xor r9d, r9d",
    "mov r8, [rsp]",
    "mov r10, [rsp + 16]",
    ".endif",
    "jmp hju_exception_common",
    ".endm",
    "HJU_EXCEPTION 0, 0",
    "HJU_EXCEPTION 1, 0",
    "HJU_EXCEPTION 2, 0",
    "HJU_EXCEPTION 3, 0",
    "HJU_EXCEPTION 4, 0",
    "HJU_EXCEPTION 5, 0",
    "HJU_EXCEPTION 6, 0",
    "HJU_EXCEPTION 7, 0",
    "HJU_EXCEPTION 8, 1",
    "HJU_EXCEPTION 9, 0",
    "HJU_EXCEPTION 10, 1",
    "HJU_EXCEPTION 11, 1",
    "HJU_EXCEPTION 12, 1",
    "HJU_EXCEPTION 13, 1",
    "HJU_EXCEPTION 14, 1",
    "HJU_EXCEPTION 15, 0",
    "HJU_EXCEPTION 16, 0",
    "HJU_EXCEPTION 17, 1",
    "HJU_EXCEPTION 18, 0",
    "HJU_EXCEPTION 19, 0",
    "HJU_EXCEPTION 20, 0",
    "HJU_EXCEPTION 21, 1",
    "HJU_EXCEPTION 22, 0",
    "HJU_EXCEPTION 23, 0",
    "HJU_EXCEPTION 24, 0",
    "HJU_EXCEPTION 25, 0",
    "HJU_EXCEPTION 26, 0",
    "HJU_EXCEPTION 27, 0",
    "HJU_EXCEPTION 28, 0",
    "HJU_EXCEPTION 29, 1",
    "HJU_EXCEPTION 30, 1",
    "HJU_EXCEPTION 31, 0",
    ".global hju_spurious_interrupt",
    "hju_spurious_interrupt:",
    "iretq",
    ".macro HJU_IRQ vector",
    ".global hju_irq_\\vector",
    "hju_irq_\\vector:",
    "push 0",
    "mov byte ptr [rsp], \\vector",
    "jmp hju_interrupt_common",
    ".endm",
    ".irp vector, 32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254",
    "HJU_IRQ \\vector",
    ".endr",
    ".p2align 3",
    ".global hju_irq_stub_table",
    "hju_irq_stub_table:",
    ".irp vector, 32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254",
    ".quad hju_irq_\\vector",
    ".endr",
    "hju_interrupt_common:",
    "push rax",
    "push rbx",
    "push rcx",
    "push rdx",
    "push rbp",
    "push rsi",
    "push rdi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov r12, rsp",
    "and rsp, -64",
    "mov r13, qword ptr [rip + {xstate_plan_size}]",
    "add r13, 63",
    "and r13, -64",
    "sub rsp, r13",
    "mov r13, rsp",
    "cmp byte ptr [rip + {xstate_plan_mode}], 0",
    "jne .Lhju_interrupt_xsave",
    "fxsave64 [r13]",
    "jmp .Lhju_interrupt_xstate_saved",
    ".Lhju_interrupt_xsave:",
    "mov rax, qword ptr [rip + {xstate_plan_mask}]",
    "mov rdx, rax",
    "shr rdx, 32",
    "xsave64 [r13]",
    ".Lhju_interrupt_xstate_saved:",
    "mov rdi, qword ptr [r12 + 120]",
    "cld",
    "call hju_interrupt_dispatch",
    "cmp byte ptr [rip + {xstate_plan_mode}], 0",
    "jne .Lhju_interrupt_xrstor",
    "fxrstor64 [r13]",
    "jmp .Lhju_interrupt_xstate_restored",
    ".Lhju_interrupt_xrstor:",
    "mov rax, qword ptr [rip + {xstate_plan_mask}]",
    "mov rdx, rax",
    "shr rdx, 32",
    "xrstor64 [r13]",
    ".Lhju_interrupt_xstate_restored:",
    "mov rsp, r12",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdi",
    "pop rsi",
    "pop rbp",
    "pop rdx",
    "pop rcx",
    "pop rbx",
    "pop rax",
    "add rsp, 8",
    "iretq",
    ".global hju_exception_unknown",
    "hju_exception_unknown:",
    "cli",
    "mov r12d, 255",
    "xor r9d, r9d",
    "mov r8, [rsp]",
    "mov r10, [rsp + 16]",
    "hju_exception_common:",
    "mov dx, 0x3f8",
    "mov al, 'E'",
    "HJU_OUT",
    "mov eax, r12d",
    "shr eax, 4",
    "and al, 0x0f",
    "add al, '0'",
    "cmp al, '9'",
    "jbe 1f",
    "add al, 7",
    "1:",
    "HJU_OUT",
    "mov eax, r12d",
    "and al, 0x0f",
    "add al, '0'",
    "cmp al, '9'",
    "jbe 2f",
    "add al, 7",
    "2:",
    "HJU_OUT",
    "mov al, ' '",
    "HJU_OUT",
    "mov al, 'R'",
    "HJU_OUT",
    "mov al, 'I'",
    "HJU_OUT",
    "mov al, 'P'",
    "HJU_OUT",
    "mov al, '='",
    "HJU_OUT",
    "mov al, '0'",
    "HJU_OUT",
    "mov al, 'x'",
    "HJU_OUT",
    "HJU_PRINT_HEX64 r8",
    "mov al, ' '",
    "HJU_OUT",
    "mov al, 'E'",
    "HJU_OUT",
    "mov al, 'R'",
    "HJU_OUT",
    "mov al, 'R'",
    "HJU_OUT",
    "mov al, '='",
    "HJU_OUT",
    "mov al, '0'",
    "HJU_OUT",
    "mov al, 'x'",
    "HJU_OUT",
    "HJU_PRINT_HEX64 r9",
    "mov al, ' '",
    "HJU_OUT",
    "mov al, 'F'",
    "HJU_OUT",
    "mov al, 'L'",
    "HJU_OUT",
    "mov al, 'A'",
    "HJU_OUT",
    "mov al, 'G'",
    "HJU_OUT",
    "mov al, 'S'",
    "HJU_OUT",
    "mov al, '='",
    "HJU_OUT",
    "mov al, '0'",
    "HJU_OUT",
    "mov al, 'x'",
    "HJU_OUT",
    "HJU_PRINT_HEX64 r10",
    "cmp r12d, 14",
    "jne 3f",
    "mov r13, cr2",
    "mov al, ' '",
    "HJU_OUT",
    "mov al, 'C'",
    "HJU_OUT",
    "mov al, 'R'",
    "HJU_OUT",
    "mov al, '2'",
    "HJU_OUT",
    "mov al, '='",
    "HJU_OUT",
    "HJU_PRINT_HEX64 r13",
    "3:",
    "mov al, 13",
    "HJU_OUT",
    "mov al, 10",
    "HJU_OUT",
    "2:",
    "hlt",
    "jmp 2b",
    xstate_plan_mode = sym XSTATE_PLAN_MODE,
    xstate_plan_mask = sym XSTATE_PLAN_MASK,
    xstate_plan_size = sym XSTATE_PLAN_SIZE,
);

global_asm!(include_str!("ap_trampoline.S"));

#[repr(C, packed)]
struct TablePointer {
    limit: u16,
    base: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtGate {
    offset_low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    offset_middle: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtGate {
    const EMPTY: Self = Self {
        offset_low: 0,
        selector: 0,
        ist: 0,
        attributes: 0,
        offset_middle: 0,
        offset_high: 0,
        reserved: 0,
    };

    fn interrupt(handler: usize, selector: u16, ist: u8) -> Self {
        Self {
            offset_low: handler as u16,
            selector,
            ist: ist & 0x7,
            attributes: 0x8E,
            offset_middle: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }
}

#[repr(C, packed(4))]
struct TaskStateSegment {
    reserved0: u32,
    privilege_stack_table: [u64; 3],
    reserved1: u64,
    interrupt_stack_table: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    io_map_base: u16,
}

const STACK_SIZE: usize = 16 * 1024;
// Bound the xstate scratch area to half of the dedicated IRQ stack.
const MAX_INTERRUPT_XSTATE_AREA_SIZE: usize = STACK_SIZE / 2;
const _: () = assert!(USER_DATA_SELECTOR == 0x2b);
const _: () = assert!(USER_CODE_SELECTOR == 0x33);
#[repr(align(16))]
struct CpuStack([u8; STACK_SIZE]);

struct ApInterruptState {
    gdt: [u64; 7],
    tss: TaskStateSegment,
    xstate_area: u64,
    ring0_stack: CpuStack,
    double_fault_stack: CpuStack,
    nmi_stack: CpuStack,
    page_fault_stack: CpuStack,
    irq_stack: CpuStack,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApArchitectureError {
    InvalidCpuIndex,
    AlreadyPrepared,
    AllocationFailed,
    StateUnavailable,
    IncompatibleNxSupport,
    IncompatibleXstateSupport,
    InvalidXstateArea,
    InvalidTrampolineAddress,
    TrampolineTooLarge,
    KernelRootAbove4GiB,
    LocalApicUnavailable,
}

static AP_INTERRUPT_STATES: [AtomicU64; smp::MAX_CPUS] =
    [const { AtomicU64::new(0) }; smp::MAX_CPUS];
static XSTATE_PLAN_READY: AtomicBool = AtomicBool::new(false);
static XSTATE_PLAN_MODE: AtomicU8 = AtomicU8::new(0);
static XSTATE_PLAN_MASK: AtomicU64 = AtomicU64::new(0);
static XSTATE_PLAN_SIZE: AtomicU64 = AtomicU64::new(512);
static BSP_XSTATE_AREA_POINTER: AtomicU64 = AtomicU64::new(0);
static BSP_XSTATE_AREA_SIZE: AtomicU64 = AtomicU64::new(0);

static mut GDT: [u64; 7] = [0; 7];
static mut IDT: [IdtGate; 256] = [IdtGate::EMPTY; 256];
static mut TSS: TaskStateSegment = TaskStateSegment {
    reserved0: 0,
    privilege_stack_table: [0; 3],
    reserved1: 0,
    interrupt_stack_table: [0; 7],
    reserved2: 0,
    reserved3: 0,
    io_map_base: 0,
};
static mut RING0_STACK: CpuStack = CpuStack([0; STACK_SIZE]);
static mut DOUBLE_FAULT_STACK: CpuStack = CpuStack([0; STACK_SIZE]);
static mut NMI_STACK: CpuStack = CpuStack([0; STACK_SIZE]);
static mut PAGE_FAULT_STACK: CpuStack = CpuStack([0; STACK_SIZE]);
static mut IRQ_STACK: CpuStack = CpuStack([0; STACK_SIZE]);
static NX_ENABLED: AtomicBool = AtomicBool::new(false);
static LOCAL_APIC_EOI_MODE: AtomicU8 = AtomicU8::new(0);
static LOCAL_APIC_EOI_BASE: AtomicU64 = AtomicU64::new(0);
static LOCAL_APIC_PHYSICAL_BASE: AtomicU64 = AtomicU64::new(0);
static INTERRUPT_COUNTS: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
const LOCAL_APIC_EOI_XAPIC: u8 = 1;
const LOCAL_APIC_EOI_X2APIC: u8 = 2;
const X2APIC_ICR_MSR: u32 = 0x830;
const X2APIC_ID_MSR: u32 = 0x802;
const MAX_XAPIC_IPI_POLLS: usize = 1_000_000;

unsafe extern "C" {
    static hju_ap_trampoline_start: u8;
    static hju_ap_trampoline_end: u8;
    static hju_ap_trampoline_gdt: u8;
    static hju_ap_trampoline_gdtr: u8;
    static hju_ap_trampoline_long_mode: u8;
    static hju_ap_trampoline_lm_far: u8;
    static hju_ap_trampoline_apic_mode: u8;
    static hju_ap_trampoline_apic_base: u8;
    static hju_ap_trampoline_cr3: u8;
    static hju_ap_trampoline_nx_enabled: u8;
    static hju_ap_trampoline_entry_pointer: u8;
    static hju_ap_trampoline_mailbox_pointer: u8;
    fn hju_ap_entry(index: u64) -> !;
    fn hju_exception_unknown() -> !;
    fn hju_spurious_interrupt();
    static hju_irq_stub_table: [usize; 223];
    fn hju_exception_0() -> !;
    fn hju_exception_1() -> !;
    fn hju_exception_2() -> !;
    fn hju_exception_3() -> !;
    fn hju_exception_4() -> !;
    fn hju_exception_5() -> !;
    fn hju_exception_6() -> !;
    fn hju_exception_7() -> !;
    fn hju_exception_8() -> !;
    fn hju_exception_9() -> !;
    fn hju_exception_10() -> !;
    fn hju_exception_11() -> !;
    fn hju_exception_12() -> !;
    fn hju_exception_13() -> !;
    fn hju_exception_14() -> !;
    fn hju_exception_15() -> !;
    fn hju_exception_16() -> !;
    fn hju_exception_17() -> !;
    fn hju_exception_18() -> !;
    fn hju_exception_19() -> !;
    fn hju_exception_20() -> !;
    fn hju_exception_21() -> !;
    fn hju_exception_22() -> !;
    fn hju_exception_23() -> !;
    fn hju_exception_24() -> !;
    fn hju_exception_25() -> !;
    fn hju_exception_26() -> !;
    fn hju_exception_27() -> !;
    fn hju_exception_28() -> !;
    fn hju_exception_29() -> !;
    fn hju_exception_30() -> !;
    fn hju_exception_31() -> !;
}

/// Install a private ring-0 GDT and IDT before kernel setup.
/// Exceptions fail-stop; external vectors count and acknowledge the Local APIC
/// until device-specific handlers and routing are installed.
pub fn init() {
    let features = match enable_cpu_protections(None) {
        Ok(features) => features,
        Err(_) => {
            crate::serial::write(b"CPU error: xstate configuration failed\r\n");
            halt_current_cpu();
        }
    };
    publish_xstate_plan(features.xstate_plan);
    NX_ENABLED.store(features.nx_enabled, Ordering::Release);
    unsafe { initialize_gdt_and_tss() };
    let gdtr = TablePointer {
        limit: (size_of::<[u64; 7]>() - 1) as u16,
        base: core::ptr::addr_of!(GDT) as u64,
    };
    // SAFETY: GDT remains static and the far return reloads CS with its code selector.
    unsafe {
        asm!("lgdt [{0}]", in(reg) &gdtr, options(readonly, nostack, preserves_flags));
        asm!(
            "push 0x08",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "xor eax, eax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ax, 0x18",
            "ltr ax",
            out("rax") _,
        );
    }

    let selector: u16;
    // SAFETY: reading the selector is safe and the newly loaded CS is 0x08.
    unsafe {
        asm!("mov {0:x}, cs", out(reg) selector, options(nomem, nostack, preserves_flags));
    }
    let handlers: [unsafe extern "C" fn() -> !; 32] = [
        hju_exception_0,
        hju_exception_1,
        hju_exception_2,
        hju_exception_3,
        hju_exception_4,
        hju_exception_5,
        hju_exception_6,
        hju_exception_7,
        hju_exception_8,
        hju_exception_9,
        hju_exception_10,
        hju_exception_11,
        hju_exception_12,
        hju_exception_13,
        hju_exception_14,
        hju_exception_15,
        hju_exception_16,
        hju_exception_17,
        hju_exception_18,
        hju_exception_19,
        hju_exception_20,
        hju_exception_21,
        hju_exception_22,
        hju_exception_23,
        hju_exception_24,
        hju_exception_25,
        hju_exception_26,
        hju_exception_27,
        hju_exception_28,
        hju_exception_29,
        hju_exception_30,
        hju_exception_31,
    ];
    let unknown_handler = hju_exception_unknown as *const () as usize;
    let spurious_handler = hju_spurious_interrupt as *const () as usize;
    let irq_handlers = core::ptr::addr_of!(hju_irq_stub_table).cast::<usize>();
    let idt_ptr = core::ptr::addr_of_mut!(IDT).cast::<IdtGate>();
    for vector in 0..256 {
        let handler = if vector == 0xff {
            spurious_handler
        } else if vector < 32 {
            handlers
                .get(vector)
                .map_or(unknown_handler, |entry| *entry as *const () as usize)
        } else {
            // SAFETY: vectors 32..=254 index the 223-entry assembly stub table.
            unsafe { irq_handlers.add(vector - 32).read() }
        };
        let ist = if vector >= 32 {
            4 // hardware interrupts use the dedicated IRQ stack (IST4)
        } else {
            match vector {
                2 => 2,  // NMI
                8 => 1,  // double fault
                14 => 3, // page fault
                _ => 0,
            }
        };
        let gate = IdtGate::interrupt(handler, selector, ist);
        // SAFETY: each index is within the static 256-entry table; IF remains clear.
        unsafe {
            idt_ptr.add(vector).write(gate);
        }
    }
    let idtr = TablePointer {
        limit: (size_of::<[IdtGate; 256]>() - 1) as u16,
        base: idt_ptr as u64,
    };
    // SAFETY: IDT is fully initialized and static for the kernel lifetime.
    unsafe {
        asm!("lidt [{0}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
    }
    if features.nx_enabled {
        crate::serial::write(b"CPU: NX enabled, CR0.WP enabled\r\n");
    } else {
        crate::serial::write(b"CPU: CR0.WP enabled; NX unavailable\r\n");
    }
    crate::serial::write(match features.xstate_plan.mode {
        SaveMode::Fxsave => b"CPU: FXSAVE state path\r\n",
        SaveMode::Xsave => b"CPU: XSAVE state path initialized\r\n",
    });
}

/// Reserve and initialize an AP's private GDT, TSS, ring-0 stack, and IST
/// stacks. Call this on the BSP after the kernel heap is available and before
/// sending INIT/SIPI to this CPU.
pub fn prepare_application_processor(index: usize) -> Result<(), ApArchitectureError> {
    let slot = AP_INTERRUPT_STATES
        .get(index)
        .ok_or(ApArchitectureError::InvalidCpuIndex)?;
    if slot.load(Ordering::Acquire) != 0 {
        return Err(ApArchitectureError::AlreadyPrepared);
    }
    let xstate_plan = selected_xstate_plan().ok_or(ApArchitectureError::StateUnavailable)?;
    let (xstate_area, xstate_layout) = allocate_xstate_area(xstate_plan)?;
    let layout = Layout::new::<ApInterruptState>();
    // SAFETY: layout is valid for ApInterruptState and the allocation is
    // initialized before its address is published to any other CPU.
    let state = unsafe { alloc_zeroed(layout).cast::<ApInterruptState>() };
    if state.is_null() {
        // SAFETY: the state allocation failed, so this area has no readers.
        unsafe { dealloc(xstate_area, xstate_layout) };
        return Err(ApArchitectureError::AllocationFailed);
    }
    // SAFETY: all-zero bytes are a valid initial state for integer fields and
    // byte arrays in ApInterruptState; allocation avoids a large stack copy.
    unsafe {
        (*state).xstate_area = xstate_area as u64;
        initialize_cpu_tables(
            core::ptr::addr_of_mut!((*state).gdt).cast::<u64>(),
            core::ptr::addr_of_mut!((*state).tss),
            [
                core::ptr::addr_of_mut!((*state).ring0_stack),
                core::ptr::addr_of_mut!((*state).double_fault_stack),
                core::ptr::addr_of_mut!((*state).nmi_stack),
                core::ptr::addr_of_mut!((*state).page_fault_stack),
                core::ptr::addr_of_mut!((*state).irq_stack),
            ],
        );
    }
    match slot.compare_exchange(0, state as u64, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(()),
        Err(_) => {
            // SAFETY: publication failed, so no other CPU can hold this pointer.
            unsafe {
                dealloc(xstate_area, xstate_layout);
                state.drop_in_place();
                dealloc(state.cast::<u8>(), layout);
            }
            Err(ApArchitectureError::AlreadyPrepared)
        }
    }
}

/// Allocate and reset the bootstrap CPU's extended-state save area after the
/// early heap is available. User execution must remain disabled on failure.
pub fn prepare_bootstrap_xstate_area() -> Result<(), ApArchitectureError> {
    if BSP_XSTATE_AREA_POINTER.load(Ordering::Acquire) != 0 {
        return Err(ApArchitectureError::AlreadyPrepared);
    }
    let plan = selected_xstate_plan().ok_or(ApArchitectureError::StateUnavailable)?;
    let (area, layout) = allocate_xstate_area(plan)?;
    BSP_XSTATE_AREA_SIZE.store(plan.area_size as u64, Ordering::Relaxed);
    if BSP_XSTATE_AREA_POINTER
        .compare_exchange(0, area as u64, Ordering::Release, Ordering::Acquire)
        .is_err()
    {
        // SAFETY: another caller won publication, so this area is unused.
        unsafe { dealloc(area, layout) };
        return Err(ApArchitectureError::AlreadyPrepared);
    }
    Ok(())
}

#[allow(dead_code)] // Consumed when the BSP syscall entry is enabled.
pub fn bootstrap_xstate_area() -> Result<(u64, usize), ApArchitectureError> {
    let pointer = BSP_XSTATE_AREA_POINTER.load(Ordering::Acquire);
    let size = BSP_XSTATE_AREA_SIZE.load(Ordering::Relaxed);
    if pointer == 0 || size == 0 {
        return Err(ApArchitectureError::StateUnavailable);
    }
    let size = usize::try_from(size).map_err(|_| ApArchitectureError::InvalidXstateArea)?;
    Ok((pointer, size))
}

#[allow(dead_code)] // Consumed when AP syscall entry is enabled.
pub fn application_processor_xstate_area(
    index: usize,
) -> Result<(u64, usize), ApArchitectureError> {
    let address = AP_INTERRUPT_STATES
        .get(index)
        .ok_or(ApArchitectureError::InvalidCpuIndex)?
        .load(Ordering::Acquire);
    if address == 0 {
        return Err(ApArchitectureError::StateUnavailable);
    }
    let state = address as *const ApInterruptState;
    // SAFETY: release publication owns this live per-CPU allocation.
    let pointer = unsafe { core::ptr::addr_of!((*state).xstate_area).read() };
    let size = selected_xstate_plan()
        .ok_or(ApArchitectureError::StateUnavailable)?
        .area_size;
    if pointer == 0 {
        return Err(ApArchitectureError::StateUnavailable);
    }
    Ok((pointer, size))
}

/// Return the stack an AP trampoline can use after switching to the kernel's
/// long-mode address space.
#[allow(dead_code)] // Consumed when the AP trampoline startup path is enabled.
pub fn application_processor_bootstrap_stack(index: usize) -> Result<u64, ApArchitectureError> {
    let address = AP_INTERRUPT_STATES
        .get(index)
        .ok_or(ApArchitectureError::InvalidCpuIndex)?
        .load(Ordering::Acquire);
    if address == 0 {
        return Err(ApArchitectureError::StateUnavailable);
    }
    let state = address as *const ApInterruptState;
    // SAFETY: release publication stores a live allocation that remains owned
    // by the kernel for the lifetime of this CPU slot.
    let top = unsafe {
        core::ptr::addr_of!((*state).ring0_stack)
            .cast::<u8>()
            .add(STACK_SIZE)
    };
    Ok(top as u64)
}

/// Install the previously prepared AP tables and shared kernel IDT.
///
/// # Safety
/// Must run on the AP identified by `index`, with its local interrupts disabled
/// and the shared kernel mappings active. The AP must not be published online
/// until this function succeeds and its local APIC is initialized.
#[allow(dead_code)] // Consumed by the AP long-mode entry point under construction.
pub unsafe fn initialize_application_processor(index: usize) -> Result<(), ApArchitectureError> {
    // Keep the AP quiescent while replacing the firmware descriptor tables.
    unsafe { asm!("cli", "cld", options(nomem, nostack)) };
    let address = AP_INTERRUPT_STATES
        .get(index)
        .ok_or(ApArchitectureError::InvalidCpuIndex)?
        .load(Ordering::Acquire);
    if address == 0 {
        return Err(ApArchitectureError::StateUnavailable);
    }
    let expected_xstate = selected_xstate_plan().ok_or(ApArchitectureError::StateUnavailable)?;
    let features = enable_cpu_protections(Some(expected_xstate))
        .map_err(|_| ApArchitectureError::IncompatibleXstateSupport)?;
    if NX_ENABLED.load(Ordering::Acquire) && !features.nx_enabled {
        return Err(ApArchitectureError::IncompatibleNxSupport);
    }
    let state = address as *const ApInterruptState;
    // SAFETY: the AP owns this prepared descriptor state, and IF is clear.
    let gdt = unsafe { core::ptr::addr_of!((*state).gdt).cast::<u64>() };
    let gdtr = TablePointer {
        limit: (size_of::<[u64; 7]>() - 1) as u16,
        base: gdt as u64,
    };
    // SAFETY: the private GDT and TSS descriptor are initialized and permanent.
    unsafe {
        asm!(
            "lgdt [{gdtr}]",
            "push 0x08",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "xor eax, eax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ax, 0x18",
            "ltr ax",
            gdtr = in(reg) &gdtr,
            out("rax") _,
        );
        let idtr = TablePointer {
            limit: (size_of::<[IdtGate; 256]>() - 1) as u16,
            base: core::ptr::addr_of!(IDT) as u64,
        };
        asm!("lidt [{0}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
    }
    Ok(())
}

pub fn nx_enabled() -> bool {
    NX_ENABLED.load(Ordering::Acquire)
}

/// Return the invariant TSC frequency from CPUID.15h only when the processor
/// exposes its crystal rate and ratio. AP startup stays disabled without this
/// exact source instead of guessing from the nominal core frequency.
pub fn invariant_tsc_frequency_hz() -> Option<u64> {
    let max_extended = __cpuid(0x8000_0000).eax;
    if max_extended < 0x8000_0007 || __cpuid(0x8000_0007).edx & (1 << 8) == 0 {
        return None;
    }
    let max_basic = __cpuid(0).eax;
    if max_basic < 0x15 {
        return None;
    }
    let ratio = __cpuid(0x15);
    if ratio.eax == 0 || ratio.ebx == 0 || ratio.ecx == 0 {
        return None;
    }
    let frequency = u64::from(ratio.ecx)
        .checked_mul(u64::from(ratio.ebx))?
        .checked_div(u64::from(ratio.eax))?;
    (frequency != 0).then_some(frequency)
}

pub fn tsc_ticks_for_microseconds(frequency_hz: u64, microseconds: u64) -> Option<u64> {
    let ticks = u128::from(frequency_hz)
        .checked_mul(u128::from(microseconds))?
        .div_ceil(1_000_000);
    u64::try_from(ticks).ok().filter(|ticks| *ticks != 0)
}

pub fn wait_for_tsc_ticks(ticks: u64) {
    let start = read_tsc_for_startup();
    while read_tsc_for_startup().wrapping_sub(start) < ticks {
        core::hint::spin_loop();
    }
}

pub fn read_tsc_for_startup() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: RDTSC is available in the x86_64 execution environment. LFENCE
    // orders the read after preceding memory publication to a startup target.
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nostack)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

/// Copy and relocate the real-mode AP trampoline into the loader's SIPI page.
/// The caller must have verified that `physical_address` is identity-mapped
/// and writable in the currently active firmware root; the page must be
/// protected read-only/executable in the prepared kernel root before APs start.
///
/// # Safety
/// `physical_address` must identify a live, writable, identity-mapped page.
pub unsafe fn stage_ap_trampoline(
    physical_address: u64,
    kernel_root: u64,
    nx_enabled: bool,
    apic_mode: apic::ApicMode,
    apic_base: u64,
) -> Result<(), ApArchitectureError> {
    if !(0x1000..=0x000F_F000).contains(&physical_address) || !physical_address.is_multiple_of(4096)
    {
        return Err(ApArchitectureError::InvalidTrampolineAddress);
    }
    if kernel_root > u64::from(u32::MAX) || !kernel_root.is_multiple_of(4096) {
        return Err(ApArchitectureError::KernelRootAbove4GiB);
    }
    let mode = match apic_mode {
        apic::ApicMode::XApic => 1u32,
        apic::ApicMode::X2Apic => 2u32,
        apic::ApicMode::Disabled => return Err(ApArchitectureError::LocalApicUnavailable),
    };
    if apic_mode == apic::ApicMode::XApic
        && (apic_base == 0 || apic_base > u64::from(u32::MAX) || !apic_base.is_multiple_of(4096))
    {
        return Err(ApArchitectureError::LocalApicUnavailable);
    }

    let start = core::ptr::addr_of!(hju_ap_trampoline_start) as usize;
    let end = core::ptr::addr_of!(hju_ap_trampoline_end) as usize;
    let length = end
        .checked_sub(start)
        .ok_or(ApArchitectureError::TrampolineTooLarge)?;
    if length == 0 || length > 4096 {
        return Err(ApArchitectureError::TrampolineTooLarge);
    }
    let gdt_offset =
        trampoline_symbol_offset(core::ptr::addr_of!(hju_ap_trampoline_gdt), start, length)?;
    let long_mode_offset = trampoline_symbol_offset(
        core::ptr::addr_of!(hju_ap_trampoline_long_mode),
        start,
        length,
    )?;

    // SAFETY: caller guarantees the destination page is writable and the
    // linker symbols delimit the immutable trampoline byte template.
    unsafe {
        core::ptr::copy_nonoverlapping(start as *const u8, physical_address as *mut u8, length);
        patch_trampoline_field(
            physical_address,
            start,
            length,
            core::ptr::addr_of!(hju_ap_trampoline_gdtr)
                .cast::<u8>()
                .wrapping_add(2),
            u32::try_from(
                physical_address
                    .checked_add(gdt_offset as u64)
                    .ok_or(ApArchitectureError::InvalidTrampolineAddress)?,
            )
            .map_err(|_| ApArchitectureError::InvalidTrampolineAddress)?,
        )?;
        patch_trampoline_field(
            physical_address,
            start,
            length,
            core::ptr::addr_of!(hju_ap_trampoline_gdt)
                .cast::<u8>()
                .wrapping_add(8),
            trampoline_code32_descriptor(physical_address),
        )?;
        patch_trampoline_field(
            physical_address,
            start,
            length,
            core::ptr::addr_of!(hju_ap_trampoline_lm_far).cast::<u8>(),
            u32::try_from(
                physical_address
                    .checked_add(long_mode_offset as u64)
                    .ok_or(ApArchitectureError::InvalidTrampolineAddress)?,
            )
            .map_err(|_| ApArchitectureError::InvalidTrampolineAddress)?,
        )?;
        patch_trampoline_field(
            physical_address,
            start,
            length,
            core::ptr::addr_of!(hju_ap_trampoline_apic_mode).cast::<u8>(),
            mode,
        )?;
        patch_trampoline_field(
            physical_address,
            start,
            length,
            core::ptr::addr_of!(hju_ap_trampoline_apic_base).cast::<u8>(),
            u32::try_from(apic_base).map_err(|_| ApArchitectureError::LocalApicUnavailable)?,
        )?;
        patch_trampoline_field(
            physical_address,
            start,
            length,
            core::ptr::addr_of!(hju_ap_trampoline_cr3).cast::<u8>(),
            kernel_root as u32,
        )?;
        patch_trampoline_field(
            physical_address,
            start,
            length,
            core::ptr::addr_of!(hju_ap_trampoline_nx_enabled).cast::<u8>(),
            u32::from(nx_enabled),
        )?;
        patch_trampoline_field(
            physical_address,
            start,
            length,
            core::ptr::addr_of!(hju_ap_trampoline_entry_pointer).cast::<u8>(),
            hju_ap_entry as *const () as u64,
        )?;
        patch_trampoline_field(
            physical_address,
            start,
            length,
            core::ptr::addr_of!(hju_ap_trampoline_mailbox_pointer).cast::<u8>(),
            core::ptr::addr_of!(smp::AP_STARTUP_MAILBOX) as u64,
        )?;
        asm!("mfence", options(nostack, preserves_flags));
    }
    Ok(())
}

unsafe fn patch_trampoline_field<T: Copy>(
    destination: u64,
    section_start: usize,
    section_length: usize,
    symbol: *const u8,
    value: T,
) -> Result<(), ApArchitectureError> {
    let offset = symbol
        .addr()
        .checked_sub(section_start)
        .filter(|offset| {
            offset
                .checked_add(size_of::<T>())
                .is_some_and(|end| end <= section_length)
        })
        .ok_or(ApArchitectureError::TrampolineTooLarge)?;
    // SAFETY: caller verified the destination page and every patch symbol is
    // within the linker-delimited trampoline template.
    unsafe {
        (destination as *mut u8)
            .add(offset)
            .cast::<T>()
            .write_unaligned(value);
    }
    Ok(())
}

fn trampoline_symbol_offset(
    symbol: *const u8,
    section_start: usize,
    section_length: usize,
) -> Result<usize, ApArchitectureError> {
    symbol
        .addr()
        .checked_sub(section_start)
        .filter(|offset| *offset < section_length)
        .ok_or(ApArchitectureError::TrampolineTooLarge)
}

fn trampoline_code32_descriptor(base: u64) -> u64 {
    0x0fff
        | ((base & 0xffff) << 16)
        | (((base >> 16) & 0xff) << 32)
        | (0x9a << 40)
        | (0x4 << 52)
        | (((base >> 24) & 0xff) << 56)
}

/// Return the number of external interrupt entries observed for a vector.
pub fn interrupt_count(vector: u8) -> u64 {
    INTERRUPT_COUNTS[usize::from(vector)].load(Ordering::Relaxed)
}

pub fn write_interrupt_counts() {
    let mut reported = false;
    for vector in 32..=254u8 {
        let count = interrupt_count(vector);
        if count != 0 {
            if !reported {
                crate::serial::write(b"observed IRQ vectors:\r\n");
                reported = true;
            }
            crate::serial::write(b"vector ");
            crate::serial::write_u64(u64::from(vector));
            crate::serial::write(b": ");
            crate::serial::write_u64(count);
            crate::serial::write(b"\r\n");
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn hju_interrupt_dispatch(vector: u64) {
    if !(32..=254).contains(&vector) {
        return;
    }
    INTERRUPT_COUNTS[vector as usize].fetch_add(1, Ordering::Relaxed);
    // SAFETY: the common assembly stub saved all GPR and x87/SSE state, runs
    // with IF clear on IST4, and owns the EOI after the handler returns.
    if vector as u8 == TLB_SHOOTDOWN_VECTOR {
        service_tlb_shootdown_interrupt();
    } else {
        unsafe { dispatch_device_irq(vector as u8) };
    }
    local_apic_eoi();
}

fn service_tlb_shootdown_interrupt() {
    let apic_id = current_local_apic_id().unwrap_or_else(|_| stop_all_cpus());
    let cpu_index = smp::CPU_REGISTRY
        .index_for_apic_id(apic_id)
        .unwrap_or_else(|| stop_all_cpus());
    let handled = smp::TLB_SHOOTDOWN.handle_ipi(cpu_index, |address| {
        // SAFETY: the coordinator validates the canonical address before
        // publishing it and this interrupt runs at ring 0.
        unsafe { egl_kernel::paging::invalidate_page(address) }.unwrap_or_else(|_| stop_all_cpus());
    });
    if handled.is_err() {
        stop_all_cpus();
    }
}

fn local_apic_eoi() {
    match LOCAL_APIC_EOI_MODE.load(Ordering::Acquire) {
        LOCAL_APIC_EOI_XAPIC => {
            let base = LOCAL_APIC_EOI_BASE.load(Ordering::Relaxed);
            if base != 0 {
                let register = (base + u64::from(apic::APIC_REG_EOI)) as *mut u32;
                // SAFETY: the xAPIC UC page was mapped and validated before
                // publishing this mode; EOI is an aligned write-only register.
                unsafe { core::ptr::write_volatile(register, 0) };
            }
        }
        LOCAL_APIC_EOI_X2APIC => write_msr(0x80b, 0),
        _ => {}
    }
}

/// Read and validate this processor's Local APIC mode without changing it.
pub fn local_apic_state() -> Result<ApicState, ApicError> {
    let leaf1 = __cpuid(1);
    let capabilities = ApicCapabilities::from_cpuid_leaf1(leaf1.ecx, leaf1.edx);
    if !capabilities.local_apic {
        return Err(ApicError::LocalApicUnsupported);
    }
    let physical_bits = crate::boot_paging::physical_address_bits()
        .map_err(|_| ApicError::InvalidPhysicalAddressWidth)?;
    let low: u32;
    let high: u32;
    // SAFETY: CPUID advertises the Local APIC; this boot-time probe only reads
    // its architectural IA32_APIC_BASE state register.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") apic::IA32_APIC_BASE_MSR,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack)
        );
    }
    apic::decode_apic_state(
        capabilities,
        (u64::from(high) << 32) | u64::from(low),
        physical_bits,
    )
}

/// Enable and initialize a previously validated Local APIC after its xAPIC
/// MMIO page has been mapped as UC, or use x2APIC MSRs when firmware selected
/// that mode. Interrupts remain disabled while this is configured.
///
/// # Safety
/// For xAPIC, `madt_address` must be mapped as writable, supervisor UC MMIO in
/// the active page tables. Caller must run on the BSP with IF clear.
pub unsafe fn enable_and_initialize_local_apic(
    state: ApicState,
    madt_address: u64,
    enabled_apic_ids: &[u32],
) -> Result<ApicVersion, ApicInitError> {
    if madt_address == 0 || !madt_address.is_multiple_of(4096) {
        return Err(ApicInitError::InvalidBaseAddress);
    }
    if !state.bootstrap_processor {
        return Err(ApicInitError::NotBootstrapProcessor);
    }
    if state.mode == apic::ApicMode::XApic && state.physical_base != madt_address {
        return Err(ApicInitError::InvalidBaseAddress);
    }

    match state.mode {
        apic::ApicMode::X2Apic => {
            let mut registers = X2ApicMsrs;
            if !enabled_apic_ids.contains(&registers.apic_id()) {
                return Err(ApicInitError::ApicIdNotInMadt);
            }
            let version = initialize_apic_registers(&mut registers, apic::APIC_SPURIOUS_VECTOR)?;
            LOCAL_APIC_EOI_BASE.store(0, Ordering::Relaxed);
            LOCAL_APIC_PHYSICAL_BASE.store(madt_address, Ordering::Relaxed);
            LOCAL_APIC_EOI_MODE.store(LOCAL_APIC_EOI_X2APIC, Ordering::Release);
            Ok(version)
        }
        apic::ApicMode::XApic | apic::ApicMode::Disabled => {
            if state.mode == apic::ApicMode::Disabled {
                let physical_bits = crate::boot_paging::physical_address_bits()
                    .map_err(|_| ApicInitError::InvalidBaseAddress)?;
                if madt_address >= (1u64 << physical_bits)
                    || madt_address & !0x0000_0fff_ffff_f000 != 0
                {
                    return Err(ApicInitError::InvalidBaseAddress);
                }
                let current = read_msr(apic::IA32_APIC_BASE_MSR);
                let base_mask = 0x0000_0fff_ffff_f000u64;
                let updated =
                    (current & !base_mask & !(1 << 11)) | (madt_address & base_mask) | (1 << 11);
                write_msr(apic::IA32_APIC_BASE_MSR, updated);
            }
            // SAFETY: caller guarantees the identity MMIO mapping is live and
            // writable, and the ACPI address is page aligned.
            let mut registers = unsafe { XApicMmio::new(madt_address) };
            if !enabled_apic_ids.contains(&registers.apic_id()) {
                return Err(ApicInitError::ApicIdNotInMadt);
            }
            let version = initialize_apic_registers(&mut registers, apic::APIC_SPURIOUS_VECTOR)?;
            LOCAL_APIC_EOI_BASE.store(madt_address, Ordering::Relaxed);
            LOCAL_APIC_PHYSICAL_BASE.store(madt_address, Ordering::Relaxed);
            LOCAL_APIC_EOI_MODE.store(LOCAL_APIC_EOI_XAPIC, Ordering::Release);
            Ok(version)
        }
    }
}

/// Enable the same Local APIC mode selected on the BSP and initialize this AP's
/// local registers. The trampoline mailbox APIC ID is checked before the CPU is
/// allowed to publish itself online.
///
/// # Safety
/// The caller must be an AP with interrupts disabled, and the xAPIC MMIO page
/// must be mapped writable, supervisor and UC in the active shared root.
#[allow(dead_code)] // Called by the AP Rust entry after the trampoline is staged.
pub unsafe fn enable_and_initialize_application_processor_local_apic(
    expected_apic_id: u32,
) -> Result<ApicVersion, ApicInitError> {
    let madt_address = LOCAL_APIC_PHYSICAL_BASE.load(Ordering::Acquire);
    if madt_address == 0 || !madt_address.is_multiple_of(4096) {
        return Err(ApicInitError::InvalidBaseAddress);
    }
    if LOCAL_APIC_EOI_MODE.load(Ordering::Acquire) == 0 {
        return Err(ApicInitError::ApicModeUnsupported);
    }
    let leaf1 = __cpuid(1);
    let capabilities = ApicCapabilities::from_cpuid_leaf1(leaf1.ecx, leaf1.edx);
    if !capabilities.local_apic {
        return Err(ApicInitError::ApicModeUnsupported);
    }
    let current_base = read_msr(apic::IA32_APIC_BASE_MSR);
    if current_base & (1 << 8) != 0 {
        return Err(ApicInitError::NotApplicationProcessor);
    }

    match LOCAL_APIC_EOI_MODE.load(Ordering::Acquire) {
        LOCAL_APIC_EOI_X2APIC => {
            if !capabilities.x2apic {
                return Err(ApicInitError::ApicModeUnsupported);
            }
            write_msr(
                apic::IA32_APIC_BASE_MSR,
                current_base | (1 << 10) | (1 << 11),
            );
            let mut registers = X2ApicMsrs;
            if registers.apic_id() != expected_apic_id {
                return Err(ApicInitError::ApicIdNotInMadt);
            }
            initialize_apic_registers(&mut registers, apic::APIC_SPURIOUS_VECTOR)
        }
        LOCAL_APIC_EOI_XAPIC => {
            let physical_bits = crate::boot_paging::physical_address_bits()
                .map_err(|_| ApicInitError::InvalidBaseAddress)?;
            let base_mask = 0x0000_0fff_ffff_f000u64;
            if madt_address >= (1u64 << physical_bits)
                || madt_address & !base_mask != 0
                || current_base & (1 << 10) != 0
            {
                return Err(ApicInitError::ApicModeUnsupported);
            }
            let updated =
                (current_base & !base_mask & !(1 << 11)) | (madt_address & base_mask) | (1 << 11);
            write_msr(apic::IA32_APIC_BASE_MSR, updated);
            // SAFETY: caller guarantees the identity MMIO page is live, UC and
            // writable in the active shared address space.
            let mut registers = unsafe { XApicMmio::new(madt_address) };
            if registers.apic_id() != expected_apic_id {
                return Err(ApicInitError::ApicIdNotInMadt);
            }
            initialize_apic_registers(&mut registers, apic::APIC_SPURIOUS_VECTOR)
        }
        _ => Err(ApicInitError::ApicModeUnsupported),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpiSendError {
    LocalApicUnavailable,
    InvalidCommand(apic::IpiEncodingError),
    DeliveryTimeout,
}

/// Send one IPI through the Local APIC configured for the current CPU.
///
/// xAPIC delivery is polled with a finite bound. x2APIC ICR writes are
/// asynchronous and have no delivery-status bit; this reports that the WRMSR
/// command was issued, not that the target has handled it.
///
/// # Safety
/// The current CPU's Local APIC must be enabled and configured in the mode
/// published by `enable_and_initialize_local_apic`. For xAPIC, the Local APIC
/// page must remain mapped as writable, supervisor UC memory. The caller must
/// serialize ICR writes made by other contexts on this same CPU.
pub unsafe fn send_local_apic_ipi(command: apic::IpiCommand) -> Result<(), IpiSendError> {
    match LOCAL_APIC_EOI_MODE.load(Ordering::Acquire) {
        LOCAL_APIC_EOI_XAPIC => {
            let (high, low) =
                apic::encode_xapic_ipi(command).map_err(IpiSendError::InvalidCommand)?;
            let base = LOCAL_APIC_EOI_BASE.load(Ordering::Relaxed);
            if base == 0 {
                return Err(IpiSendError::LocalApicUnavailable);
            }
            let high_register = (base + u64::from(apic::APIC_REG_ICR_HIGH)) as *mut u32;
            let low_register = (base + u64::from(apic::APIC_REG_ICR_LOW)) as *mut u32;
            // SAFETY: the function contract guarantees the mapped xAPIC page;
            // both ICR offsets are aligned and lie within its 4 KiB window.
            unsafe {
                if !wait_for_xapic_icr_idle(low_register) {
                    return Err(IpiSendError::DeliveryTimeout);
                }
                // Order page-table and mailbox writes before notifying a target.
                asm!("mfence", options(nostack, preserves_flags));
                core::ptr::write_volatile(high_register, high);
                core::ptr::write_volatile(low_register, low);
                if !wait_for_xapic_icr_idle(low_register) {
                    return Err(IpiSendError::DeliveryTimeout);
                }
            }
            Ok(())
        }
        LOCAL_APIC_EOI_X2APIC => {
            let encoded = apic::encode_x2apic_ipi(command).map_err(IpiSendError::InvalidCommand)?;
            // x2APIC WRMSR has relaxed ordering, so make prior shared-memory
            // updates visible before the target is interrupted.
            unsafe { asm!("mfence", options(nostack, preserves_flags)) };
            write_msr(X2APIC_ICR_MSR, encoded);
            Ok(())
        }
        _ => Err(IpiSendError::LocalApicUnavailable),
    }
}

pub fn current_local_apic_id() -> Result<u32, IpiSendError> {
    match LOCAL_APIC_EOI_MODE.load(Ordering::Acquire) {
        LOCAL_APIC_EOI_XAPIC => {
            let base = LOCAL_APIC_EOI_BASE.load(Ordering::Relaxed);
            if base == 0 {
                return Err(IpiSendError::LocalApicUnavailable);
            }
            let register = (base + u64::from(apic::APIC_REG_ID)) as *const u32;
            // SAFETY: the xAPIC page was validated and mapped UC before the
            // mode was published; the aligned ID register is readable.
            Ok(unsafe { core::ptr::read_volatile(register) } >> 24)
        }
        LOCAL_APIC_EOI_X2APIC => Ok(read_msr(X2APIC_ID_MSR) as u32),
        _ => Err(IpiSendError::LocalApicUnavailable),
    }
}

pub fn configured_local_apic_mode() -> Option<apic::ApicMode> {
    match LOCAL_APIC_EOI_MODE.load(Ordering::Acquire) {
        LOCAL_APIC_EOI_XAPIC => Some(apic::ApicMode::XApic),
        LOCAL_APIC_EOI_X2APIC => Some(apic::ApicMode::X2Apic),
        _ => None,
    }
}

/// Stop every responsive CPU when a page-table update cannot be synchronized.
/// Returning to a caller after a failed TLB shootdown could expose stale
/// translations to memory that has already been repurposed.
pub fn stop_all_cpus() -> ! {
    // SAFETY: this is the unrecoverable path after APIC initialization; a
    // broadcast NMI stops CPUs even when their maskable interrupts are off.
    let _ = unsafe {
        send_local_apic_ipi(apic::IpiCommand {
            kind: apic::IpiKind::Nmi,
            target: apic::IpiTarget::AllExcludingSelf,
        })
    };
    loop {
        // SAFETY: failure is unrecoverable; disable interrupts and halt.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

unsafe fn wait_for_xapic_icr_idle(low_register: *const u32) -> bool {
    for _ in 0..MAX_XAPIC_IPI_POLLS {
        // SAFETY: caller guarantees this is the aligned ICR-low MMIO register
        // of the live, mapped xAPIC page.
        let value = unsafe { core::ptr::read_volatile(low_register) };
        if value & apic::APIC_ICR_DELIVERY_STATUS == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Mask every external interrupt input on an I/O APIC.
///
/// # Safety
/// `address` must be a writable, supervisor UC mapping of an I/O APIC page.
/// The caller must run on the BSP with IF clear and before any other CPU or
/// interrupt handler can access that controller.
pub unsafe fn mask_io_apic_redirections(address: u64) -> Result<IoApicInfo, IoApicInitError> {
    if address == 0 || address > u64::from(u32::MAX) || !address.is_multiple_of(4096) {
        return Err(IoApicInitError::InvalidBaseAddress);
    }
    let Some(base) = core::ptr::NonNull::new(address as *mut u32) else {
        return Err(IoApicInitError::InvalidBaseAddress);
    };
    let mut registers = IoApicMmio { base };
    mask_io_apic_inputs(&mut registers)
}

/// Enable one configured I/O APIC input after verifying its vector has a handler.
///
/// # Safety
/// `address` must be a writable supervisor UC mapping of a live I/O APIC page.
/// The device must be initialized and ready to interrupt, and no other CPU may
/// race the controller's selector/data registers.
#[allow(dead_code)] // Device drivers will call this after registering their handler.
pub unsafe fn unmask_io_apic_redirection(
    address: u64,
    redirection_index: u16,
    vector: u8,
) -> Result<(), IoApicInitError> {
    if LOCAL_APIC_EOI_MODE.load(Ordering::Acquire) == 0 {
        return Err(IoApicInitError::LocalApicUnavailable);
    }
    if address == 0 || address > u64::from(u32::MAX) || !address.is_multiple_of(4096) {
        return Err(IoApicInitError::InvalidBaseAddress);
    }
    let Some(base) = core::ptr::NonNull::new(address as *mut u32) else {
        return Err(IoApicInitError::InvalidBaseAddress);
    };
    let mut registers = IoApicMmio { base };
    // SAFETY: the caller guarantees a live UC mapping and safe initialized
    // device; this policy also checks handler registration and vector match.
    unsafe { unmask_io_apic_input(&mut registers, redirection_index, vector) }
}

struct IoApicMmio {
    base: core::ptr::NonNull<u32>,
}

impl IoApicRegisters for IoApicMmio {
    fn read(&mut self, register: u8) -> u32 {
        // SAFETY: construction is restricted to a caller that owns a live,
        // writable UC mapping. The selector/window offsets are within 4 KiB.
        unsafe {
            core::ptr::write_volatile(self.base.as_ptr(), u32::from(register));
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            core::ptr::read_volatile(self.base.as_ptr().add(4))
        }
    }

    fn write(&mut self, register: u8, value: u32) {
        // SAFETY: construction is restricted to a caller that owns a live,
        // writable UC mapping. The selector/window offsets are within 4 KiB.
        unsafe {
            core::ptr::write_volatile(self.base.as_ptr(), u32::from(register));
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            core::ptr::write_volatile(self.base.as_ptr().add(4), value);
        }
    }
}

struct XApicMmio {
    base: core::ptr::NonNull<u32>,
}

impl XApicMmio {
    /// # Safety
    /// The supplied address must point to an active xAPIC UC MMIO mapping.
    unsafe fn new(address: u64) -> Self {
        Self {
            base: core::ptr::NonNull::new(address as *mut u32)
                .expect("aligned xAPIC base is non-null"),
        }
    }
}

impl LocalApicRegisters for XApicMmio {
    fn read(&mut self, register: u16) -> u32 {
        debug_assert!(register.is_multiple_of(4) && register < 4096);
        // SAFETY: construction requires a live, mapped xAPIC page and callers
        // use aligned architectural register offsets within that page.
        unsafe { core::ptr::read_volatile(self.base.as_ptr().add(usize::from(register) / 4)) }
    }

    fn write(&mut self, register: u16, value: u32) {
        debug_assert!(register.is_multiple_of(4) && register < 4096);
        // SAFETY: construction requires a live, writable xAPIC page and callers
        // use aligned architectural register offsets within that page.
        unsafe {
            core::ptr::write_volatile(self.base.as_ptr().add(usize::from(register) / 4), value)
        };
    }

    fn apic_id(&mut self) -> u32 {
        self.read(apic::APIC_REG_ID) >> 24
    }
}

struct X2ApicMsrs;

impl LocalApicRegisters for X2ApicMsrs {
    fn read(&mut self, register: u16) -> u32 {
        debug_assert!(register.is_multiple_of(16));
        let value = read_msr(0x800 + u32::from(register / 16));
        value as u32
    }

    fn write(&mut self, register: u16, value: u32) {
        debug_assert!(register.is_multiple_of(16));
        write_msr(0x800 + u32::from(register / 16), u64::from(value));
    }

    fn apic_id(&mut self) -> u32 {
        read_msr(0x800 + u32::from(apic::APIC_REG_ID / 16)) as u32
    }
}

fn read_msr(register: u32) -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: callers pass only architectural MSRs supported by CPUID/mode.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") register,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn write_msr(register: u32, value: u64) {
    // SAFETY: callers pass only architectural writable MSRs supported by CPU.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") register,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nomem, nostack)
        );
    }
}

pub fn table_addresses() -> [u64; 30] {
    let gdt = core::ptr::addr_of!(GDT) as u64;
    let idt = core::ptr::addr_of!(IDT) as u64;
    let tss = core::ptr::addr_of!(TSS) as u64;
    let ap_states = core::ptr::addr_of!(AP_INTERRUPT_STATES) as u64;
    let xstate_ready = core::ptr::addr_of!(XSTATE_PLAN_READY) as u64;
    let xstate_mode = core::ptr::addr_of!(XSTATE_PLAN_MODE) as u64;
    let xstate_mask = core::ptr::addr_of!(XSTATE_PLAN_MASK) as u64;
    let xstate_size = core::ptr::addr_of!(XSTATE_PLAN_SIZE) as u64;
    let bsp_xstate_area = core::ptr::addr_of!(BSP_XSTATE_AREA_POINTER) as u64;
    let bsp_xstate_size = core::ptr::addr_of!(BSP_XSTATE_AREA_SIZE) as u64;
    // SAFETY: these operations take addresses of static stacks without creating
    // references or modifying their storage.
    let (ring0, double_fault, nmi, page_fault, irq) = unsafe {
        (
            core::ptr::addr_of_mut!(RING0_STACK.0) as u64,
            core::ptr::addr_of_mut!(DOUBLE_FAULT_STACK.0) as u64,
            core::ptr::addr_of_mut!(NMI_STACK.0) as u64,
            core::ptr::addr_of_mut!(PAGE_FAULT_STACK.0) as u64,
            core::ptr::addr_of_mut!(IRQ_STACK.0) as u64,
        )
    };
    [
        gdt,
        gdt + size_of::<[u64; 7]>() as u64 - 1,
        idt,
        idt + size_of::<[IdtGate; 256]>() as u64 - 1,
        tss,
        tss + size_of::<TaskStateSegment>() as u64 - 1,
        ring0,
        ring0 + STACK_SIZE as u64 - 1,
        double_fault,
        double_fault + STACK_SIZE as u64 - 1,
        nmi,
        nmi + STACK_SIZE as u64 - 1,
        page_fault,
        page_fault + STACK_SIZE as u64 - 1,
        irq,
        irq + STACK_SIZE as u64 - 1,
        ap_states,
        ap_states + size_of::<[AtomicU64; smp::MAX_CPUS]>() as u64 - 1,
        xstate_ready,
        xstate_ready + size_of::<AtomicBool>() as u64 - 1,
        xstate_mode,
        xstate_mode + size_of::<AtomicU8>() as u64 - 1,
        xstate_mask,
        xstate_mask + size_of::<AtomicU64>() as u64 - 1,
        xstate_size,
        xstate_size + size_of::<AtomicU64>() as u64 - 1,
        bsp_xstate_area,
        bsp_xstate_area + size_of::<AtomicU64>() as u64 - 1,
        bsp_xstate_size,
        bsp_xstate_size + size_of::<AtomicU64>() as u64 - 1,
    ]
}

/// Populate a private GDT, TSS and emergency stacks before loading the GDT.
unsafe fn initialize_gdt_and_tss() {
    // SAFETY: BSP initialization runs once with interrupts disabled; every
    // pointer names the matching writable static GDT, TSS, or stack.
    unsafe {
        initialize_cpu_tables(
            core::ptr::addr_of_mut!(GDT).cast::<u64>(),
            core::ptr::addr_of_mut!(TSS),
            [
                core::ptr::addr_of_mut!(RING0_STACK),
                core::ptr::addr_of_mut!(DOUBLE_FAULT_STACK),
                core::ptr::addr_of_mut!(NMI_STACK),
                core::ptr::addr_of_mut!(PAGE_FAULT_STACK),
                core::ptr::addr_of_mut!(IRQ_STACK),
            ],
        );
    }
}

/// Initialize one isolated CPU's descriptor tables and emergency stacks.
unsafe fn initialize_cpu_tables(
    gdt: *mut u64,
    tss_pointer: *mut TaskStateSegment,
    stacks: [*mut CpuStack; 5],
) {
    // SAFETY: caller provides live, exclusive, suitably sized table storage.
    unsafe {
        gdt.add(0).write(0);
        gdt.add(1).write(0x00AF_9A00_0000_FFFF);
        gdt.add(2).write(0x00CF_9200_0000_FFFF);
        gdt.add(5).write(0x00CF_F200_0000_FFFF); // CPL 3 data, selector 0x2b
        gdt.add(6).write(0x00AF_FA00_0000_FFFF); // CPL 3 code, selector 0x33
    }
    let mut tops = [0u64; 5];
    for (index, stack) in stacks.into_iter().enumerate() {
        // SAFETY: each pointer addresses a full STACK_SIZE CpuStack in the
        // exclusive state being initialized.
        tops[index] = unsafe { stack.cast::<u8>().add(STACK_SIZE) as u64 };
    }
    let tss = TaskStateSegment {
        reserved0: 0,
        privilege_stack_table: [tops[0], 0, 0],
        reserved1: 0,
        interrupt_stack_table: [tops[1], tops[2], tops[3], tops[4], 0, 0, 0],
        reserved2: 0,
        reserved3: 0,
        io_map_base: size_of::<TaskStateSegment>() as u16,
    };
    // SAFETY: unaligned write respects the packed layout of the TSS.
    unsafe { tss_pointer.write_unaligned(tss) };
    let base = tss_pointer as u64;
    let limit = (size_of::<TaskStateSegment>() - 1) as u64;
    let low = (limit & 0xFFFF)
        | ((base & 0xFFFF) << 16)
        | (((base >> 16) & 0xFF) << 32)
        | (0x89 << 40)
        | (((limit >> 16) & 0xF) << 48)
        | (((base >> 24) & 0xFF) << 56);
    // SAFETY: GDT slots 3 and 4 form the 16-byte 64-bit TSS descriptor.
    unsafe {
        gdt.add(3).write(low);
        gdt.add(4).write(base >> 32);
    }
}

struct CpuFeatures {
    nx_enabled: bool,
    xstate_plan: XstatePlan,
}

/// Turn on supervisor protections and negotiate the x86_64 extended state.
fn enable_cpu_protections(
    expected_xstate: Option<XstatePlan>,
) -> Result<CpuFeatures, xstate::XstateError> {
    let max_extended = __cpuid(0x8000_0000).eax;
    let nx_supported = if max_extended >= 0x8000_0001 {
        __cpuid(0x8000_0001).edx & (1 << 20) != 0
    } else {
        false
    };

    if nx_supported {
        let low: u32;
        let high: u32;
        // SAFETY: CPUID confirmed NX support and this is the architectural EFER MSR.
        unsafe {
            asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") low, out("edx") high);
            let efer = (u64::from(high) << 32) | u64::from(low) | (1 << 11);
            asm!(
                "wrmsr",
                in("ecx") 0xC000_0080u32,
                in("eax") efer as u32,
                in("edx") (efer >> 32) as u32
            );
        }
    }

    let max_basic = __cpuid(0).eax;
    let leaf1 = __cpuid(1);
    let leaf7_ebx = if max_basic >= 7 {
        __cpuid_count(7, 0).ebx
    } else {
        0
    };
    let candidate_xstate = if leaf1.ecx & xstate::CPUID_XSAVE != 0 {
        let leaf_d = __cpuid_count(0x0d, 0);
        let supported = (u64::from(leaf_d.edx) << 32) | u64::from(leaf_d.eax);
        xstate::plan(leaf1.ecx, leaf1.edx, leaf7_ebx, supported, leaf_d.ecx)?
    } else {
        xstate::plan(leaf1.ecx, leaf1.edx, leaf7_ebx, 0, 0)?
    };
    let xstate_plan = if let Some(expected) = expected_xstate {
        if !xstate::supports(expected, candidate_xstate) {
            return Err(xstate::XstateError::UnsupportedRequestedState);
        }
        expected
    } else {
        candidate_xstate
    };

    let mut cr0: u64;
    // SAFETY: CR0.WP enforces read-only page permissions for supervisor code.
    unsafe {
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 = (cr0 | (1 << 1) | (1 << 5) | (1 << 16)) & !((1 << 2) | (1 << 3));
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));

        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= (1 << 9) | (1 << 10); // OSFXSR and OSXMMEXCPT
        if xstate_plan.mode == SaveMode::Xsave {
            cr4 |= 1 << 18; // OSXSAVE
        } else {
            cr4 &= !(1 << 18);
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));

        if xstate_plan.mode == SaveMode::Xsave {
            asm!(
                "xsetbv",
                in("ecx") 0u32,
                in("eax") xstate_plan.xcr0_mask as u32,
                in("edx") (xstate_plan.xcr0_mask >> 32) as u32,
            );
        }

        let initial_mxcsr = 0x1f80u32;
        asm!(
            "fninit",
            "ldmxcsr [{mxcsr}]",
            mxcsr = in(reg) &initial_mxcsr,
            options(nostack)
        );
    }

    let xstate_plan = if xstate_plan.mode == SaveMode::Xsave {
        let enabled_size = __cpuid_count(0x0d, 0).ebx as usize;
        if enabled_size < 576
            || enabled_size > xstate_plan.area_size
            || enabled_size > MAX_INTERRUPT_XSTATE_AREA_SIZE
        {
            return Err(xstate::XstateError::InvalidAreaSize);
        }
        XstatePlan {
            area_size: enabled_size,
            ..xstate_plan
        }
    } else {
        xstate_plan
    };
    Ok(CpuFeatures {
        nx_enabled: nx_supported,
        xstate_plan,
    })
}

fn publish_xstate_plan(plan: XstatePlan) {
    XSTATE_PLAN_MODE.store(u8::from(plan.mode == SaveMode::Xsave), Ordering::Relaxed);
    XSTATE_PLAN_MASK.store(plan.xcr0_mask, Ordering::Relaxed);
    XSTATE_PLAN_SIZE.store(plan.area_size as u64, Ordering::Relaxed);
    XSTATE_PLAN_READY.store(true, Ordering::Release);
}

fn selected_xstate_plan() -> Option<XstatePlan> {
    if !XSTATE_PLAN_READY.load(Ordering::Acquire) {
        return None;
    }
    Some(XstatePlan {
        mode: if XSTATE_PLAN_MODE.load(Ordering::Relaxed) == 0 {
            SaveMode::Fxsave
        } else {
            SaveMode::Xsave
        },
        xcr0_mask: XSTATE_PLAN_MASK.load(Ordering::Relaxed),
        area_size: usize::try_from(XSTATE_PLAN_SIZE.load(Ordering::Relaxed)).ok()?,
    })
}

fn allocate_xstate_area(plan: XstatePlan) -> Result<(*mut u8, Layout), ApArchitectureError> {
    let layout = Layout::from_size_align(plan.area_size, 64)
        .map_err(|_| ApArchitectureError::InvalidXstateArea)?;
    // SAFETY: layout is valid and the returned block is exclusively owned.
    let area = unsafe { alloc_zeroed(layout) };
    if area.is_null() {
        return Err(ApArchitectureError::AllocationFailed);
    }
    // SAFETY: the allocated block is writable and contains layout.size bytes.
    let bytes = unsafe { core::slice::from_raw_parts_mut(area, layout.size()) };
    if xstate::initialize_area(plan, bytes).is_err() {
        // SAFETY: initialization failed before this block was published.
        unsafe { dealloc(area, layout) };
        return Err(ApArchitectureError::InvalidXstateArea);
    }
    Ok((area, layout))
}

fn halt_current_cpu() -> ! {
    // APIC may not be initialized yet, so fail-stop locally without an IPI.
    unsafe { asm!("cli", options(nomem, nostack)) };
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) };
    }
}
