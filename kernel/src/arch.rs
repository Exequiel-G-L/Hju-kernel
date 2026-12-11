//! x86_64 CPU tables owned by the kernel.
use core::{
    arch::{asm, global_asm, x86_64::__cpuid},
    mem::size_of,
    sync::atomic::{AtomicBool, Ordering},
};
use egl_kernel::apic::{
    self, ApicCapabilities, ApicError, ApicInitError, ApicState, ApicVersion, LocalApicRegisters,
    initialize_local_apic as initialize_apic_registers,
};
use egl_kernel::ioapic::{
    IoApicInfo, IoApicInitError, IoApicRegisters, mask_all_redirections as mask_io_apic_inputs,
};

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
);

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
#[repr(align(16))]
struct CpuStack([u8; STACK_SIZE]);

static mut GDT: [u64; 5] = [0; 5];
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
static NX_ENABLED: AtomicBool = AtomicBool::new(false);

unsafe extern "C" {
    fn hju_exception_unknown() -> !;
    fn hju_spurious_interrupt();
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

/// Install a private ring-0 GDT and a fail-stop IDT before kernel setup.
/// All vectors currently halt safely; interrupt sources stay disabled until
/// individual handlers and controller support are implemented.
pub fn init() {
    let features = enable_cpu_protections();
    NX_ENABLED.store(features.nx_enabled, Ordering::Release);
    unsafe { initialize_gdt_and_tss() };
    let gdtr = TablePointer {
        limit: (size_of::<[u64; 5]>() - 1) as u16,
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
    let idt_ptr = core::ptr::addr_of_mut!(IDT).cast::<IdtGate>();
    for vector in 0..256 {
        let handler = if vector == 0xff {
            spurious_handler
        } else {
            handlers
                .get(vector)
                .map_or(unknown_handler, |entry| *entry as *const () as usize)
        };
        let ist = match vector {
            2 => 2,  // NMI
            8 => 1,  // double fault
            14 => 3, // page fault
            _ => 0,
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
}

pub fn nx_enabled() -> bool {
    NX_ENABLED.load(Ordering::Acquire)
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
            initialize_apic_registers(&mut registers, apic::APIC_SPURIOUS_VECTOR)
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
            initialize_apic_registers(&mut registers, apic::APIC_SPURIOUS_VECTOR)
        }
    }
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

pub fn table_addresses() -> [u64; 14] {
    let gdt = core::ptr::addr_of!(GDT) as u64;
    let idt = core::ptr::addr_of!(IDT) as u64;
    let tss = core::ptr::addr_of!(TSS) as u64;
    // SAFETY: these operations take addresses of static stacks without creating
    // references or modifying their storage.
    let (ring0, double_fault, nmi, page_fault) = unsafe {
        (
            core::ptr::addr_of_mut!(RING0_STACK.0) as u64,
            core::ptr::addr_of_mut!(DOUBLE_FAULT_STACK.0) as u64,
            core::ptr::addr_of_mut!(NMI_STACK.0) as u64,
            core::ptr::addr_of_mut!(PAGE_FAULT_STACK.0) as u64,
        )
    };
    [
        gdt,
        gdt + size_of::<[u64; 5]>() as u64 - 1,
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
    ]
}

/// Populate a private GDT, TSS and emergency stacks before loading the GDT.
unsafe fn initialize_gdt_and_tss() {
    let gdt = core::ptr::addr_of_mut!(GDT).cast::<u64>();
    // SAFETY: initialization runs once with interrupts disabled; GDT is writable static storage.
    unsafe {
        gdt.add(0).write(0);
        gdt.add(1).write(0x00AF_9A00_0000_FFFF);
        gdt.add(2).write(0x00CF_9200_0000_FFFF);
    }
    let ring0_top = unsafe {
        core::ptr::addr_of_mut!(RING0_STACK.0)
            .cast::<u8>()
            .add(STACK_SIZE)
    };
    let double_fault_top = unsafe {
        core::ptr::addr_of_mut!(DOUBLE_FAULT_STACK.0)
            .cast::<u8>()
            .add(STACK_SIZE)
    };
    let nmi_top = unsafe {
        core::ptr::addr_of_mut!(NMI_STACK.0)
            .cast::<u8>()
            .add(STACK_SIZE)
    };
    let page_fault_top = unsafe {
        core::ptr::addr_of_mut!(PAGE_FAULT_STACK.0)
            .cast::<u8>()
            .add(STACK_SIZE)
    };
    let tss = TaskStateSegment {
        reserved0: 0,
        privilege_stack_table: [ring0_top as u64, 0, 0],
        reserved1: 0,
        interrupt_stack_table: [
            0,
            nmi_top as u64,
            double_fault_top as u64,
            page_fault_top as u64,
            0,
            0,
            0,
        ],
        reserved2: 0,
        reserved3: 0,
        io_map_base: size_of::<TaskStateSegment>() as u16,
    };
    // SAFETY: TSS is aligned static storage; write_unaligned respects its packed layout.
    unsafe {
        core::ptr::addr_of_mut!(TSS).write_unaligned(tss);
    }
    let base = core::ptr::addr_of!(TSS) as u64;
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
}

/// Turn on supervisor write protection and NX support when advertised by CPUID.
fn enable_cpu_protections() -> CpuFeatures {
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

    let mut cr0: u64;
    // SAFETY: CR0.WP enforces read-only page permissions for supervisor code.
    unsafe {
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 |= 1 << 16;
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));
    }
    CpuFeatures {
        nx_enabled: nx_supported,
    }
}
