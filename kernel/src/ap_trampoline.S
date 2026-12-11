.section .rodata.ap_trampoline,"a",@progbits
.balign 16
.code16
.global hju_ap_trampoline_start
hju_ap_trampoline_start:
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor esi, esi
    mov si, cs
    shl esi, 4
    lgdt cs:[HJU_AP_GDTR_OFFSET]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    ljmp cs:[HJU_AP_PM_FAR_OFFSET]

.code32
.global hju_ap_trampoline_protected
hju_ap_trampoline_protected:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax

    mov eax, 1
    cpuid
    test edx, 0x00000200
    jz hju_ap_trampoline_halt

    mov eax, dword ptr [esi + HJU_AP_APIC_MODE_OFFSET]
    cmp eax, 2
    je 1f
    cmp eax, 1
    jne hju_ap_trampoline_halt
    mov ebx, dword ptr [esi + HJU_AP_APIC_BASE_OFFSET]
    mov ecx, 0x1b
    rdmsr
    test eax, 0x00000100
    jnz hju_ap_trampoline_halt
    and eax, 0x00000fff
    and eax, 0xfffffbff
    and ebx, 0xfffff000
    or eax, ebx
    or eax, 0x00000800
    xor edx, edx
    wrmsr
    jmp 2f
1:
    test ecx, 0x00200000
    jz hju_ap_trampoline_halt
    mov ecx, 0x1b
    rdmsr
    test eax, 0x00000100
    jnz hju_ap_trampoline_halt
    or eax, 0x00000c00
    wrmsr
2:
    mov eax, cr4
    or eax, 0x00000620
    mov cr4, eax

    cmp dword ptr [esi + HJU_AP_NX_ENABLED_OFFSET], 0
    je 3f
    mov eax, 0x80000000
    cpuid
    cmp eax, 0x80000001
    jb hju_ap_trampoline_halt
    mov eax, 0x80000001
    cpuid
    test edx, 0x00100000
    jz hju_ap_trampoline_halt
3:
    mov ecx, 0xc0000080
    rdmsr
    or eax, 0x00000100
    cmp dword ptr [esi + HJU_AP_NX_ENABLED_OFFSET], 0
    je 4f
    or eax, 0x00000800
4:
    wrmsr

    mov eax, dword ptr [esi + HJU_AP_CR3_OFFSET]
    mov cr3, eax
    mov eax, cr0
    or eax, 0x80010023
    mov cr0, eax
    ljmp [esi + HJU_AP_LM_FAR_OFFSET]

.code64
.global hju_ap_trampoline_long_mode
hju_ap_trampoline_long_mode:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov rbx, qword ptr [rip + hju_ap_trampoline_mailbox_pointer]
    test rbx, rbx
    jz hju_ap_trampoline_halt64
    mov rsp, qword ptr [rbx + 16]
    and rsp, -16
    mov rdi, qword ptr [rbx]
    mov rax, qword ptr [rip + hju_ap_trampoline_entry_pointer]
    test rax, rax
    jz hju_ap_trampoline_halt64
    fninit
    ldmxcsr dword ptr [rip + hju_ap_trampoline_mxcsr]
    call rax

hju_ap_trampoline_halt64:
    cli
5:
    hlt
    jmp 5b

.code32
hju_ap_trampoline_halt:
    cli
6:
    hlt
    jmp 6b

.balign 8
hju_ap_trampoline_gdt:
    .quad 0x0000000000000000
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00af9a000000ffff
hju_ap_trampoline_gdtr:
    .word (hju_ap_trampoline_gdtr - hju_ap_trampoline_gdt - 1)
    .long 0
hju_ap_trampoline_pm_far:
    .word (hju_ap_trampoline_protected - hju_ap_trampoline_start)
    .word 0x08
hju_ap_trampoline_lm_far:
    .long 0
    .word 0x18
hju_ap_trampoline_apic_mode:
    .long 0
hju_ap_trampoline_apic_base:
    .long 0
hju_ap_trampoline_cr3:
    .long 0
hju_ap_trampoline_nx_enabled:
    .long 0
hju_ap_trampoline_entry_pointer:
    .quad 0
hju_ap_trampoline_mailbox_pointer:
    .quad 0
hju_ap_trampoline_mxcsr:
    .long 0x00001f80
.global hju_ap_trampoline_end
hju_ap_trampoline_end:

.set HJU_AP_GDTR_OFFSET, hju_ap_trampoline_gdtr - hju_ap_trampoline_start
.set HJU_AP_PM_FAR_OFFSET, hju_ap_trampoline_pm_far - hju_ap_trampoline_start
.set HJU_AP_LM_FAR_OFFSET, hju_ap_trampoline_lm_far - hju_ap_trampoline_start
.set HJU_AP_APIC_MODE_OFFSET, hju_ap_trampoline_apic_mode - hju_ap_trampoline_start
.set HJU_AP_APIC_BASE_OFFSET, hju_ap_trampoline_apic_base - hju_ap_trampoline_start
.set HJU_AP_CR3_OFFSET, hju_ap_trampoline_cr3 - hju_ap_trampoline_start
.set HJU_AP_NX_ENABLED_OFFSET, hju_ap_trampoline_nx_enabled - hju_ap_trampoline_start
