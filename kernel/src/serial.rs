//! Low-level COM1 UART access. Unsafe x86 port I/O stays isolated here.
use core::arch::asm;

const COM1: u16 = 0x3F8;

pub fn init() {
    unsafe {
        write_port(COM1 + 1, 0x00); // interrupts off
        write_port(COM1 + 3, 0x80); // divisor latch on
        write_port(COM1, 0x01); // 115200 baud
        write_port(COM1 + 1, 0x00);
        write_port(COM1 + 3, 0x03); // 8N1
        write_port(COM1 + 2, 0xC7); // FIFO on, clear queues
        write_port(COM1 + 4, 0x0B); // DTR, RTS, OUT2
    }
}

pub fn write(bytes: &[u8]) {
    for &byte in bytes {
        let mut ready = false;
        for _ in 0..1_000_000 {
            if unsafe { read_port(COM1 + 5) } & 0x20 != 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            return;
        }
        unsafe {
            write_port(COM1, byte);
        }
    }
}

pub fn write_u64(mut value: u64) {
    let mut digits = [0u8; 20];
    let mut cursor = digits.len();
    if value == 0 {
        write(b"0");
        return;
    }
    while value != 0 {
        cursor -= 1;
        digits[cursor] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    write(&digits[cursor..]);
}

pub fn write_hex(value: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digits = [b'0'; 16];
    for (index, digit) in digits.iter_mut().enumerate() {
        let shift = (15 - index) * 4;
        *digit = HEX[((value >> shift) & 0xf) as usize];
    }
    write(&digits);
}

unsafe fn write_port(port: u16, value: u8) {
    // SAFETY: caller restricts writes to the COM1 UART registers.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

unsafe fn read_port(port: u16) -> u8 {
    let value: u8;
    // SAFETY: caller restricts reads to the COM1 UART registers.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    }
    value
}
