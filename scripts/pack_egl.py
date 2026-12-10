#!/usr/bin/env python3
"""Pack an ELF64 x86_64 kernel into EGL v1 (flat code plus BSS size)."""
import argparse
import struct
from pathlib import Path

MAGIC = b"EGL\0"
VERSION = 1
LOAD_ADDRESS = 0x200000
HEADER = struct.Struct("<4sHHQQQ")
MAX_IMAGE_SIZE = 128 * 1024 * 1024


def pack(source: Path, destination: Path) -> None:
    elf = source.read_bytes()
    if len(elf) < 64 or elf[:4] != b"\x7fELF" or elf[4:6] != b"\x02\x01":
        raise ValueError("expected a little-endian ELF64 input")
    if elf[18:20] != b"\x3e\x00":
        raise ValueError("expected an x86_64 ELF image")
    if struct.unpack_from("<H", elf, 16)[0] != 2:
        raise ValueError("expected a fixed-address ELF executable (ET_EXEC)")

    entry = struct.unpack_from("<Q", elf, 24)[0]
    phoff = struct.unpack_from("<Q", elf, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    if phentsize < 56 or phnum == 0 or phoff + phentsize * phnum > len(elf):
        raise ValueError("invalid ELF program header table")

    segments = []
    for i in range(phnum):
        off = phoff + i * phentsize
        kind, flags = struct.unpack_from("<II", elf, off)
        if kind in (2, 3):  # PT_DYNAMIC or PT_INTERP needs a runtime loader.
            raise ValueError("kernel image must not require a dynamic runtime loader")
        file_off, vaddr, paddr, file_size, mem_size = struct.unpack_from("<QQQQQ", elf, off + 8)
        if kind != 1:
            continue
        if file_size > mem_size or file_off + file_size > len(elf) or paddr != vaddr:
            raise ValueError("invalid PT_LOAD segment bounds")
        if vaddr + mem_size > 1 << 64 or vaddr + file_size > 1 << 64:
            raise ValueError("PT_LOAD virtual address overflows ELF64")
        if (flags & 0x3) == 0x3:
            raise ValueError("refusing a writable and executable PT_LOAD segment")
        segments.append((vaddr, file_off, file_size, mem_size, flags))
    if not segments:
        raise ValueError("ELF has no loadable segments")

    base = min(segment[0] for segment in segments)
    file_end = max(address + file_size for address, _, file_size, _, _ in segments)
    memory_end = max(address + mem_size for address, _, _, mem_size, _ in segments)
    entry_is_executable = any(
        flags & 0x1 and address <= entry < address + file_size
        for address, _, file_size, _, flags in segments
    )
    if base != LOAD_ADDRESS or not entry_is_executable:
        raise ValueError(f"unexpected load base/entry: base=0x{base:x}, entry=0x{entry:x}")
    if memory_end < file_end:
        raise ValueError("invalid ELF memory extent")
    if memory_end - base > MAX_IMAGE_SIZE:
        raise ValueError("kernel image exceeds the bootloader's 128 MiB limit")

    payload = bytearray(file_end - base)
    for address, file_off, file_size, _, _ in segments:
        payload[address - base : address - base + file_size] = elf[file_off : file_off + file_size]
    entry_offset = entry - base
    header = HEADER.pack(MAGIC, VERSION, 0, entry_offset, len(payload), memory_end - file_end)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(header + payload)
    print(f"Wrote {destination} ({len(payload)} code bytes, {memory_end-file_end} BSS bytes, entry +0x{entry_offset:x})")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    pack(args.input, args.output)


if __name__ == "__main__":
    main()
