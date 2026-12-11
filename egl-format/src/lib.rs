#![no_std]
pub const EGL_MAGIC: [u8; 4] = *b"EGL\0";
pub const HEADER_SIZE: usize = 32;
pub const HEADER_VERSION: u16 = 1;

/// Stable bootloader-to-kernel handoff shared by both binaries.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct BootInfo {
    pub version: u32,
    pub size: u32,
    pub framebuffer_address: u64,
    pub framebuffer_size: u64,
    pub framebuffer_width: u32,
    pub framebuffer_height: u32,
    pub framebuffer_stride: u32,
    pub framebuffer_format: u32,
    pub memory_map_address: u64,
    pub memory_map_size: u64,
    pub memory_descriptor_size: u64,
    pub memory_descriptor_version: u32,
    pub frame_bitmap_address: u64,
    pub frame_bitmap_bytes: u64,
    pub frame_count: u64,
    pub acpi_rsdp_address: u64,
    pub ap_trampoline_address: u64,
    pub flags: u32,
}

pub const BOOT_INFO_VERSION: u32 = 3;
pub const BOOT_INFO_SIZE: u32 = core::mem::size_of::<BootInfo>() as u32;
pub const BOOT_INFO_HAS_FRAMEBUFFER: u32 = 1;
pub const BOOT_INFO_HAS_MEMORY_MAP: u32 = 2;
pub const BOOT_INFO_HAS_FRAME_BITMAP: u32 = 4;
pub const BOOT_INFO_HAS_ACPI_RSDP: u32 = 8;
pub const BOOT_INFO_HAS_AP_TRAMPOLINE: u32 = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EglHeader {
    pub version: u16,
    pub flags: u16,
    pub entry_offset: u64,
    pub code_size: u64,
    pub bss_size: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderError {
    TooShort,
    BadMagic,
    UnsupportedVersion,
    EmptyCode,
    EntryOutOfBounds,
}

impl EglHeader {
    pub fn parse(bytes: &[u8]) -> Result<Self, HeaderError> {
        if bytes.len() < HEADER_SIZE {
            return Err(HeaderError::TooShort);
        }
        if bytes[0..4] != EGL_MAGIC {
            return Err(HeaderError::BadMagic);
        }
        let header = Self {
            version: u16::from_le_bytes([bytes[4], bytes[5]]),
            flags: u16::from_le_bytes([bytes[6], bytes[7]]),
            entry_offset: u64::from_le_bytes(
                bytes[8..16].try_into().map_err(|_| HeaderError::TooShort)?,
            ),
            code_size: u64::from_le_bytes(
                bytes[16..24]
                    .try_into()
                    .map_err(|_| HeaderError::TooShort)?,
            ),
            bss_size: u64::from_le_bytes(
                bytes[24..32]
                    .try_into()
                    .map_err(|_| HeaderError::TooShort)?,
            ),
        };
        header.validate()?;
        Ok(header)
    }
    pub fn validate(&self) -> Result<(), HeaderError> {
        if self.version != HEADER_VERSION {
            return Err(HeaderError::UnsupportedVersion);
        }
        if self.code_size == 0 {
            return Err(HeaderError::EmptyCode);
        }
        if self.entry_offset >= self.code_size {
            return Err(HeaderError::EntryOutOfBounds);
        }
        Ok(())
    }
}
