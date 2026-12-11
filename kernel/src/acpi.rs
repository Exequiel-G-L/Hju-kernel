//! Bounded ACPI root-pointer and System Description Table parsing.

const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";
const RSDP_V1_SIZE: usize = 20;
const RSDP_V2_MIN_SIZE: usize = 36;
const MAX_RSDP_SIZE: usize = 4096;
const SDT_HEADER_SIZE: usize = 36;
const MAX_SDT_SIZE: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootTableKind {
    Rsdt,
    Xsdt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootTablePointer {
    pub revision: u8,
    pub kind: RootTableKind,
    pub address: u64,
}

pub trait TableReader {
    /// Read a table extent whose address and bounds have been validated by the
    /// backing memory provider.
    fn read(&mut self, address: u64, size: usize) -> Result<&[u8], AcpiError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcpiError {
    Truncated,
    BadSignature,
    BadChecksum,
    UnsupportedRevision,
    InvalidLength,
    InvalidAddress,
    MissingRootTable,
    WrongRootSignature,
    TooManyProcessors,
    DuplicateProcessor,
    TooManyIoApics,
    DuplicateIoApic,
    TooManyInterruptOverrides,
    DuplicateInterruptOverride,
}

/// Parse an RSDP from a bounded byte slice, validating both legacy and
/// extended checksums before returning a root table address.
pub fn parse_rsdp(bytes: &[u8]) -> Result<RootTablePointer, AcpiError> {
    let length = rsdp_length(bytes)?;
    if bytes.len() < length {
        return Err(AcpiError::Truncated);
    }
    let revision = bytes[15];
    if length > RSDP_V1_SIZE && !checksum_valid(&bytes[..length]) {
        return Err(AcpiError::BadChecksum);
    }
    let rsdt_address =
        u32::from_le_bytes(bytes[16..20].try_into().map_err(|_| AcpiError::Truncated)?) as u64;
    if revision == 0 {
        return root_pointer(revision, RootTableKind::Rsdt, rsdt_address);
    }
    let xsdt_address =
        u64::from_le_bytes(bytes[24..32].try_into().map_err(|_| AcpiError::Truncated)?);
    if xsdt_address != 0 {
        root_pointer(revision, RootTableKind::Xsdt, xsdt_address)
    } else {
        root_pointer(revision, RootTableKind::Rsdt, rsdt_address)
    }
}

/// Return the bounded RSDP extent after checking the signature and legacy
/// checksum. `parse_rsdp` validates the extended checksum over that extent.
pub fn rsdp_length(prefix: &[u8]) -> Result<usize, AcpiError> {
    if prefix.len() < RSDP_V1_SIZE {
        return Err(AcpiError::Truncated);
    }
    if prefix[..8] != *RSDP_SIGNATURE {
        return Err(AcpiError::BadSignature);
    }
    if !checksum_valid(&prefix[..RSDP_V1_SIZE]) {
        return Err(AcpiError::BadChecksum);
    }
    match prefix[15] {
        0 => Ok(RSDP_V1_SIZE),
        1 => Err(AcpiError::UnsupportedRevision),
        _ => {
            if prefix.len() < RSDP_V2_MIN_SIZE {
                return Err(AcpiError::Truncated);
            }
            let length = u32::from_le_bytes(
                prefix[20..24]
                    .try_into()
                    .map_err(|_| AcpiError::Truncated)?,
            ) as usize;
            if !(RSDP_V2_MIN_SIZE..=MAX_RSDP_SIZE).contains(&length) {
                return Err(AcpiError::InvalidLength);
            }
            Ok(length)
        }
    }
}

pub fn read_rsdp<R: TableReader>(
    reader: &mut R,
    address: u64,
) -> Result<RootTablePointer, AcpiError> {
    if address == 0 || !address.is_multiple_of(16) {
        return Err(AcpiError::InvalidAddress);
    }
    let revision = reader
        .read(address, RSDP_V1_SIZE)?
        .get(15)
        .copied()
        .ok_or(AcpiError::Truncated)?;
    let prefix_size = if revision >= 2 {
        RSDP_V2_MIN_SIZE
    } else {
        RSDP_V1_SIZE
    };
    let length = {
        let prefix = reader.read(address, prefix_size)?;
        rsdp_length(prefix)?
    };
    parse_rsdp(reader.read(address, length)?)
}

fn root_pointer(
    revision: u8,
    kind: RootTableKind,
    address: u64,
) -> Result<RootTablePointer, AcpiError> {
    if address == 0 {
        return Err(AcpiError::MissingRootTable);
    }
    Ok(RootTablePointer {
        revision,
        kind,
        address,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct Sdt<'a> {
    pub signature: [u8; 4],
    pub revision: u8,
    pub body: &'a [u8],
}

impl<'a> Sdt<'a> {
    /// Validate a bounded ACPI SDT, including its declared length and checksum.
    pub fn parse(bytes: &'a [u8], expected_signature: Option<[u8; 4]>) -> Result<Self, AcpiError> {
        if bytes.len() < SDT_HEADER_SIZE {
            return Err(AcpiError::Truncated);
        }
        let signature = bytes[..4].try_into().map_err(|_| AcpiError::Truncated)?;
        if expected_signature.is_some_and(|expected| expected != signature) {
            return Err(AcpiError::BadSignature);
        }
        let length =
            u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| AcpiError::Truncated)?) as usize;
        if !(SDT_HEADER_SIZE..=MAX_SDT_SIZE).contains(&length) {
            return Err(AcpiError::InvalidLength);
        }
        if bytes.len() < length {
            return Err(AcpiError::Truncated);
        }
        let table = &bytes[..length];
        if !checksum_valid(table) {
            return Err(AcpiError::BadChecksum);
        }
        Ok(Self {
            signature,
            revision: table[8],
            body: &table[SDT_HEADER_SIZE..],
        })
    }

    /// Iterate the 32-bit addresses of an RSDT or 64-bit addresses of an XSDT.
    pub fn root_entries(&self, kind: RootTableKind) -> Result<RootEntries<'a>, AcpiError> {
        let (signature, width) = match kind {
            RootTableKind::Rsdt => (*b"RSDT", 4),
            RootTableKind::Xsdt => (*b"XSDT", 8),
        };
        if self.signature != signature {
            return Err(AcpiError::WrongRootSignature);
        }
        if !self.body.len().is_multiple_of(width) {
            return Err(AcpiError::InvalidLength);
        }
        Ok(RootEntries {
            bytes: self.body,
            width,
        })
    }
}

pub struct RootEntries<'a> {
    bytes: &'a [u8],
    width: usize,
}

impl Iterator for RootEntries<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() {
            return None;
        }
        let (entry, remainder) = self.bytes.split_at(self.width);
        self.bytes = remainder;
        Some(if self.width == 4 {
            u32::from_le_bytes(entry.try_into().ok()?) as u64
        } else {
            u64::from_le_bytes(entry.try_into().ok()?)
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let count = self.bytes.len() / self.width;
        (count, Some(count))
    }
}

impl ExactSizeIterator for RootEntries<'_> {}

#[derive(Clone, Copy, Debug)]
pub struct Madt<'a> {
    pub local_apic_address: u64,
    pub flags: u32,
    entries: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MadtEntry<'a> {
    LocalApic {
        processor_id: u8,
        apic_id: u8,
        flags: u32,
    },
    IoApic {
        apic_id: u8,
        address: u32,
        global_interrupt_base: u32,
    },
    InterruptSourceOverride {
        bus: u8,
        source: u8,
        global_interrupt: u32,
        flags: u16,
    },
    NmiSource {
        flags: u16,
        global_interrupt: u32,
    },
    LocalApicNmi {
        processor_id: u8,
        flags: u16,
        lint: u8,
    },
    LocalApicAddressOverride {
        address: u64,
    },
    IoSapic {
        apic_id: u8,
        global_interrupt_base: u32,
        address: u64,
    },
    PlatformInterruptSource {
        flags: u16,
        interrupt_type: u8,
        processor_id: u8,
        processor_eid: u8,
        io_sapic_vector: u8,
        global_interrupt: u32,
        source_flags: u16,
    },
    X2Apic {
        apic_id: u32,
        flags: u32,
        processor_uid: u32,
    },
    X2ApicNmi {
        flags: u16,
        processor_uid: u32,
        lint: u8,
    },
    Unknown {
        kind: u8,
        data: &'a [u8],
    },
}

impl<'a> Madt<'a> {
    pub fn parse(table: &Sdt<'a>) -> Result<Self, AcpiError> {
        if table.signature != *b"APIC" {
            return Err(AcpiError::BadSignature);
        }
        if table.body.len() < 8 {
            return Err(AcpiError::Truncated);
        }
        let local_apic_address = u32::from_le_bytes(
            table.body[..4]
                .try_into()
                .map_err(|_| AcpiError::Truncated)?,
        ) as u64;
        let flags = u32::from_le_bytes(
            table.body[4..8]
                .try_into()
                .map_err(|_| AcpiError::Truncated)?,
        );
        Ok(Self {
            local_apic_address,
            flags,
            entries: &table.body[8..],
        })
    }

    pub fn entries(&self) -> MadtEntries<'a> {
        MadtEntries {
            remaining: self.entries,
        }
    }
}

pub struct MadtEntries<'a> {
    remaining: &'a [u8],
}

impl<'a> Iterator for MadtEntries<'a> {
    type Item = Result<MadtEntry<'a>, AcpiError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        if self.remaining.len() < 2 {
            self.remaining = &[];
            return Some(Err(AcpiError::Truncated));
        }
        let kind = self.remaining[0];
        let length = self.remaining[1] as usize;
        if length < 2 {
            self.remaining = &[];
            return Some(Err(AcpiError::InvalidLength));
        }
        if length > self.remaining.len() {
            self.remaining = &[];
            return Some(Err(AcpiError::Truncated));
        }
        let entry = &self.remaining[..length];
        self.remaining = &self.remaining[length..];

        let parsed = match kind {
            0 if length >= 8 => MadtEntry::LocalApic {
                processor_id: entry[2],
                apic_id: entry[3],
                flags: u32::from_le_bytes(entry[4..8].try_into().ok()?),
            },
            1 if length >= 12 => MadtEntry::IoApic {
                apic_id: entry[2],
                address: u32::from_le_bytes(entry[4..8].try_into().ok()?),
                global_interrupt_base: u32::from_le_bytes(entry[8..12].try_into().ok()?),
            },
            2 if length >= 10 => MadtEntry::InterruptSourceOverride {
                bus: entry[2],
                source: entry[3],
                global_interrupt: u32::from_le_bytes(entry[4..8].try_into().ok()?),
                flags: u16::from_le_bytes(entry[8..10].try_into().ok()?),
            },
            3 if length >= 8 => MadtEntry::NmiSource {
                flags: u16::from_le_bytes(entry[2..4].try_into().ok()?),
                global_interrupt: u32::from_le_bytes(entry[4..8].try_into().ok()?),
            },
            4 if length >= 6 => MadtEntry::LocalApicNmi {
                processor_id: entry[2],
                flags: u16::from_le_bytes(entry[3..5].try_into().ok()?),
                lint: entry[5],
            },
            5 if length >= 12 => MadtEntry::LocalApicAddressOverride {
                address: u64::from_le_bytes(entry[4..12].try_into().ok()?),
            },
            6 if length >= 16 => MadtEntry::IoSapic {
                apic_id: entry[2],
                global_interrupt_base: u32::from_le_bytes(entry[4..8].try_into().ok()?),
                address: u64::from_le_bytes(entry[8..16].try_into().ok()?),
            },
            8 if length >= 16 => MadtEntry::PlatformInterruptSource {
                flags: u16::from_le_bytes(entry[2..4].try_into().ok()?),
                interrupt_type: entry[4],
                processor_id: entry[5],
                processor_eid: entry[6],
                io_sapic_vector: entry[7],
                global_interrupt: u32::from_le_bytes(entry[8..12].try_into().ok()?),
                source_flags: u16::from_le_bytes(entry[12..14].try_into().ok()?),
            },
            9 if length >= 16 => MadtEntry::X2Apic {
                apic_id: u32::from_le_bytes(entry[4..8].try_into().ok()?),
                flags: u32::from_le_bytes(entry[8..12].try_into().ok()?),
                processor_uid: u32::from_le_bytes(entry[12..16].try_into().ok()?),
            },
            10 if length >= 12 => MadtEntry::X2ApicNmi {
                flags: u16::from_le_bytes(entry[2..4].try_into().ok()?),
                processor_uid: u32::from_le_bytes(entry[4..8].try_into().ok()?),
                lint: entry[8],
            },
            7 if length >= 16 => MadtEntry::Unknown {
                kind,
                data: &entry[2..],
            },
            0..=10 => return Some(Err(AcpiError::InvalidLength)),
            _ => MadtEntry::Unknown {
                kind,
                data: &entry[2..],
            },
        };
        Some(Ok(parsed))
    }
}

pub const MAX_MADT_PROCESSORS: usize = 256;
pub const MAX_MADT_IO_APICS: usize = 32;
pub const MAX_MADT_INTERRUPT_OVERRIDES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MadtProcessor {
    pub apic_id: u32,
    pub processor_uid: u32,
    /// MADT flags: bit 0 is enabled and bit 1 is online-capable.
    pub flags: u32,
    pub x2apic: bool,
}

impl MadtProcessor {
    const EMPTY: Self = Self {
        apic_id: 0,
        processor_uid: 0,
        flags: 0,
        x2apic: false,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MadtIoApic {
    pub id: u8,
    pub address: u32,
    pub global_interrupt_base: u32,
}

impl MadtIoApic {
    const EMPTY: Self = Self {
        id: 0,
        address: 0,
        global_interrupt_base: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MadtInterruptOverride {
    pub bus: u8,
    pub source: u8,
    pub global_interrupt: u32,
    pub flags: u16,
}

impl MadtInterruptOverride {
    const EMPTY: Self = Self {
        bus: 0,
        source: 0,
        global_interrupt: 0,
        flags: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MadtSummary {
    pub local_apic_address: u64,
    pub flags: u32,
    pub processors: [MadtProcessor; MAX_MADT_PROCESSORS],
    pub processor_count: usize,
    pub enabled_processors: usize,
    pub online_capable_processors: usize,
    pub io_apic_entries: [MadtIoApic; MAX_MADT_IO_APICS],
    pub io_apics: usize,
    pub io_sapics: usize,
    pub interrupt_overrides: [MadtInterruptOverride; MAX_MADT_INTERRUPT_OVERRIDES],
    pub interrupt_override_count: usize,
}

impl MadtSummary {
    pub fn processor_entries(&self) -> &[MadtProcessor] {
        &self.processors[..self.processor_count.min(MAX_MADT_PROCESSORS)]
    }

    pub fn io_apic_entries(&self) -> &[MadtIoApic] {
        &self.io_apic_entries[..self.io_apics.min(MAX_MADT_IO_APICS)]
    }

    pub fn interrupt_override_entries(&self) -> &[MadtInterruptOverride] {
        &self.interrupt_overrides[..self
            .interrupt_override_count
            .min(MAX_MADT_INTERRUPT_OVERRIDES)]
    }
}

const MAX_ROOT_TABLE_ENTRIES: usize = 256;

/// Read the RSDT/XSDT and locate the first valid MADT. The fixed scratch array
/// keeps discovery bounded and avoids allocating before APIC setup.
pub fn find_madt<R: TableReader>(
    reader: &mut R,
    root: RootTablePointer,
) -> Result<Option<MadtSummary>, AcpiError> {
    let mut addresses = [0u64; MAX_ROOT_TABLE_ENTRIES];
    let count = {
        let table = read_sdt(reader, root.address)?;
        let mut entries = table.root_entries(root.kind)?;
        let count = entries.len();
        if count > MAX_ROOT_TABLE_ENTRIES {
            return Err(AcpiError::InvalidLength);
        }
        for address in &mut addresses[..count] {
            *address = entries.next().ok_or(AcpiError::Truncated)?;
        }
        count
    };

    for address in addresses[..count]
        .iter()
        .copied()
        .filter(|address| *address != 0)
    {
        let Ok(table) = read_sdt(reader, address) else {
            continue;
        };
        if table.signature != *b"APIC" {
            continue;
        }
        let madt = Madt::parse(&table)?;
        let mut summary = MadtSummary {
            local_apic_address: madt.local_apic_address,
            flags: madt.flags,
            processors: [MadtProcessor::EMPTY; MAX_MADT_PROCESSORS],
            processor_count: 0,
            enabled_processors: 0,
            online_capable_processors: 0,
            io_apic_entries: [MadtIoApic::EMPTY; MAX_MADT_IO_APICS],
            io_apics: 0,
            io_sapics: 0,
            interrupt_overrides: [MadtInterruptOverride::EMPTY; MAX_MADT_INTERRUPT_OVERRIDES],
            interrupt_override_count: 0,
        };
        for entry in madt.entries() {
            match entry? {
                MadtEntry::LocalApic {
                    processor_id,
                    apic_id,
                    flags,
                } => record_processor(
                    &mut summary,
                    MadtProcessor {
                        apic_id: apic_id.into(),
                        processor_uid: processor_id.into(),
                        flags,
                        x2apic: false,
                    },
                )?,
                MadtEntry::X2Apic {
                    apic_id,
                    flags,
                    processor_uid,
                } => record_processor(
                    &mut summary,
                    MadtProcessor {
                        apic_id,
                        processor_uid,
                        flags,
                        x2apic: true,
                    },
                )?,
                MadtEntry::IoApic {
                    apic_id,
                    address,
                    global_interrupt_base,
                } => record_io_apic(
                    &mut summary,
                    MadtIoApic {
                        id: apic_id,
                        address,
                        global_interrupt_base,
                    },
                )?,
                MadtEntry::InterruptSourceOverride {
                    bus,
                    source,
                    global_interrupt,
                    flags,
                } => record_interrupt_override(
                    &mut summary,
                    MadtInterruptOverride {
                        bus,
                        source,
                        global_interrupt,
                        flags,
                    },
                )?,
                MadtEntry::IoSapic { .. } => summary.io_sapics += 1,
                MadtEntry::LocalApicAddressOverride { address } => {
                    if address == 0 || !address.is_multiple_of(4096) {
                        return Err(AcpiError::InvalidAddress);
                    }
                    summary.local_apic_address = address;
                }
                _ => {}
            }
        }
        if summary.local_apic_address == 0 || !summary.local_apic_address.is_multiple_of(4096) {
            return Err(AcpiError::InvalidAddress);
        }
        return Ok(Some(summary));
    }
    Ok(None)
}

fn record_processor(summary: &mut MadtSummary, processor: MadtProcessor) -> Result<(), AcpiError> {
    if summary.processor_count == MAX_MADT_PROCESSORS {
        return Err(AcpiError::TooManyProcessors);
    }
    if summary.processor_entries().iter().any(|existing| {
        existing.apic_id == processor.apic_id || existing.processor_uid == processor.processor_uid
    }) {
        return Err(AcpiError::DuplicateProcessor);
    }
    summary.processors[summary.processor_count] = processor;
    summary.processor_count += 1;
    summary.enabled_processors += usize::from(processor.flags & 1 != 0);
    summary.online_capable_processors += usize::from(processor.flags & 2 != 0);
    Ok(())
}

fn record_io_apic(summary: &mut MadtSummary, io_apic: MadtIoApic) -> Result<(), AcpiError> {
    if summary.io_apics == MAX_MADT_IO_APICS {
        return Err(AcpiError::TooManyIoApics);
    }
    if io_apic.address == 0 || !io_apic.address.is_multiple_of(4096) {
        return Err(AcpiError::InvalidAddress);
    }
    if summary
        .io_apic_entries()
        .iter()
        .any(|existing| existing.id == io_apic.id || existing.address == io_apic.address)
    {
        return Err(AcpiError::DuplicateIoApic);
    }
    summary.io_apic_entries[summary.io_apics] = io_apic;
    summary.io_apics += 1;
    Ok(())
}

fn record_interrupt_override(
    summary: &mut MadtSummary,
    interrupt_override: MadtInterruptOverride,
) -> Result<(), AcpiError> {
    if summary.interrupt_override_count == MAX_MADT_INTERRUPT_OVERRIDES {
        return Err(AcpiError::TooManyInterruptOverrides);
    }
    if summary.interrupt_override_entries().iter().any(|existing| {
        existing.bus == interrupt_override.bus && existing.source == interrupt_override.source
    }) {
        return Err(AcpiError::DuplicateInterruptOverride);
    }
    summary.interrupt_overrides[summary.interrupt_override_count] = interrupt_override;
    summary.interrupt_override_count += 1;
    Ok(())
}

pub fn read_sdt<R: TableReader>(reader: &mut R, address: u64) -> Result<Sdt<'_>, AcpiError> {
    if address == 0 || !address.is_multiple_of(4) {
        return Err(AcpiError::InvalidAddress);
    }
    let length = {
        let header = reader.read(address, SDT_HEADER_SIZE)?;
        if header.len() < SDT_HEADER_SIZE {
            return Err(AcpiError::Truncated);
        }
        let length =
            u32::from_le_bytes(header[4..8].try_into().map_err(|_| AcpiError::Truncated)?) as usize;
        if !(SDT_HEADER_SIZE..=MAX_SDT_SIZE).contains(&length) {
            return Err(AcpiError::InvalidLength);
        }
        length
    };
    Sdt::parse(reader.read(address, length)?, None)
}

fn checksum_valid(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) == 0
}

#[cfg(test)]
mod tests {
    use super::{
        AcpiError, Madt, MadtEntry, RootTableKind, RootTablePointer, Sdt, TableReader, find_madt,
        parse_rsdp, read_rsdp, rsdp_length,
    };
    use std::{vec, vec::Vec};

    fn set_checksum(bytes: &mut [u8], index: usize, range: core::ops::Range<usize>) {
        bytes[index] = 0;
        let sum = bytes[range.clone()]
            .iter()
            .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        bytes[index] = 0u8.wrapping_sub(sum);
    }

    fn rsdp_v2(rsdt: u32, xsdt: u64) -> [u8; 36] {
        let mut bytes = [0u8; 36];
        bytes[..8].copy_from_slice(b"RSD PTR ");
        bytes[15] = 2;
        bytes[16..20].copy_from_slice(&rsdt.to_le_bytes());
        bytes[20..24].copy_from_slice(&36u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&xsdt.to_le_bytes());
        set_checksum(&mut bytes, 8, 0..20);
        set_checksum(&mut bytes, 32, 0..36);
        bytes
    }

    fn sdt(signature: [u8; 4], body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 36 + body.len()];
        bytes[..4].copy_from_slice(&signature);
        let length = bytes.len() as u32;
        bytes[4..8].copy_from_slice(&length.to_le_bytes());
        bytes[8] = 1;
        bytes[36..].copy_from_slice(body);
        let checksum_index = 9;
        set_checksum(&mut bytes, checksum_index, 0..length as usize);
        bytes
    }

    struct FakeReader {
        tables: Vec<(u64, Vec<u8>)>,
    }

    impl TableReader for FakeReader {
        fn read(&mut self, address: u64, size: usize) -> Result<&[u8], AcpiError> {
            for (base, bytes) in &self.tables {
                let Some(offset) = address
                    .checked_sub(*base)
                    .and_then(|n| usize::try_from(n).ok())
                else {
                    continue;
                };
                let Some(end) = offset.checked_add(size) else {
                    return Err(AcpiError::InvalidAddress);
                };
                if let Some(range) = bytes.get(offset..end) {
                    return Ok(range);
                }
            }
            Err(AcpiError::InvalidAddress)
        }
    }

    #[test]
    fn prefers_a_valid_xsdt_and_falls_back_to_rsdt() {
        let bytes = rsdp_v2(0x1234_0000, 0x1234_5678_9abc_def0);
        assert_eq!(
            parse_rsdp(&bytes),
            Ok(RootTablePointer {
                revision: 2,
                kind: RootTableKind::Xsdt,
                address: 0x1234_5678_9abc_def0,
            })
        );
        assert_eq!(
            parse_rsdp(&rsdp_v2(0x1234_0000, 0)),
            Ok(RootTablePointer {
                revision: 2,
                kind: RootTableKind::Rsdt,
                address: 0x1234_0000,
            })
        );
    }

    #[test]
    fn rejects_bad_rsdp_signature_checksum_and_declared_length() {
        let mut bytes = rsdp_v2(0x1000, 0x2000);
        bytes[0] = b'X';
        assert_eq!(parse_rsdp(&bytes), Err(AcpiError::BadSignature));

        let mut bytes = rsdp_v2(0x1000, 0x2000);
        bytes[8] ^= 1;
        assert_eq!(parse_rsdp(&bytes), Err(AcpiError::BadChecksum));

        let mut bytes = rsdp_v2(0x1000, 0x2000);
        bytes[20..24].copy_from_slice(&4097u32.to_le_bytes());
        set_checksum(&mut bytes, 32, 0..36);
        assert_eq!(parse_rsdp(&bytes), Err(AcpiError::InvalidLength));
    }

    #[test]
    fn parses_sdt_checksum_and_root_entry_widths() {
        let body = [0x00, 0x10, 0, 0, 0x00, 0x20, 0, 0];
        let bytes = sdt(*b"RSDT", &body);
        let table = Sdt::parse(&bytes, Some(*b"RSDT")).unwrap();
        let entries: Vec<_> = table.root_entries(RootTableKind::Rsdt).unwrap().collect();
        assert_eq!(entries, [0x1000, 0x2000]);

        let body = [0x00, 0x10, 0, 0, 0, 0, 0, 0];
        let bytes = sdt(*b"XSDT", &body);
        let table = Sdt::parse(&bytes, Some(*b"XSDT")).unwrap();
        let entries: Vec<_> = table.root_entries(RootTableKind::Xsdt).unwrap().collect();
        assert_eq!(entries, [0x1000]);
    }

    #[test]
    fn parses_madt_processor_and_io_apic_entries() {
        let mut body = Vec::from([0u8; 8]);
        body[..4].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
        let mut processor = [0u8; 8];
        processor[..2].copy_from_slice(&[0, 8]);
        processor[2..4].copy_from_slice(&[3, 7]);
        processor[4..8].copy_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&processor);
        let mut io_apic = [0u8; 12];
        io_apic[..2].copy_from_slice(&[1, 12]);
        io_apic[2] = 2;
        io_apic[4..8].copy_from_slice(&0xfec0_0000u32.to_le_bytes());
        io_apic[8..12].copy_from_slice(&24u32.to_le_bytes());
        body.extend_from_slice(&io_apic);

        let bytes = sdt(*b"APIC", &body);
        let table = Sdt::parse(&bytes, Some(*b"APIC")).unwrap();
        let madt = Madt::parse(&table).unwrap();
        assert_eq!(madt.local_apic_address, 0xfee0_0000);
        let entries: Vec<_> = madt.entries().collect();
        assert_eq!(
            entries,
            [
                Ok(MadtEntry::LocalApic {
                    processor_id: 3,
                    apic_id: 7,
                    flags: 1,
                }),
                Ok(MadtEntry::IoApic {
                    apic_id: 2,
                    address: 0xfec0_0000,
                    global_interrupt_base: 24,
                }),
            ]
        );
    }

    #[test]
    fn rejects_malformed_madt_entry_lengths_and_bounds() {
        let mut body = Vec::from([0u8; 8]);
        body.extend_from_slice(&[0, 0]);
        let bytes = sdt(*b"APIC", &body);
        let table = Sdt::parse(&bytes, Some(*b"APIC")).unwrap();
        assert_eq!(
            Madt::parse(&table).unwrap().entries().next(),
            Some(Err(AcpiError::InvalidLength))
        );

        let mut body = Vec::from([0u8; 8]);
        body.extend_from_slice(&[1, 12, 0, 0]);
        let bytes = sdt(*b"APIC", &body);
        let table = Sdt::parse(&bytes, Some(*b"APIC")).unwrap();
        assert_eq!(
            Madt::parse(&table).unwrap().entries().next(),
            Some(Err(AcpiError::Truncated))
        );
    }

    #[test]
    fn reads_rsdp_extent_before_accepting_extended_data() {
        let bytes = rsdp_v2(0x1234_0000, 0x2000_0000);
        assert_eq!(rsdp_length(&bytes[..20]), Err(AcpiError::Truncated));
        assert_eq!(rsdp_length(&bytes), Ok(36));
        assert_eq!(rsdp_length(&[0; 20]), Err(AcpiError::BadSignature));
    }

    #[test]
    fn reads_rsdp_xsdt_and_discovers_madt_with_bounded_tables() {
        let rsdp_address = 0x1000u64;
        let xsdt_address = 0x2000u64;
        let madt_address = 0x3000u64;
        let rsdp = rsdp_v2(0, xsdt_address);
        let xsdt = sdt(*b"XSDT", &madt_address.to_le_bytes());

        let mut body = Vec::from([0u8; 8]);
        body[..4].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
        let mut processor = [0u8; 8];
        processor[..4].copy_from_slice(&[0, 8, 1, 2]);
        processor[4..8].copy_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&processor);
        let mut x2_processor = [0u8; 16];
        x2_processor[..2].copy_from_slice(&[9, 16]);
        x2_processor[4..8].copy_from_slice(&0x1234u32.to_le_bytes());
        x2_processor[8..12].copy_from_slice(&3u32.to_le_bytes());
        x2_processor[12..16].copy_from_slice(&0x100u32.to_le_bytes());
        body.extend_from_slice(&x2_processor);
        let mut io_apic = [0u8; 12];
        io_apic[..2].copy_from_slice(&[1, 12]);
        io_apic[2] = 3;
        io_apic[4..8].copy_from_slice(&0xfec0_0000u32.to_le_bytes());
        io_apic[8..12].copy_from_slice(&24u32.to_le_bytes());
        body.extend_from_slice(&io_apic);
        let mut io_sapic = [0u8; 16];
        io_sapic[..2].copy_from_slice(&[6, 16]);
        io_sapic[2] = 4;
        io_sapic[4..8].copy_from_slice(&48u32.to_le_bytes());
        io_sapic[8..16].copy_from_slice(&0xfec0_1000u64.to_le_bytes());
        body.extend_from_slice(&io_sapic);
        let madt = sdt(*b"APIC", &body);

        let mut reader = FakeReader {
            tables: vec![
                (rsdp_address, rsdp.to_vec()),
                (xsdt_address, xsdt),
                (madt_address, madt),
            ],
        };
        let root = read_rsdp(&mut reader, rsdp_address).unwrap();
        assert_eq!(root.kind, RootTableKind::Xsdt);
        let summary = find_madt(&mut reader, root).unwrap().unwrap();
        assert_eq!(summary.local_apic_address, 0xfee0_0000);
        assert_eq!(summary.processor_count, 2);
        assert_eq!(summary.enabled_processors, 2);
        assert_eq!(summary.online_capable_processors, 1);
        assert_eq!(
            summary.processor_entries(),
            [
                super::MadtProcessor {
                    apic_id: 2,
                    processor_uid: 1,
                    flags: 1,
                    x2apic: false,
                },
                super::MadtProcessor {
                    apic_id: 0x1234,
                    processor_uid: 0x100,
                    flags: 3,
                    x2apic: true,
                },
            ]
        );
        assert_eq!(summary.io_apics, 1);
        assert_eq!(summary.io_sapics, 1);
        assert_eq!(
            summary.io_apic_entries(),
            [super::MadtIoApic {
                id: 3,
                address: 0xfec0_0000,
                global_interrupt_base: 24,
            }]
        );
    }

    #[test]
    fn rejects_duplicate_processor_uids_or_apic_ids_in_madt() {
        assert_eq!(
            find_madt_with_local_apics([(1, 7), (2, 7)]),
            Err(AcpiError::DuplicateProcessor)
        );
        assert_eq!(
            find_madt_with_local_apics([(1, 7), (1, 8)]),
            Err(AcpiError::DuplicateProcessor)
        );
    }

    #[test]
    fn bounds_x2apic_processor_inventory_at_capacity() {
        let mut processors = Vec::new();
        for index in 0..super::MAX_MADT_PROCESSORS {
            processors.push((index as u32, index as u32, (index % 4) as u32));
        }
        let summary = find_madt_with_x2apic_processors(&processors)
            .unwrap()
            .unwrap();
        assert_eq!(summary.processor_count, super::MAX_MADT_PROCESSORS);
        assert_eq!(
            summary.processor_entries().len(),
            super::MAX_MADT_PROCESSORS
        );
        assert_eq!(summary.enabled_processors, super::MAX_MADT_PROCESSORS / 2);
        assert_eq!(
            summary.online_capable_processors,
            super::MAX_MADT_PROCESSORS / 2
        );

        processors.push((
            super::MAX_MADT_PROCESSORS as u32,
            super::MAX_MADT_PROCESSORS as u32,
            1,
        ));
        assert_eq!(
            find_madt_with_x2apic_processors(&processors),
            Err(AcpiError::TooManyProcessors)
        );
    }

    #[test]
    fn rejects_duplicate_or_unaligned_io_apic_descriptors() {
        assert_eq!(
            find_madt_with_io_apics(&[(1, 0xfec0_0000, 0), (1, 0xfec0_1000, 24)]),
            Err(AcpiError::DuplicateIoApic)
        );
        assert_eq!(
            find_madt_with_io_apics(&[(1, 0xfec0_0000, 0), (2, 0xfec0_0000, 24)]),
            Err(AcpiError::DuplicateIoApic)
        );
        assert_eq!(
            find_madt_with_io_apics(&[(1, 0xfec0_0001, 0)]),
            Err(AcpiError::InvalidAddress)
        );

        let mut too_many = Vec::new();
        for index in 0..=super::MAX_MADT_IO_APICS {
            too_many.push((
                index as u8,
                0xfec0_0000 + index as u32 * 4096,
                index as u32 * 24,
            ));
        }
        assert_eq!(
            find_madt_with_io_apics(&too_many),
            Err(AcpiError::TooManyIoApics)
        );
    }

    #[test]
    fn discovers_and_bounds_interrupt_source_overrides() {
        let summary = find_madt_with_interrupt_overrides(&[(0, 1, 1, 0), (0, 9, 20, 0x0f)])
            .unwrap()
            .unwrap();
        assert_eq!(
            summary.interrupt_override_entries(),
            [
                super::MadtInterruptOverride {
                    bus: 0,
                    source: 1,
                    global_interrupt: 1,
                    flags: 0,
                },
                super::MadtInterruptOverride {
                    bus: 0,
                    source: 9,
                    global_interrupt: 20,
                    flags: 0x0f,
                },
            ]
        );
        assert_eq!(
            find_madt_with_interrupt_overrides(&[(0, 1, 1, 0), (0, 1, 2, 0)]),
            Err(AcpiError::DuplicateInterruptOverride)
        );

        let too_many: Vec<_> = (0..=super::MAX_MADT_INTERRUPT_OVERRIDES)
            .map(|source| (0, source as u8, source as u32, 0))
            .collect();
        assert_eq!(
            find_madt_with_interrupt_overrides(&too_many),
            Err(AcpiError::TooManyInterruptOverrides)
        );
    }

    fn find_madt_with_local_apics(
        processors: [(u8, u8); 2],
    ) -> Result<Option<super::MadtSummary>, AcpiError> {
        let rsdp_address = 0x1000u64;
        let xsdt_address = 0x2000u64;
        let madt_address = 0x3000u64;
        let rsdp = rsdp_v2(0, xsdt_address);
        let xsdt = sdt(*b"XSDT", &madt_address.to_le_bytes());
        let mut body = Vec::from([0u8; 8]);
        body[..4].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
        for (uid, apic_id) in processors {
            let mut processor = [0u8; 8];
            processor[..4].copy_from_slice(&[0, 8, uid, apic_id]);
            processor[4..8].copy_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&processor);
        }
        let madt = sdt(*b"APIC", &body);
        let mut reader = FakeReader {
            tables: vec![
                (rsdp_address, rsdp.to_vec()),
                (xsdt_address, xsdt),
                (madt_address, madt),
            ],
        };
        let root = read_rsdp(&mut reader, rsdp_address).unwrap();
        find_madt(&mut reader, root)
    }

    fn find_madt_with_x2apic_processors(
        processors: &[(u32, u32, u32)],
    ) -> Result<Option<super::MadtSummary>, AcpiError> {
        let rsdp_address = 0x1000u64;
        let xsdt_address = 0x2000u64;
        let madt_address = 0x3000u64;
        let rsdp = rsdp_v2(0, xsdt_address);
        let xsdt = sdt(*b"XSDT", &madt_address.to_le_bytes());
        let mut body = Vec::from([0u8; 8]);
        body[..4].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
        for &(apic_id, processor_uid, flags) in processors {
            let mut entry = [0u8; 16];
            entry[..2].copy_from_slice(&[9, 16]);
            entry[4..8].copy_from_slice(&apic_id.to_le_bytes());
            entry[8..12].copy_from_slice(&flags.to_le_bytes());
            entry[12..16].copy_from_slice(&processor_uid.to_le_bytes());
            body.extend_from_slice(&entry);
        }
        let madt = sdt(*b"APIC", &body);
        let mut reader = FakeReader {
            tables: vec![
                (rsdp_address, rsdp.to_vec()),
                (xsdt_address, xsdt),
                (madt_address, madt),
            ],
        };
        let root = read_rsdp(&mut reader, rsdp_address).unwrap();
        find_madt(&mut reader, root)
    }

    fn find_madt_with_io_apics(
        io_apics: &[(u8, u32, u32)],
    ) -> Result<Option<super::MadtSummary>, AcpiError> {
        let rsdp_address = 0x1000u64;
        let xsdt_address = 0x2000u64;
        let madt_address = 0x3000u64;
        let rsdp = rsdp_v2(0, xsdt_address);
        let xsdt = sdt(*b"XSDT", &madt_address.to_le_bytes());
        let mut body = Vec::from([0u8; 8]);
        body[..4].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
        for &(id, address, global_interrupt_base) in io_apics {
            let mut io_apic = [0u8; 12];
            io_apic[..2].copy_from_slice(&[1, 12]);
            io_apic[2] = id;
            io_apic[4..8].copy_from_slice(&address.to_le_bytes());
            io_apic[8..12].copy_from_slice(&global_interrupt_base.to_le_bytes());
            body.extend_from_slice(&io_apic);
        }
        let madt = sdt(*b"APIC", &body);
        let mut reader = FakeReader {
            tables: vec![
                (rsdp_address, rsdp.to_vec()),
                (xsdt_address, xsdt),
                (madt_address, madt),
            ],
        };
        let root = read_rsdp(&mut reader, rsdp_address).unwrap();
        find_madt(&mut reader, root)
    }

    fn find_madt_with_interrupt_overrides(
        overrides: &[(u8, u8, u32, u16)],
    ) -> Result<Option<super::MadtSummary>, AcpiError> {
        let rsdp_address = 0x1000u64;
        let xsdt_address = 0x2000u64;
        let madt_address = 0x3000u64;
        let rsdp = rsdp_v2(0, xsdt_address);
        let xsdt = sdt(*b"XSDT", &madt_address.to_le_bytes());
        let mut body = Vec::from([0u8; 8]);
        body[..4].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
        for &(bus, source, global_interrupt, flags) in overrides {
            let mut entry = [0u8; 10];
            entry[..2].copy_from_slice(&[2, 10]);
            entry[2] = bus;
            entry[3] = source;
            entry[4..8].copy_from_slice(&global_interrupt.to_le_bytes());
            entry[8..10].copy_from_slice(&flags.to_le_bytes());
            body.extend_from_slice(&entry);
        }
        let madt = sdt(*b"APIC", &body);
        let mut reader = FakeReader {
            tables: vec![
                (rsdp_address, rsdp.to_vec()),
                (xsdt_address, xsdt),
                (madt_address, madt),
            ],
        };
        let root = read_rsdp(&mut reader, rsdp_address).unwrap();
        find_madt(&mut reader, root)
    }

    #[test]
    fn rejects_truncated_tables_bad_checksums_and_partial_root_entries() {
        assert_eq!(Sdt::parse(&[0; 10], None).err(), Some(AcpiError::Truncated));
        let mut bytes = sdt(*b"RSDT", &[0x00, 0x10, 0, 0]);
        bytes[36] ^= 1;
        assert_eq!(
            Sdt::parse(&bytes, Some(*b"RSDT")).err(),
            Some(AcpiError::BadChecksum)
        );

        let bytes = sdt(*b"XSDT", &[1, 2, 3, 4]);
        let table = Sdt::parse(&bytes, Some(*b"XSDT")).unwrap();
        assert_eq!(
            table.root_entries(RootTableKind::Xsdt).err(),
            Some(AcpiError::InvalidLength)
        );
    }
}
