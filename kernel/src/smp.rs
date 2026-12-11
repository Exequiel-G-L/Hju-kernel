//! Atomic CPU inventory and startup state shared by the bootstrap processor
//! and future application-processor startup code.
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};

pub const MAX_CPUS: usize = 256;
const SLOT_UNUSED: u8 = u8::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CpuState {
    Discovered = 0,
    Starting = 1,
    Online = 2,
    Failed = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuRegistryError {
    AlreadyInitialized,
    EmptyInventory,
    TooManyCpus,
    DuplicateApicId,
    MissingBootstrapProcessor,
    InvalidIndex,
    WrongProcessor,
    InvalidTransition,
}

struct CpuSlot {
    apic_id: AtomicU32,
    state: AtomicU8,
}

impl CpuSlot {
    const fn empty() -> Self {
        Self {
            apic_id: AtomicU32::new(u32::MAX),
            state: AtomicU8::new(SLOT_UNUSED),
        }
    }
}

/// Fixed-capacity CPU inventory. Initialization publishes the complete APIC
/// ID list at once; AP startup and online transitions then use acquire/release
/// ordering so every CPU observes the initialized inventory.
pub struct CpuRegistry {
    slots: [CpuSlot; MAX_CPUS],
    count: AtomicUsize,
    initialized: AtomicBool,
    initializing: AtomicBool,
}

impl CpuRegistry {
    pub const fn new() -> Self {
        Self {
            slots: [const { CpuSlot::empty() }; MAX_CPUS],
            count: AtomicUsize::new(0),
            initialized: AtomicBool::new(false),
            initializing: AtomicBool::new(false),
        }
    }

    /// Publish the enabled processor IDs from ACPI MADT and mark the current
    /// bootstrap processor online. IDs must be unique and include the BSP.
    pub fn initialize(
        &self,
        apic_ids: &[u32],
        bootstrap_apic_id: u32,
    ) -> Result<(), CpuRegistryError> {
        if self.initialized.load(Ordering::Acquire)
            || self
                .initializing
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return Err(CpuRegistryError::AlreadyInitialized);
        }

        let result = validate_inventory(apic_ids, bootstrap_apic_id);
        if let Err(error) = result {
            self.initializing.store(false, Ordering::Release);
            return Err(error);
        }

        for (index, &apic_id) in apic_ids.iter().enumerate() {
            self.slots[index].apic_id.store(apic_id, Ordering::Relaxed);
            let state = if apic_id == bootstrap_apic_id {
                CpuState::Online
            } else {
                CpuState::Discovered
            };
            self.slots[index]
                .state
                .store(state as u8, Ordering::Relaxed);
        }
        self.count.store(apic_ids.len(), Ordering::Relaxed);
        self.initialized.store(true, Ordering::Release);
        self.initializing.store(false, Ordering::Release);
        Ok(())
    }

    pub fn cpu_count(&self) -> usize {
        if !self.initialized.load(Ordering::Acquire) {
            return 0;
        }
        self.count.load(Ordering::Acquire)
    }

    pub fn index_for_apic_id(&self, apic_id: u32) -> Option<usize> {
        let count = self.cpu_count();
        (0..count).find(|&index| self.slots[index].apic_id.load(Ordering::Relaxed) == apic_id)
    }

    pub fn apic_id(&self, index: usize) -> Option<u32> {
        (index < self.cpu_count()).then(|| self.slots[index].apic_id.load(Ordering::Relaxed))
    }

    pub fn state(&self, index: usize) -> Option<CpuState> {
        if index >= self.cpu_count() {
            return None;
        }
        decode_state(self.slots[index].state.load(Ordering::Acquire))
    }

    /// Claim a discovered AP for startup. Only one bootstrap path can claim it.
    pub fn begin_startup(&self, index: usize) -> Result<u32, CpuRegistryError> {
        let slot = self.slot(index)?;
        slot.state
            .compare_exchange(
                CpuState::Discovered as u8,
                CpuState::Starting as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| CpuRegistryError::InvalidTransition)?;
        Ok(slot.apic_id.load(Ordering::Acquire))
    }

    /// Mark an AP online only after it reports the APIC ID assigned by MADT.
    pub fn mark_online(&self, index: usize, observed_apic_id: u32) -> Result<(), CpuRegistryError> {
        let slot = self.slot(index)?;
        if slot.apic_id.load(Ordering::Acquire) != observed_apic_id {
            return Err(CpuRegistryError::WrongProcessor);
        }
        slot.state
            .compare_exchange(
                CpuState::Starting as u8,
                CpuState::Online as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| CpuRegistryError::InvalidTransition)?;
        Ok(())
    }

    pub fn mark_failed(&self, index: usize) -> Result<(), CpuRegistryError> {
        let slot = self.slot(index)?;
        slot.state
            .compare_exchange(
                CpuState::Starting as u8,
                CpuState::Failed as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| CpuRegistryError::InvalidTransition)?;
        Ok(())
    }

    pub fn online_count(&self) -> usize {
        (0..self.cpu_count())
            .filter(|&index| self.state(index) == Some(CpuState::Online))
            .count()
    }

    fn slot(&self, index: usize) -> Result<&CpuSlot, CpuRegistryError> {
        if index >= self.cpu_count() {
            return Err(CpuRegistryError::InvalidIndex);
        }
        Ok(&self.slots[index])
    }
}

impl Default for CpuRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_inventory(apic_ids: &[u32], bootstrap_apic_id: u32) -> Result<(), CpuRegistryError> {
    if apic_ids.is_empty() {
        return Err(CpuRegistryError::EmptyInventory);
    }
    if apic_ids.len() > MAX_CPUS {
        return Err(CpuRegistryError::TooManyCpus);
    }
    let mut found_bootstrap = false;
    for (index, apic_id) in apic_ids.iter().copied().enumerate() {
        found_bootstrap |= apic_id == bootstrap_apic_id;
        if apic_ids[..index].contains(&apic_id) {
            return Err(CpuRegistryError::DuplicateApicId);
        }
    }
    if !found_bootstrap {
        return Err(CpuRegistryError::MissingBootstrapProcessor);
    }
    Ok(())
}

fn decode_state(value: u8) -> Option<CpuState> {
    match value {
        value if value == CpuState::Discovered as u8 => Some(CpuState::Discovered),
        value if value == CpuState::Starting as u8 => Some(CpuState::Starting),
        value if value == CpuState::Online as u8 => Some(CpuState::Online),
        value if value == CpuState::Failed as u8 => Some(CpuState::Failed),
        _ => None,
    }
}

pub static CPU_REGISTRY: CpuRegistry = CpuRegistry::new();

#[cfg(test)]
mod tests {
    use super::{CpuRegistry, CpuRegistryError, CpuState, MAX_CPUS};

    #[test]
    fn publishes_inventory_and_tracks_ap_startup_transitions() {
        let registry = CpuRegistry::new();
        assert_eq!(registry.cpu_count(), 0);
        registry.initialize(&[2, 7, 11], 7).unwrap();

        assert_eq!(registry.cpu_count(), 3);
        assert_eq!(registry.online_count(), 1);
        assert_eq!(registry.index_for_apic_id(7), Some(1));
        assert_eq!(registry.state(1), Some(CpuState::Online));
        assert_eq!(registry.begin_startup(2), Ok(11));
        assert_eq!(registry.state(2), Some(CpuState::Starting));
        assert_eq!(
            registry.mark_online(2, 12),
            Err(CpuRegistryError::WrongProcessor)
        );
        assert_eq!(registry.mark_online(2, 11), Ok(()));
        assert_eq!(registry.online_count(), 2);
        assert_eq!(
            registry.begin_startup(2),
            Err(CpuRegistryError::InvalidTransition)
        );
        assert_eq!(
            registry.initialize(&[7], 7),
            Err(CpuRegistryError::AlreadyInitialized)
        );
    }

    #[test]
    fn rejects_ambiguous_or_incomplete_processor_inventories() {
        let registry = CpuRegistry::new();
        assert_eq!(
            registry.initialize(&[1, 1], 1),
            Err(CpuRegistryError::DuplicateApicId)
        );
        assert_eq!(
            registry.initialize(&[1, 2], 3),
            Err(CpuRegistryError::MissingBootstrapProcessor)
        );
        assert_eq!(
            registry.initialize(&[], 0),
            Err(CpuRegistryError::EmptyInventory)
        );
        let too_many = [0; MAX_CPUS + 1];
        assert_eq!(
            registry.initialize(&too_many, 0),
            Err(CpuRegistryError::TooManyCpus)
        );
        assert_eq!(registry.cpu_count(), 0);
    }

    #[test]
    fn failed_startup_is_terminal_and_invalid_indices_are_rejected() {
        let registry = CpuRegistry::new();
        registry.initialize(&[4, 9], 4).unwrap();
        assert_eq!(registry.begin_startup(1), Ok(9));
        assert_eq!(registry.mark_failed(1), Ok(()));
        assert_eq!(registry.state(1), Some(CpuState::Failed));
        assert_eq!(
            registry.mark_online(1, 9),
            Err(CpuRegistryError::InvalidTransition)
        );
        assert_eq!(registry.state(2), None);
        assert_eq!(
            registry.begin_startup(2),
            Err(CpuRegistryError::InvalidIndex)
        );
    }
}
