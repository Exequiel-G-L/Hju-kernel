//! Atomic CPU inventory and startup state shared by the bootstrap processor
//! and future application-processor startup code.
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::{
    paging,
    sync::{LockAcquireError, SpinGuard, SpinMutex},
};

pub const MAX_CPUS: usize = 256;
/// Reserved Local APIC vector for synchronous page-translation shootdowns.
pub const TLB_SHOOTDOWN_VECTOR: u8 = 0xf0;
const TLB_ACK_WORDS: usize = MAX_CPUS / u64::BITS as usize;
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
    MissingShootdownGuard,
    OnlineSnapshotTooSmall,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OnlineCpu {
    pub index: usize,
    pub apic_id: u32,
}

/// Single-target handoff between the BSP trampoline and the AP Rust entry.
/// The BSP serializes launches and waits for each slot to become online before
/// reusing the mailbox. All fields are native-width atomics for alignment and
/// publication ordering; the assembly trampoline reads the three u64 words.
#[repr(C, align(8))]
pub struct ApStartupMailbox {
    cpu_index: AtomicU64,
    apic_id: AtomicU64,
    stack_top: AtomicU64,
}

const _: () = assert!(core::mem::offset_of!(ApStartupMailbox, cpu_index) == 0);
const _: () = assert!(core::mem::offset_of!(ApStartupMailbox, apic_id) == 8);
const _: () = assert!(core::mem::offset_of!(ApStartupMailbox, stack_top) == 16);

impl ApStartupMailbox {
    pub const fn new() -> Self {
        Self {
            cpu_index: AtomicU64::new(u64::MAX),
            apic_id: AtomicU64::new(u64::MAX),
            stack_top: AtomicU64::new(0),
        }
    }

    /// Publish one AP's validated registry identity and private entry stack.
    pub fn publish(&self, index: usize, apic_id: u32, stack_top: u64) {
        self.cpu_index.store(u64::MAX, Ordering::Relaxed);
        self.apic_id.store(u64::from(apic_id), Ordering::Relaxed);
        self.stack_top.store(stack_top, Ordering::Relaxed);
        self.cpu_index.store(index as u64, Ordering::Release);
    }

    pub fn matches(&self, index: usize, apic_id: u32) -> bool {
        self.cpu_index.load(Ordering::Acquire) == index as u64
            && self.apic_id.load(Ordering::Relaxed) == u64::from(apic_id)
    }

    pub fn stack_top(&self) -> u64 {
        self.stack_top.load(Ordering::Acquire)
    }
}

impl Default for ApStartupMailbox {
    fn default() -> Self {
        Self::new()
    }
}

pub static AP_STARTUP_MAILBOX: ApStartupMailbox = ApStartupMailbox::new();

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

    /// Mark an AP online only after it reports the MADT APIC ID, installs its
    /// per-CPU interrupt state, and synchronizes its active root with all
    /// kernel page-table changes made before this transition.
    ///
    /// # Safety
    /// The caller must be the AP identified by `observed_apic_id`, hold the
    /// global shootdown guard through this transition, and have loaded the
    /// shared kernel root with a complete local TLB flush before publication.
    pub unsafe fn mark_online(
        &self,
        guard: &TlbShootdownGuard<'_>,
        index: usize,
        observed_apic_id: u32,
    ) -> Result<(), CpuRegistryError> {
        if !guard.protects_global_registry() {
            return Err(CpuRegistryError::MissingShootdownGuard);
        }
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

    /// Mark startup failed only while holding the global shootdown gate and
    /// after the failed AP has been stopped so it cannot use the shared root.
    ///
    /// # Safety
    /// The caller must have stopped or reset the processor so it cannot resume
    /// using the shared kernel page tables after it is removed from snapshots.
    pub unsafe fn mark_failed(
        &self,
        guard: &TlbShootdownGuard<'_>,
        index: usize,
    ) -> Result<(), CpuRegistryError> {
        if !guard.protects_global_registry() {
            return Err(CpuRegistryError::MissingShootdownGuard);
        }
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

    /// Take a bounded snapshot of CPUs that are online at each slot's acquire
    /// load. Newly online CPUs must flush or synchronize their address-space
    /// state before their transition, so excluding a concurrent transition is
    /// safe for a shootdown already in flight.
    pub fn online_snapshot(&self, output: &mut [OnlineCpu]) -> Result<usize, CpuRegistryError> {
        let mut written = 0;
        for index in 0..self.cpu_count() {
            if self.state(index) == Some(CpuState::Online) {
                if written == output.len() {
                    return Err(CpuRegistryError::OnlineSnapshotTooSmall);
                }
                output[written] = OnlineCpu {
                    index,
                    apic_id: self.slots[index].apic_id.load(Ordering::Relaxed),
                };
                written += 1;
            }
        }
        Ok(written)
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

/// One page-table invalidation that must be applied to every online CPU using
/// the shared kernel root before the caller can reuse an unmapped frame.
pub struct TlbShootdown {
    mailboxes: [TlbMailbox; MAX_CPUS],
    pending_acknowledgements: [AtomicU64; TLB_ACK_WORDS],
    next_generation: AtomicU64,
    poisoned: AtomicBool,
    serialize: SpinMutex<()>,
    spin_limit: usize,
}

/// Serializes a page-table operation with TLB invalidation. Acquire this before
/// taking any page-table lock; contenders keep local interrupts enabled so
/// they can service a remote shootdown while waiting.
pub struct TlbShootdownGuard<'a> {
    owner: &'a TlbShootdown,
    _guard: SpinGuard<'a, ()>,
}

impl TlbShootdownGuard<'_> {
    fn protects_global_registry(&self) -> bool {
        core::ptr::eq(self.owner, &TLB_SHOOTDOWN)
    }
}

struct TlbMailbox {
    address: AtomicU64,
    requested_generation: AtomicU64,
    acknowledged_generation: AtomicU64,
}

impl TlbMailbox {
    const fn new() -> Self {
        Self {
            address: AtomicU64::new(0),
            requested_generation: AtomicU64::new(0),
            acknowledged_generation: AtomicU64::new(0),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlbShootdownError {
    InvalidAddress,
    InvalidCpuIndex,
    SelfTarget,
    DuplicateTarget,
    MailboxBusy,
    GenerationExhausted,
    TransportFailed,
    AcknowledgementTimeout,
    Poisoned,
    InterruptsDisabledWhileContended,
    InvalidGuard,
}

pub const TLB_SHOOTDOWN_MAX_SPINS: usize = 10_000_000;

impl TlbShootdown {
    pub const fn new() -> Self {
        Self {
            mailboxes: [const { TlbMailbox::new() }; MAX_CPUS],
            pending_acknowledgements: [const { AtomicU64::new(0) }; TLB_ACK_WORDS],
            next_generation: AtomicU64::new(0),
            poisoned: AtomicBool::new(false),
            serialize: SpinMutex::new(()),
            spin_limit: TLB_SHOOTDOWN_MAX_SPINS,
        }
    }

    pub fn lock_mutation(&self) -> Result<TlbShootdownGuard<'_>, TlbShootdownError> {
        let guard = self.serialize.lock_irqsave_after_acquire().map_err(
            |LockAcquireError::InterruptsDisabledWhileContended| {
                TlbShootdownError::InterruptsDisabledWhileContended
            },
        )?;
        Ok(TlbShootdownGuard {
            owner: self,
            _guard: guard,
        })
    }

    #[cfg(test)]
    const fn with_spin_limit(spin_limit: usize) -> Self {
        Self {
            mailboxes: [const { TlbMailbox::new() }; MAX_CPUS],
            pending_acknowledgements: [const { AtomicU64::new(0) }; TLB_ACK_WORDS],
            next_generation: AtomicU64::new(0),
            poisoned: AtomicBool::new(false),
            serialize: SpinMutex::new(()),
            spin_limit,
        }
    }

    /// Invalidate one address on this CPU and every listed online target.
    /// `send_ipi` must deliver the dedicated TLB vector to the given APIC ID;
    /// the target's handler calls `handle_ipi` to invalidate and acknowledge.
    ///
    /// On any error, the caller must not reuse a frame whose mapping was
    /// removed. If delivery or acknowledgement fails after publication, the
    /// coordinator is permanently poisoned because a target may retain a stale
    /// translation.
    pub fn invalidate_page<F, L>(
        &self,
        self_index: usize,
        targets: &[OnlineCpu],
        address: u64,
        send_ipi: F,
        invalidate_local: L,
    ) -> Result<(), TlbShootdownError>
    where
        F: FnMut(u32) -> bool,
        L: FnOnce(u64),
    {
        let guard = self.lock_mutation()?;
        self.invalidate_page_locked(
            &guard,
            self_index,
            targets,
            address,
            send_ipi,
            invalidate_local,
        )
    }

    /// Complete a shootdown while holding a guard acquired before every lock
    /// that protects the page-table change being invalidated.
    pub fn invalidate_page_locked<F, L>(
        &self,
        guard: &TlbShootdownGuard<'_>,
        self_index: usize,
        targets: &[OnlineCpu],
        address: u64,
        mut send_ipi: F,
        invalidate_local: L,
    ) -> Result<(), TlbShootdownError>
    where
        F: FnMut(u32) -> bool,
        L: FnOnce(u64),
    {
        if !core::ptr::eq(self, guard.owner) {
            return Err(TlbShootdownError::InvalidGuard);
        }
        if self.poisoned.load(Ordering::Acquire) {
            return Err(TlbShootdownError::Poisoned);
        }
        if self_index >= MAX_CPUS {
            return Err(TlbShootdownError::InvalidCpuIndex);
        }
        if !paging::is_canonical_48(address) {
            return Err(TlbShootdownError::InvalidAddress);
        }

        for (position, target) in targets.iter().enumerate() {
            if target.index >= MAX_CPUS {
                return Err(TlbShootdownError::InvalidCpuIndex);
            }
            if target.index == self_index {
                return Err(TlbShootdownError::SelfTarget);
            }
            if targets[..position].iter().any(|previous| {
                previous.index == target.index || previous.apic_id == target.apic_id
            }) {
                return Err(TlbShootdownError::DuplicateTarget);
            }
            let mailbox = &self.mailboxes[target.index];
            if mailbox.requested_generation.load(Ordering::Acquire)
                != mailbox.acknowledged_generation.load(Ordering::Acquire)
            {
                return Err(TlbShootdownError::MailboxBusy);
            }
        }

        let previous = self
            .next_generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map_err(|_| TlbShootdownError::GenerationExhausted)?;
        let generation = previous + 1;

        let mut pending = [0u64; TLB_ACK_WORDS];
        for target in targets {
            pending[target.index / u64::BITS as usize] |=
                1u64 << (target.index % u64::BITS as usize);
        }
        for (word, mask) in self.pending_acknowledgements.iter().zip(pending) {
            word.store(mask, Ordering::Relaxed);
        }

        for target in targets {
            let mailbox = &self.mailboxes[target.index];
            mailbox.address.store(address, Ordering::Relaxed);
            mailbox
                .requested_generation
                .store(generation, Ordering::Release);
        }

        invalidate_local(address);

        for target in targets {
            if !send_ipi(target.apic_id) {
                self.poisoned.store(true, Ordering::Release);
                return Err(TlbShootdownError::TransportFailed);
            }
        }

        if targets.is_empty() {
            return Ok(());
        }

        for _ in 0..self.spin_limit {
            if self
                .pending_acknowledgements
                .iter()
                .all(|word| word.load(Ordering::Acquire) == 0)
            {
                return Ok(());
            }
            core::hint::spin_loop();
        }

        self.poisoned.store(true, Ordering::Release);
        Err(TlbShootdownError::AcknowledgementTimeout)
    }

    /// Handle one TLB IPI on the indexed CPU. Returns `false` for a duplicate
    /// or stale interrupt that has no pending request.
    pub fn handle_ipi<F>(
        &self,
        cpu_index: usize,
        mut invalidate_local: F,
    ) -> Result<bool, TlbShootdownError>
    where
        F: FnMut(u64),
    {
        let mailbox = self
            .mailboxes
            .get(cpu_index)
            .ok_or(TlbShootdownError::InvalidCpuIndex)?;
        let generation = mailbox.requested_generation.load(Ordering::Acquire);
        let acknowledged = mailbox.acknowledged_generation.load(Ordering::Relaxed);
        if generation == acknowledged {
            return Ok(false);
        }
        let address = mailbox.address.load(Ordering::Relaxed);
        if !paging::is_canonical_48(address) {
            self.poisoned.store(true, Ordering::Release);
            return Err(TlbShootdownError::InvalidAddress);
        }
        invalidate_local(address);
        mailbox
            .acknowledged_generation
            .store(generation, Ordering::Release);
        self.pending_acknowledgements[cpu_index / u64::BITS as usize].fetch_and(
            !(1u64 << (cpu_index % u64::BITS as usize)),
            Ordering::Release,
        );
        Ok(true)
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }
}

impl Default for TlbShootdown {
    fn default() -> Self {
        Self::new()
    }
}

pub static TLB_SHOOTDOWN: TlbShootdown = TlbShootdown::new();

#[cfg(test)]
mod tests {
    use super::{
        ApStartupMailbox, CpuRegistry, CpuRegistryError, CpuState, MAX_CPUS, OnlineCpu,
        TLB_SHOOTDOWN, TlbShootdown, TlbShootdownError,
    };

    #[test]
    fn ap_startup_mailbox_publishes_a_single_validated_target() {
        let mailbox = ApStartupMailbox::new();
        assert!(!mailbox.matches(3, 17));
        mailbox.publish(3, 17, 0xffff_8000_0000_4000);
        assert!(mailbox.matches(3, 17));
        assert!(!mailbox.matches(2, 17));
        assert!(!mailbox.matches(3, 18));
        assert_eq!(mailbox.stack_top(), 0xffff_8000_0000_4000);

        mailbox.publish(4, 19, 0xffff_8000_0000_8000);
        assert!(!mailbox.matches(3, 17));
        assert!(mailbox.matches(4, 19));
        assert_eq!(mailbox.stack_top(), 0xffff_8000_0000_8000);
    }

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
        let unrelated_coordinator = TlbShootdown::new();
        let unrelated_guard = unrelated_coordinator.lock_mutation().unwrap();
        assert_eq!(
            unsafe { registry.mark_online(&unrelated_guard, 2, 11) },
            Err(CpuRegistryError::MissingShootdownGuard)
        );
        drop(unrelated_guard);
        let guard = TLB_SHOOTDOWN.lock_mutation().unwrap();
        assert_eq!(
            unsafe { registry.mark_online(&guard, 2, 12) },
            Err(CpuRegistryError::WrongProcessor)
        );
        assert_eq!(unsafe { registry.mark_online(&guard, 2, 11) }, Ok(()));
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
        let guard = TLB_SHOOTDOWN.lock_mutation().unwrap();
        assert_eq!(unsafe { registry.mark_failed(&guard, 1) }, Ok(()));
        assert_eq!(registry.state(1), Some(CpuState::Failed));
        assert_eq!(
            unsafe { registry.mark_online(&guard, 1, 9) },
            Err(CpuRegistryError::InvalidTransition)
        );
        assert_eq!(registry.state(2), None);
        assert_eq!(
            registry.begin_startup(2),
            Err(CpuRegistryError::InvalidIndex)
        );
    }

    #[test]
    fn online_snapshot_contains_only_cpus_that_completed_startup() {
        let registry = CpuRegistry::new();
        registry.initialize(&[4, 9], 4).unwrap();
        let mut snapshot = [OnlineCpu {
            index: usize::MAX,
            apic_id: u32::MAX,
        }; 2];

        assert_eq!(registry.online_snapshot(&mut snapshot), Ok(1));
        assert_eq!(
            snapshot[0],
            OnlineCpu {
                index: 0,
                apic_id: 4
            }
        );
        assert_eq!(registry.begin_startup(1), Ok(9));
        assert_eq!(registry.online_snapshot(&mut snapshot), Ok(1));
        let guard = TLB_SHOOTDOWN.lock_mutation().unwrap();
        assert_eq!(unsafe { registry.mark_online(&guard, 1, 9) }, Ok(()));
        assert_eq!(registry.online_snapshot(&mut snapshot), Ok(2));
        assert_eq!(
            snapshot[1],
            OnlineCpu {
                index: 1,
                apic_id: 9
            }
        );
        assert_eq!(
            registry.online_snapshot(&mut snapshot[..1]),
            Err(CpuRegistryError::OnlineSnapshotTooSmall)
        );
    }

    #[test]
    fn tlb_shootdown_invalidates_local_and_remote_cpus_before_returning() {
        let shootdown = TlbShootdown::new();
        let targets = [
            OnlineCpu {
                index: 1,
                apic_id: 0x23,
            },
            OnlineCpu {
                index: 7,
                apic_id: 0x42,
            },
        ];
        let address = 0xffff_8000_1234_5000;
        let mut local_invalidations = std::vec::Vec::new();
        let mut remote_invalidations = std::vec::Vec::new();
        let mut sent_to = std::vec::Vec::new();

        let result = shootdown.invalidate_page(
            0,
            &targets,
            address,
            |apic_id| {
                sent_to.push(apic_id);
                let target = targets
                    .iter()
                    .find(|target| target.apic_id == apic_id)
                    .unwrap();
                shootdown
                    .handle_ipi(target.index, |invalidated| {
                        remote_invalidations.push((target.index, invalidated));
                    })
                    .unwrap()
            },
            |invalidated| local_invalidations.push(invalidated),
        );

        assert_eq!(result, Ok(()));
        assert_eq!(local_invalidations, [address]);
        assert_eq!(remote_invalidations, [(1, address), (7, address)]);
        assert_eq!(sent_to, [0x23, 0x42]);
        assert!(!shootdown.is_poisoned());
        assert_eq!(
            shootdown.handle_ipi(1, |_| panic!("duplicate IPI must not invalidate")),
            Ok(false)
        );
    }

    #[test]
    fn shootdown_rejects_bad_targets_and_poison_on_missing_acknowledgement() {
        let shootdown = TlbShootdown::new();
        let duplicate_targets = [
            OnlineCpu {
                index: 1,
                apic_id: 9,
            },
            OnlineCpu {
                index: 2,
                apic_id: 9,
            },
        ];
        assert_eq!(
            shootdown.invalidate_page(
                0,
                &duplicate_targets,
                0xffff_8000_1000_0000,
                |_| true,
                |_| {}
            ),
            Err(TlbShootdownError::DuplicateTarget)
        );

        let no_ack = TlbShootdown::with_spin_limit(0);
        let target = [OnlineCpu {
            index: 1,
            apic_id: 4,
        }];
        assert_eq!(
            no_ack.invalidate_page(0, &target, 0xffff_8000_1000_0000, |_| true, |_| {}),
            Err(TlbShootdownError::AcknowledgementTimeout)
        );
        assert!(no_ack.is_poisoned());
        assert_eq!(
            no_ack.invalidate_page(0, &[], 0xffff_8000_1000_0000, |_| true, |_| {}),
            Err(TlbShootdownError::Poisoned)
        );
    }

    #[test]
    fn shootdown_transport_failure_poison_prevents_unsafe_reuse() {
        let shootdown = TlbShootdown::new();
        let target = [OnlineCpu {
            index: 1,
            apic_id: 4,
        }];
        assert_eq!(
            shootdown.invalidate_page(0, &target, 0xffff_8000_1000_0000, |_| false, |_| {}),
            Err(TlbShootdownError::TransportFailed)
        );
        assert!(shootdown.is_poisoned());
    }
}
