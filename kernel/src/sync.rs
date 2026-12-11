//! Small no_std synchronization primitives for kernel-owned state.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use core::arch::asm;
use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    marker::PhantomData,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, Ordering},
};

/// A basic SMP-safe spin mutex. Callers must not acquire it from an interrupt
/// or NMI that can preempt a holder on the same CPU.
pub struct SpinMutex<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockAcquireError {
    InterruptsDisabledWhileContended,
}

unsafe impl<T: Send> Send for SpinMutex<T> {}
unsafe impl<T: Send> Sync for SpinMutex<T> {}

impl<T> SpinMutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> SpinGuard<'_, T> {
        self.lock_with_interrupt_restore(false)
    }

    /// Disable local maskable interrupts while acquiring and holding the lock,
    /// restoring the previous interrupt state when the guard is dropped.
    ///
    /// This prevents a local interrupt handler from preempting a lock holder
    /// and spinning forever on the same CPU. It does not make the lock safe in
    /// NMI, machine-check, or synchronous exception handlers.
    pub fn lock_irqsave(&self) -> SpinGuard<'_, T> {
        let restore_interrupts = disable_local_interrupts();
        self.lock_with_interrupt_restore(restore_interrupts)
    }

    /// Acquire while leaving interrupts enabled during contention, then mask
    /// local interrupts only after the lock is won. If the caller entered with
    /// interrupts already disabled and another CPU owns the lock, return
    /// instead of spinning where an IPI handler could be blocked.
    pub fn lock_irqsave_after_acquire(&self) -> Result<SpinGuard<'_, T>, LockAcquireError> {
        if !local_interrupts_enabled() {
            return self
                .locked
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .map(|_| SpinGuard {
                    mutex: self,
                    restore_interrupts: false,
                    _not_send: PhantomData,
                })
                .map_err(|_| LockAcquireError::InterruptsDisabledWhileContended);
        }

        loop {
            while self.locked.load(Ordering::Relaxed) {
                spin_loop();
            }
            let restore_interrupts = disable_local_interrupts();
            if self
                .locked
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(SpinGuard {
                    mutex: self,
                    restore_interrupts,
                    _not_send: PhantomData,
                });
            }
            restore_local_interrupts(restore_interrupts);
        }
    }

    fn lock_with_interrupt_restore(&self, restore_interrupts: bool) -> SpinGuard<'_, T> {
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return SpinGuard {
                    mutex: self,
                    restore_interrupts,
                    _not_send: PhantomData,
                };
            }
            while self.locked.load(Ordering::Relaxed) {
                spin_loop();
            }
        }
    }

    pub fn try_lock(&self) -> Option<SpinGuard<'_, T>> {
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| SpinGuard {
                mutex: self,
                restore_interrupts: false,
                _not_send: PhantomData,
            })
    }

    /// Try to acquire the lock with local maskable interrupts disabled.
    /// If the lock is busy, the original interrupt state is restored.
    pub fn try_lock_irqsave(&self) -> Option<SpinGuard<'_, T>> {
        let restore_interrupts = disable_local_interrupts();
        match self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_) => Some(SpinGuard {
                mutex: self,
                restore_interrupts,
                _not_send: PhantomData,
            }),
            Err(_) => {
                restore_local_interrupts(restore_interrupts);
                None
            }
        }
    }
}

pub struct SpinGuard<'a, T> {
    mutex: &'a SpinMutex<T>,
    restore_interrupts: bool,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: this guard exclusively owns the lock until Drop releases it.
        unsafe { &*self.mutex.value.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: this guard exclusively owns the lock until Drop releases it.
        unsafe { &mut *self.mutex.value.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.mutex.locked.store(false, Ordering::Release);
        restore_local_interrupts(self.restore_interrupts);
    }
}

#[inline]
fn disable_local_interrupts() -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let flags: u64;
        // SAFETY: the kernel runs at ring 0. Reading RFLAGS and clearing IF is
        // valid on x86_64; the stack is balanced by pushfq/pop.
        unsafe {
            asm!("pushfq", "pop {}", "cli", out(reg) flags);
        }
        flags & (1 << 9) != 0
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        false
    }
}

#[inline]
fn local_interrupts_enabled() -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let flags: u64;
        // SAFETY: reading RFLAGS is valid at ring 0 and does not modify state.
        unsafe { asm!("pushfq", "pop {}", out(reg) flags) };
        flags & (1 << 9) != 0
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        true
    }
}

#[inline]
fn restore_local_interrupts(restore: bool) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    if restore {
        // SAFETY: IF was set before entering the guard, and the protected data
        // lock is released before interrupts are re-enabled.
        unsafe { asm!("sti", options(nomem, nostack)) };
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = restore;
}

#[cfg(test)]
mod tests {
    use super::SpinMutex;
    use std::{sync::Arc, thread, vec::Vec};

    #[test]
    fn serializes_updates_from_multiple_threads() {
        let counter = Arc::new(SpinMutex::new(0usize));
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let counter = Arc::clone(&counter);
                thread::spawn(move || {
                    for _ in 0..5000 {
                        *counter.lock() += 1;
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(*counter.lock(), 20_000);
    }

    #[test]
    fn irqsave_guard_releases_and_try_lock_reports_contention() {
        let mutex = SpinMutex::new(7usize);
        {
            let mut guard = mutex.lock_irqsave();
            *guard += 1;
            assert!(mutex.try_lock().is_none());
        }
        let guard = mutex.try_lock_irqsave().unwrap();
        assert_eq!(*guard, 8);
        assert!(mutex.try_lock_irqsave().is_none());
        drop(guard);
    }

    #[test]
    fn after_acquire_irqsave_lock_can_be_used_without_contenders() {
        let lock = SpinMutex::new(7usize);
        let mut guard = lock.lock_irqsave_after_acquire().unwrap();
        *guard += 1;
        drop(guard);
        assert_eq!(*lock.lock(), 8);
    }
}
