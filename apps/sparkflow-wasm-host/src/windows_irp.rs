//! Cross-platform bounded Windows overlapped IRP completion reaper state
//! machine and 0ms non-blocking cancel decision logic (`P1-2`, `P1-3`).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Win32 `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x0008_0000`) — enforces exclusive
/// creation of the initial named pipe instance so pre-created squatter pipes
/// fail closed with `ERROR_ACCESS_DENIED`.
pub const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;

/// Non-blocking cancel poll timeout (0ms — zero synchronous caller stall).
pub const OVERLAPPED_CANCEL_WAIT_MS: u32 = 0;

/// Hard upper bound on concurrently reserved overlapped IRP slots / pending
/// cancelled IRPs tracked by the background completion reaper.
pub const MAX_PENDING_CANCELLED_IRPS: usize = 64;

/// Fail-closed error returned when all [`MAX_PENDING_CANCELLED_IRPS`] slots in
/// an [`IrpReaperPool`] are occupied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrpReaperFull;

/// Cross-platform bounded atomic slot pool backing the Windows overlapped IRP
/// completion reaper (`P1-3`).
#[derive(Debug)]
pub struct IrpReaperPool {
    max_slots: usize,
    in_flight: AtomicUsize,
    reclaimed_total: AtomicU64,
    rejected_total: AtomicU64,
}

impl IrpReaperPool {
    /// Creates a bounded slot pool with capacity `max_slots`.
    pub const fn new(max_slots: usize) -> Self {
        Self {
            max_slots,
            in_flight: AtomicUsize::new(0),
            reclaimed_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
        }
    }

    /// Atomically reserves one IRP slot, failing closed with [`IrpReaperFull`]
    /// if `in_flight >= max_slots`.
    pub fn try_reserve(&self) -> Result<IrpSlotReservation<'_>, IrpReaperFull> {
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= self.max_slots {
                self.rejected_total.fetch_add(1, Ordering::Relaxed);
                return Err(IrpReaperFull);
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(IrpSlotReservation {
                        pool: self,
                        counted_as_reaped: false,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    pub fn max_slots(&self) -> usize {
        self.max_slots
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    pub fn available_slots(&self) -> usize {
        self.max_slots.saturating_sub(self.in_flight())
    }

    pub fn reclaimed_total(&self) -> u64 {
        self.reclaimed_total.load(Ordering::Relaxed)
    }

    pub fn rejected_total(&self) -> u64 {
        self.rejected_total.load(Ordering::Relaxed)
    }

    fn release_slot(&self, counted_as_reaped: bool) {
        if counted_as_reaped {
            self.reclaimed_total.fetch_add(1, Ordering::Relaxed);
        }
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII lease representing one reserved slot in [`IrpReaperPool`].
#[derive(Debug)]
pub struct IrpSlotReservation<'a> {
    pool: &'a IrpReaperPool,
    counted_as_reaped: bool,
}

impl IrpSlotReservation<'_> {
    /// Marks this reservation as asynchronously reclaimed by the background IRP
    /// reaper and releases its slot immediately.
    pub fn mark_reaped(mut self) {
        self.counted_as_reaped = true;
        drop(self);
    }
}

impl Drop for IrpSlotReservation<'_> {
    fn drop(&mut self) {
        self.pool.release_slot(self.counted_as_reaped);
    }
}

#[cfg(any(windows, test))]
pub(crate) mod win_helpers {
    use super::FILE_FLAG_FIRST_PIPE_INSTANCE;
    #[cfg(test)]
    use super::OVERLAPPED_CANCEL_WAIT_MS;
    use std::time::Duration;

    pub(crate) const WIN32_INFINITE: u32 = 0xFFFF_FFFF;
    pub(crate) const WAIT_OBJECT_0_CODE: u32 = 0x0000_0000;
    #[cfg(test)]
    pub(crate) const WAIT_TIMEOUT_CODE: u32 = 0x0000_0102;
    pub(crate) const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    pub(crate) const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    pub(crate) const ERROR_OPERATION_ABORTED: u32 = 995;
    pub(crate) const ERROR_IO_INCOMPLETE: u32 = 996;
    pub(crate) const ERROR_IO_PENDING: u32 = 997;

    pub(crate) const fn pipe_open_mode(first_instance: bool) -> u32 {
        let base = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            base | FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            base
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum CancelDrainResult {
        Completed,
        Aborted,
        StillPending,
        Failed(u32),
    }

    pub(crate) const fn classify_cancel_result(ok: i32, last_error: u32) -> CancelDrainResult {
        if ok != 0 {
            CancelDrainResult::Completed
        } else if last_error == ERROR_IO_INCOMPLETE || last_error == ERROR_IO_PENDING {
            CancelDrainResult::StillPending
        } else if last_error == ERROR_OPERATION_ABORTED {
            CancelDrainResult::Aborted
        } else {
            CancelDrainResult::Failed(last_error)
        }
    }

    /// Pure 0ms non-blocking cancel decision: only inspects `overlapped_probe`
    /// when `WaitForSingleObject(event, 0)` immediately returned `WAIT_OBJECT_0`;
    /// otherwise hands the IRP off to the bounded background reaper with 0ms stall.
    pub(crate) const fn decide_nonblocking_cancel(
        wait_status: u32,
        overlapped_probe: Option<(i32, u32)>,
    ) -> CancelDrainResult {
        if wait_status != WAIT_OBJECT_0_CODE {
            return CancelDrainResult::StillPending;
        }
        match overlapped_probe {
            Some((ok, last_error)) => classify_cancel_result(ok, last_error),
            None => CancelDrainResult::StillPending,
        }
    }

    pub(crate) fn duration_to_win32_ms(timeout: Option<Duration>) -> u32 {
        match timeout {
            None => WIN32_INFINITE,
            Some(d) if d.as_millis() == 0 && !d.is_zero() => 1,
            Some(d) => u32::try_from(d.as_millis())
                .unwrap_or(WIN32_INFINITE - 1)
                .min(WIN32_INFINITE - 1),
        }
    }

    #[cfg(test)]
    pub(crate) const fn cancel_wait_is_nonblocking() -> bool {
        OVERLAPPED_CANCEL_WAIT_MS == 0 && OVERLAPPED_CANCEL_WAIT_MS != WIN32_INFINITE
    }
}

#[cfg(test)]
mod tests {
    use super::win_helpers::*;
    use super::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, IrpReaperFull, IrpReaperPool, MAX_PENDING_CANCELLED_IRPS,
        OVERLAPPED_CANCEL_WAIT_MS,
    };
    use std::time::Duration;

    #[test]
    fn windows_pipe_cancel_is_nonblocking_0ms_and_first_instance_flag_is_set() {
        assert_eq!(OVERLAPPED_CANCEL_WAIT_MS, 0);
        assert!(cancel_wait_is_nonblocking());
        assert_eq!(MAX_PENDING_CANCELLED_IRPS, 64);

        assert_eq!(FILE_FLAG_FIRST_PIPE_INSTANCE, 0x0008_0000);
        let initial_flags = pipe_open_mode(true);
        let subsequent_flags = pipe_open_mode(false);
        assert_ne!(initial_flags & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
        assert_eq!(subsequent_flags & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
        assert_eq!(
            initial_flags & (PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        );
        assert_eq!(
            subsequent_flags & (PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        );

        assert_eq!(
            decide_nonblocking_cancel(WAIT_TIMEOUT_CODE, None),
            CancelDrainResult::StillPending
        );
        assert_eq!(
            decide_nonblocking_cancel(WAIT_OBJECT_0_CODE, None),
            CancelDrainResult::StillPending
        );
        for (ok, err, expected) in [
            (1, 0, CancelDrainResult::Completed),
            (0, ERROR_IO_INCOMPLETE, CancelDrainResult::StillPending),
            (0, ERROR_IO_PENDING, CancelDrainResult::StillPending),
            (0, ERROR_OPERATION_ABORTED, CancelDrainResult::Aborted),
            (0, 5, CancelDrainResult::Failed(5)),
        ] {
            assert_eq!(
                decide_nonblocking_cancel(WAIT_OBJECT_0_CODE, Some((ok, err))),
                expected
            );
        }

        for (input, expected) in [
            (None, WIN32_INFINITE),
            (Some(Duration::ZERO), 0),
            (Some(Duration::from_nanos(100)), 1),
            (Some(Duration::from_millis(60)), 60),
            (Some(Duration::from_secs(u64::MAX)), WIN32_INFINITE - 1),
        ] {
            assert_eq!(duration_to_win32_ms(input), expected);
        }
    }

    #[test]
    fn wasm_host_irp_reaper_pool_enforces_bounded_slots_reclamation_and_fail_closed_cap() {
        let pool = IrpReaperPool::new(3);
        assert_eq!(pool.max_slots(), 3);
        assert_eq!(pool.available_slots(), 3);

        let a = pool.try_reserve().expect("slot 1");
        let b = pool.try_reserve().expect("slot 2");
        let c = pool.try_reserve().expect("slot 3");
        assert_eq!(pool.in_flight(), 3);
        assert_eq!(pool.available_slots(), 0);
        assert_eq!(pool.try_reserve().unwrap_err(), IrpReaperFull);
        assert_eq!(pool.rejected_total(), 1);

        drop(a);
        assert_eq!(pool.in_flight(), 2);
        assert_eq!(pool.reclaimed_total(), 0);

        b.mark_reaped();
        assert_eq!(pool.in_flight(), 1);
        assert_eq!(pool.reclaimed_total(), 1);

        let d = pool.try_reserve().expect("slot after reap");
        c.mark_reaped();
        d.mark_reaped();
        assert_eq!(pool.in_flight(), 0);
        assert_eq!(pool.reclaimed_total(), 3);

        let prod = IrpReaperPool::new(MAX_PENDING_CANCELLED_IRPS);
        let held = (0..MAX_PENDING_CANCELLED_IRPS)
            .map(|_| prod.try_reserve().expect("slot within 64"))
            .collect::<Vec<_>>();
        assert_eq!(prod.try_reserve().unwrap_err(), IrpReaperFull);
        for lease in held {
            lease.mark_reaped();
        }
        assert_eq!(prod.in_flight(), 0);
        assert_eq!(prod.reclaimed_total(), 64);
    }
}
