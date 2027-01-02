//! Bounded compile-time-`Send` dispatch mailbox, lock-free real-time health counters,
//! and off-thread [`RetirementQueue`] for real-time callback safety.
//!
//! Deliberately omits any blocking-queued send primitive to eliminate cross-thread
//! deadlock hazards.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

/// Delivery policy for a [`DispatchMailbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeliveryMode {
    Inline,
    Queued,
}

/// Error returned when a bounded mailbox or retirement queue is at capacity.
///
/// Returns the rejected message by value so the caller can drop or handle it off the
/// real-time path without hidden allocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxFull<M>(pub M);

impl<M: fmt::Debug> fmt::Display for MailboxFull<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded dispatch mailbox is full")
    }
}

impl<M: fmt::Debug> std::error::Error for MailboxFull<M> {}

/// Bounded, compile-time-`Send` message queue inspired by `Qt::QueuedConnection`
/// without any blocking-queued deadlock primitive.
#[derive(Debug)]
pub struct DispatchMailbox<M: Send> {
    capacity: usize,
    mode: DeliveryMode,
    queue: VecDeque<M>,
}

impl<M: Send> DispatchMailbox<M> {
    /// Creates a bounded mailbox pre-allocated for `capacity` messages.
    #[must_use]
    pub fn new(capacity: usize, mode: DeliveryMode) -> Self {
        Self {
            capacity,
            mode,
            queue: VecDeque::with_capacity(capacity),
        }
    }

    /// Maximum number of queued messages accepted before returning [`MailboxFull`].
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Configured [`DeliveryMode`].
    #[must_use]
    pub const fn mode(&self) -> DeliveryMode {
        self.mode
    }

    /// Current number of queued messages.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Returns `true` iff no messages are currently queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Enqueues `msg` iff `self.len() < self.capacity`.
    pub fn send(&mut self, msg: M) -> Result<(), MailboxFull<M>> {
        if self.queue.len() >= self.capacity {
            return Err(MailboxFull(msg));
        }
        self.queue.push_back(msg);
        Ok(())
    }

    /// Dispatches `msg` inline when configured for [`DeliveryMode::Inline`] and the queue
    /// is empty; otherwise enqueues it with bounded backpressure.
    pub fn dispatch_or_queue<F>(&mut self, msg: M, inline_handler: F) -> Result<(), MailboxFull<M>>
    where
        F: FnOnce(M),
    {
        if self.mode == DeliveryMode::Inline && self.queue.is_empty() {
            inline_handler(msg);
            return Ok(());
        }
        self.send(msg)
    }

    /// Pops the oldest queued message, if any.
    pub fn try_pop(&mut self) -> Option<M> {
        self.queue.pop_front()
    }

    /// Drains all queued messages in FIFO order into `out` and returns the count drained.
    pub fn drain_into(&mut self, out: &mut Vec<M>) -> usize {
        let count = self.queue.len();
        out.extend(self.queue.drain(..));
        count
    }
}

/// Point-in-time snapshot of [`RtHealthCounters`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RtHealthSnapshot {
    pub callbacks: u64,
    pub xruns: u64,
    pub dropped_messages: u64,
    pub worst_load_permille: u64,
}

/// Lock-free real-time health telemetry counters safe to update from audio/render callbacks.
#[derive(Debug, Default)]
pub struct RtHealthCounters {
    callbacks: AtomicU64,
    xruns: AtomicU64,
    dropped_messages: AtomicU64,
    worst_load_permille: AtomicU64,
}

impl RtHealthCounters {
    /// Creates zero-initialized lock-free RT health counters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            callbacks: AtomicU64::new(0),
            xruns: AtomicU64::new(0),
            dropped_messages: AtomicU64::new(0),
            worst_load_permille: AtomicU64::new(0),
        }
    }

    /// Records a completed RT callback with its load in permille (`0..=1000+`).
    pub fn record_callback(&self, load_permille: u64) {
        self.callbacks.fetch_add(1, Ordering::Relaxed);
        self.worst_load_permille
            .fetch_max(load_permille, Ordering::Relaxed);
    }

    /// Records a buffer underrun/overrun (xrun).
    pub fn record_xrun(&self) {
        self.xruns.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a dropped message due to bounded backpressure.
    pub fn record_drop(&self) {
        self.dropped_messages.fetch_add(1, Ordering::Relaxed);
    }

    /// Captures a relaxed point-in-time snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> RtHealthSnapshot {
        RtHealthSnapshot {
            callbacks: self.callbacks.load(Ordering::Relaxed),
            xruns: self.xruns.load(Ordering::Relaxed),
            dropped_messages: self.dropped_messages.load(Ordering::Relaxed),
            worst_load_permille: self.worst_load_permille.load(Ordering::Relaxed),
        }
    }
}

/// Bounded queue that parks heavy objects for deferred destruction on the UI/control thread,
/// preventing allocator/destructor stalls inside real-time callbacks.
#[derive(Debug)]
pub struct RetirementQueue<T: Send> {
    capacity: usize,
    parked: VecDeque<T>,
}

impl<T: Send> RetirementQueue<T> {
    /// Creates a bounded retirement queue pre-allocated for `capacity` items.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            parked: VecDeque::with_capacity(capacity),
        }
    }

    /// Maximum number of parked objects.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Current number of parked objects awaiting off-thread drop.
    #[must_use]
    pub fn len(&self) -> usize {
        self.parked.len()
    }

    /// Returns `true` iff no objects are parked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parked.is_empty()
    }

    /// Parks `item` for later off-thread drop; returns `Err(MailboxFull(item))` if full.
    pub fn retire(&mut self, item: T) -> Result<(), MailboxFull<T>> {
        if self.parked.len() >= self.capacity {
            return Err(MailboxFull(item));
        }
        self.parked.push_back(item);
        Ok(())
    }

    /// Drops all parked objects on the control/UI thread and returns the number dropped.
    pub fn drain_and_drop(&mut self) -> usize {
        let count = self.parked.len();
        self.parked.clear();
        count
    }
}
