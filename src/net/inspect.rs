//! Bounded thread pool for expensive body inspection, so a burst of large POSTs cannot occupy
//! the async workers that serve every other request.
//!
//! The pool has its own threads (not tokio's blocking pool, which also resolves DNS and writes
//! files), and on Linux they run at a lower CPU priority (`nice` +5): when large bodies keep every
//! core busy, the async workers still get a core as soon as a small request arrives, instead of
//! waiting for an inspection thread's time slice to end. Only +5: `detect.cpu_budget_ms` is
//! wall-clock, and +10 starved inspections past it while a flood kept the async workers busy.
//!
//! Fairness: each client (IPv6 per /64) may hold at most `per_client` jobs (running or queued),
//! so one address cannot fill the shared queue and push everyone else into `inspect_overload`.
//! The slots stay held until the job really finishes on its thread, even when the client
//! disconnects first: dropping the request does not free capacity that is still being used.

use dashmap::DashMap;
use serde::Serialize;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, mpsc};

/// Niceness of the inspection threads (Linux): above the async workers' 0.
#[cfg(target_os = "linux")]
const INSPECT_NICE: i32 = 5;

type Job = Box<dyn FnOnce() + Send>;

pub struct InspectPool {
    /// Jobs for the worker threads; dropping the pool closes it and the threads exit.
    tx: mpsc::Sender<Job>,
    workers: usize,
    queue: usize,
    per_client: usize,
    counts: Arc<Counts>,
}

#[derive(Default)]
struct Counts {
    /// Jobs running or waiting for a worker.
    pending: AtomicUsize,
    /// The same, per client key. An entry exists only while its count is > 0, so the map holds
    /// at most `workers + queue` entries.
    per_client: DashMap<IpAddr, usize>,
    offloaded: AtomicU64,
    overloaded: AtomicU64,
    refused_client: AtomicU64,
}

/// Why `InspectPool::run` did not return a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The pool and its queue are full.
    Pool,
    /// This client already holds `per_client` jobs.
    Client,
    /// The job panicked (or the pool is gone).
    Failed,
}

#[derive(Serialize)]
pub struct InspectStats {
    pub workers: usize,
    pub queue_limit: usize,
    pub per_client_limit: usize,
    pub pending: usize,
    pub clients: usize,
    pub offloaded: u64,
    pub overloaded: u64,
    pub refused_client: u64,
}

/// One admitted job: releases its global and per-client slots on drop.
struct Slot {
    counts: Arc<Counts>,
    key: Option<IpAddr>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(k) = self.key {
            self.counts.per_client.remove_if_mut(&k, |_, n| {
                *n = n.saturating_sub(1);
                *n == 0
            });
        }
        self.counts.pending.fetch_sub(1, Relaxed);
    }
}

impl InspectPool {
    /// `workers` 0 = one per CPU. `queue` = jobs allowed to wait beyond the running ones.
    /// `per_client` = jobs one client may hold (running + queued); 0 = no per-client cap.
    pub fn new(workers: usize, queue: usize, per_client: usize) -> Self {
        let workers = if workers == 0 {
            std::thread::available_parallelism().map_or(4, |n| n.get())
        } else {
            workers
        };
        let (tx, rx) = mpsc::channel::<Job>();
        let rx = Arc::new(Mutex::new(rx));
        for i in 0..workers {
            let rx = rx.clone();
            std::thread::Builder::new()
                .name(format!("denali-inspect-{i}"))
                .spawn(move || worker(&rx))
                .expect("spawn inspection thread");
        }
        Self {
            tx,
            workers,
            queue,
            per_client,
            counts: Arc::default(),
        }
    }

    fn admit(&self, client: IpAddr) -> Result<Slot, Refused> {
        let c = &self.counts;
        let before = c.pending.fetch_add(1, Relaxed);
        let mut slot = Slot {
            counts: c.clone(),
            key: None,
        };
        if before >= self.workers + self.queue {
            c.overloaded.fetch_add(1, Relaxed);
            return Err(Refused::Pool);
        }
        if self.per_client > 0 {
            let k = super::conn::client_key(client);
            let mut n = c.per_client.entry(k).or_insert(0);
            if *n >= self.per_client {
                drop(n);
                c.refused_client.fetch_add(1, Relaxed);
                return Err(Refused::Client);
            }
            *n += 1;
            slot.key = Some(k);
        }
        Ok(slot)
    }

    /// Runs `f` for `client` on the pool. `Err` = refused (the caller applies
    /// `inspect_overload` for `Pool`/`Failed`, and refuses the request for `Client`).
    pub async fn run<F, R>(&self, client: IpAddr, f: F) -> Result<R, Refused>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let slot = self.admit(client)?;
        let (done, result) = tokio::sync::oneshot::channel();
        // The slot moves into the job: it stays held even if this future is dropped (client
        // gone) until the work is really over, so the counts reflect the threads actually busy.
        let job: Job = Box::new(move || {
            let r = f();
            drop(slot);
            let _ = done.send(r);
        });
        if self.tx.send(job).is_err() {
            return Err(Refused::Failed);
        }
        self.counts.offloaded.fetch_add(1, Relaxed);
        // A panicking job drops its sender: the receiver sees an error.
        result.await.map_err(|_| Refused::Failed)
    }

    pub fn stats(&self) -> InspectStats {
        let c = &self.counts;
        InspectStats {
            workers: self.workers,
            queue_limit: self.queue,
            per_client_limit: self.per_client,
            pending: c.pending.load(Relaxed),
            clients: c.per_client.len(),
            offloaded: c.offloaded.load(Relaxed),
            overloaded: c.overloaded.load(Relaxed),
            refused_client: c.refused_client.load(Relaxed),
        }
    }
}

/// One inspection thread: lower its priority, then run jobs until the pool is dropped. A
/// panicking job is contained (its slot and result sender are dropped while unwinding).
fn worker(rx: &Mutex<mpsc::Receiver<Job>>) {
    #[cfg(target_os = "linux")]
    // SAFETY: setpriority(2) only changes the scheduling priority of the calling thread (on Linux
    // `who = 0` is the calling task); it reads and writes no memory of ours.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, INSPECT_NICE);
    }
    loop {
        let job = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
        let Ok(job) = job else { return };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    const B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));

    /// Start `n` jobs for `ip` that block until `rx` yields (or 5 s pass).
    fn blockers(
        pool: &Arc<InspectPool>,
        ip: IpAddr,
        n: usize,
        rx: &Arc<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>,
    ) -> Vec<tokio::task::JoinHandle<Result<i32, Refused>>> {
        (0..n)
            .map(|_| {
                let p = pool.clone();
                let rx = rx.clone();
                tokio::spawn(async move {
                    p.run(ip, move || {
                        let _ = rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
                        1
                    })
                    .await
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn overload_when_queue_full() {
        let pool = Arc::new(InspectPool::new(1, 1, 0));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(std::sync::Mutex::new(rx));
        let jobs = blockers(&pool, A, 2, &rx);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(pool.stats().pending, 2);
        // One running + one queued: the third is refused immediately.
        assert_eq!(pool.run(B, || 3).await, Err(Refused::Pool));
        assert_eq!(pool.stats().overloaded, 1);
        tx.send(()).unwrap();
        tx.send(()).unwrap();
        for j in jobs {
            assert_eq!(j.await.unwrap(), Ok(1));
        }
        assert_eq!(pool.stats().pending, 0);
        assert_eq!(pool.run(B, || 4).await, Ok(4));
    }

    #[tokio::test]
    async fn one_client_cannot_fill_the_queue() {
        // 2 workers + 8 queue slots, at most 3 per client.
        let pool = Arc::new(InspectPool::new(2, 8, 3));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(std::sync::Mutex::new(rx));
        let flood = blockers(&pool, A, 3, &rx);
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The flooding address is refused beyond its share...
        for _ in 0..50 {
            assert_eq!(pool.run(A, || 0).await, Err(Refused::Client));
        }
        // ... also from another address inside the same IPv6 /64.
        let v6a: IpAddr = "2001:db8::1".parse().unwrap();
        let v6b: IpAddr = "2001:db8::2".parse().unwrap();
        let v6 = blockers(&pool, v6a, 3, &rx);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(pool.run(v6b, || 0).await, Err(Refused::Client));
        let s = pool.stats();
        assert_eq!((s.pending, s.clients, s.refused_client), (6, 2, 51));
        assert_eq!(s.overloaded, 0);
        // Another client still gets a queue slot and is served once a worker frees up.
        let other = {
            let p = pool.clone();
            tokio::spawn(async move { p.run(B, || 7).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        for _ in 0..6 {
            tx.send(()).unwrap();
        }
        assert_eq!(other.await.unwrap(), Ok(7));
        for j in flood.into_iter().chain(v6) {
            assert_eq!(j.await.unwrap(), Ok(1));
        }
        let s = pool.stats();
        assert_eq!((s.pending, s.clients), (0, 0));
        assert_eq!(pool.run(A, || 2).await, Ok(2));
    }

    #[tokio::test]
    async fn panicking_job_is_contained() {
        let pool = InspectPool::new(1, 1, 1);
        let r: Result<i32, Refused> = pool.run(A, || panic!("boom")).await;
        assert_eq!(r, Err(Refused::Failed));
        // The slot is released while the worker unwinds, possibly just after the result.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let s = pool.stats();
        assert_eq!((s.pending, s.clients), (0, 0));
        // The worker thread survived.
        assert_eq!(pool.run(A, || 9).await, Ok(9));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn workers_run_at_lower_priority() {
        let pool = InspectPool::new(1, 1, 0);
        let nice = pool
            .run(A, || {
                let stat = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
                // Field 19 (nice), counted after the parenthesised command name.
                let rest = &stat[stat.rfind(')').unwrap() + 2..];
                rest.split(' ').nth(16).unwrap().parse::<i32>().unwrap()
            })
            .await
            .unwrap();
        assert_eq!(nice, INSPECT_NICE);
    }

    #[tokio::test]
    async fn slot_held_until_job_finishes_after_client_leaves() {
        let pool = Arc::new(InspectPool::new(1, 4, 1));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(std::sync::Mutex::new(rx));
        let job = blockers(&pool, A, 1, &rx).pop().unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The client disconnects: its request future is dropped, the job keeps running...
        job.abort();
        let _ = job.await;
        // ... and still counts against that client and the pool.
        assert_eq!(pool.run(A, || 0).await, Err(Refused::Client));
        assert_eq!(pool.stats().pending, 1);
        tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(pool.stats().pending, 0);
        assert_eq!(pool.run(A, || 5).await, Ok(5));
    }
}
