//! Bounded blocking pool for expensive body inspection, so a burst of large POSTs cannot
//! occupy the async workers that serve every other request.

use serde::Serialize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use tokio::sync::Semaphore;

pub struct InspectPool {
    sem: Arc<Semaphore>,
    workers: usize,
    queue: usize,
    /// Jobs running or waiting for a worker.
    pending: AtomicUsize,
    offloaded: AtomicU64,
    overloaded: AtomicU64,
}

#[derive(Serialize)]
pub struct InspectStats {
    pub workers: usize,
    pub queue_limit: usize,
    pub pending: usize,
    pub offloaded: u64,
    pub overloaded: u64,
}

struct Pending<'a>(&'a AtomicUsize);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl InspectPool {
    /// `workers` 0 = one per CPU. `queue` = jobs allowed to wait beyond the running ones.
    pub fn new(workers: usize, queue: usize) -> Self {
        let workers = if workers == 0 {
            std::thread::available_parallelism().map_or(4, |n| n.get())
        } else {
            workers
        };
        Self {
            sem: Arc::new(Semaphore::new(workers)),
            workers,
            queue,
            pending: AtomicUsize::new(0),
            offloaded: AtomicU64::new(0),
            overloaded: AtomicU64::new(0),
        }
    }

    /// Runs `f` on the blocking pool. `None` = the pool and its queue are full (overload) or
    /// the job panicked; the caller applies `inspect_overload`.
    pub async fn run<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let before = self.pending.fetch_add(1, Relaxed);
        let _pending = Pending(&self.pending);
        if before >= self.workers + self.queue {
            self.overloaded.fetch_add(1, Relaxed);
            return None;
        }
        let permit = self.sem.clone().acquire_owned().await.ok()?;
        self.offloaded.fetch_add(1, Relaxed);
        // The permit moves into the job: it stays held even if this future is dropped
        // (client gone), so the semaphore always reflects the threads actually busy.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .ok()
    }

    pub fn stats(&self) -> InspectStats {
        InspectStats {
            workers: self.workers,
            queue_limit: self.queue,
            pending: self.pending.load(Relaxed),
            offloaded: self.offloaded.load(Relaxed),
            overloaded: self.overloaded.load(Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn overload_when_queue_full() {
        let pool = Arc::new(InspectPool::new(1, 1));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(std::sync::Mutex::new(rx));
        let mut jobs = Vec::new();
        for _ in 0..2 {
            let p = pool.clone();
            let rx = rx.clone();
            jobs.push(tokio::spawn(async move {
                p.run(move || {
                    let _ = rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
                    1
                })
                .await
            }));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(pool.stats().pending, 2);
        // One running + one queued: the third is refused immediately.
        assert_eq!(pool.run(|| 3).await, None);
        assert_eq!(pool.stats().overloaded, 1);
        tx.send(()).unwrap();
        tx.send(()).unwrap();
        for j in jobs {
            assert_eq!(j.await.unwrap(), Some(1));
        }
        assert_eq!(pool.stats().pending, 0);
        assert_eq!(pool.run(|| 4).await, Some(4));
    }
}
