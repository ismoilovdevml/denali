//! Hybrid logical clock. Every replicated write carries one; the larger stamp wins (last writer wins).
//! Order: wall-clock milliseconds, then the logical counter, then the node name as a tie-break, so
//! two writes never compare equal unless they are the same write.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hlc {
    pub wall: u64,
    pub logical: u32,
    pub node: String,
}

impl Hlc {
    pub fn new(wall: u64, logical: u32, node: &str) -> Self {
        Self {
            wall,
            logical,
            node: node.to_string(),
        }
    }
}

/// The clock of one node.
pub struct Clock {
    node: String,
    last: Mutex<(u64, u32)>,
}

impl Clock {
    pub fn new(node: &str) -> Self {
        Self {
            node: node.to_string(),
            last: Mutex::new((0, 0)),
        }
    }

    /// A stamp for a local write: strictly greater than every stamp issued or observed so far.
    pub fn tick(&self, physical_ms: u64) -> Hlc {
        let mut l = self.last.lock();
        if physical_ms > l.0 {
            *l = (physical_ms, 0);
        } else {
            l.1 = l.1.saturating_add(1);
        }
        Hlc::new(l.0, l.1, &self.node)
    }

    /// Advance past a stamp received from a peer. The caller rejects stamps too far in the future
    /// before calling this, so one bad clock cannot drag the cluster forward.
    pub fn observe(&self, remote: &Hlc) {
        let mut l = self.last.lock();
        if (remote.wall, remote.logical) > *l {
            *l = (remote.wall, remote.logical);
        }
    }

    pub fn node(&self) -> &str {
        &self.node
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_even_when_the_wall_clock_goes_back() {
        let c = Clock::new("a");
        let t1 = c.tick(1000);
        let t2 = c.tick(1000);
        let t3 = c.tick(900);
        assert!(t1 < t2 && t2 < t3);
        assert_eq!(t3.wall, 1000);
        c.observe(&Hlc::new(5000, 7, "b"));
        let t4 = c.tick(1001);
        assert!(t4 > Hlc::new(5000, 7, "b"));
        assert_eq!((t4.wall, t4.logical), (5000, 8));
    }

    #[test]
    fn node_breaks_ties() {
        assert!(Hlc::new(1, 0, "b") > Hlc::new(1, 0, "a"));
        assert!(Hlc::new(1, 1, "a") > Hlc::new(1, 0, "z"));
        assert!(Hlc::new(2, 0, "a") > Hlc::new(1, 9, "z"));
    }
}
