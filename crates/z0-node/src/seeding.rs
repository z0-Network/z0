//! Seeds introduce nodes to each other; they are not meant to stay their hub. Most nodes sit
//! behind a router and take no inbound peers, so without this every one of them would keep a
//! seed for good.
//!
//! A node knows it is a seed when its P2P identity is one of the pinned seed identities (the
//! network's list, `--seed` and `z0d.json` seeds). Every [`ROTATE_TICK`] it lets go of one
//! inbound peer that has stayed [`LINGER`] and is in step with the chain; such a peer had all
//! that time to find others, and it dials a seed again only while it has fewer than two other
//! peers. One that comes back within [`CAME_BACK`] evidently has no other peers: its address
//! is left alone for [`LONELY`]. A peer far behind (still syncing) and a peer whose address is
//! unknown always stay.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::public_rpc::ClientKey;

pub const LINGER: Duration = Duration::from_secs(30 * 60);
pub const ROTATE_TICK: Duration = Duration::from_secs(30);
pub const CAME_BACK: Duration = Duration::from_secs(5 * 60);
pub const LONELY: Duration = Duration::from_secs(6 * 3600);

/// An inbound peer as the rotation sees it.
pub struct Held {
    pub id: u64,
    pub key: Option<ClientKey>,
    pub since: Instant,
    /// Whether it is within reach of this node's tip, not syncing.
    pub in_step: bool,
}

/// Which addresses were let go and which have no other peers.
#[derive(Default)]
pub struct Rotation {
    rotated: HashMap<ClientKey, Instant>,
    lonely: HashMap<ClientKey, Instant>,
}

impl Rotation {
    /// The inbound peer to let go now, the longest held first; `None` while none may go.
    pub fn pick(&mut self, peers: &[Held], now: Instant, linger: Duration) -> Option<u64> {
        for p in peers {
            let Some(k) = p.key else { continue };
            if self.rotated.get(&k).is_some_and(|at| p.since > *at && p.since.duration_since(*at) < CAME_BACK) {
                self.lonely.insert(k, now);
                self.rotated.remove(&k);
            }
        }
        self.lonely.retain(|_, at| now.duration_since(*at) < LONELY);
        self.rotated.retain(|_, at| now.duration_since(*at) < CAME_BACK);
        let pick = peers
            .iter()
            .filter(|p| p.in_step && now.duration_since(p.since) >= linger && p.key.is_some_and(|k| !self.lonely.contains_key(&k)))
            .min_by_key(|p| (p.since, p.id))?;
        self.rotated.insert(pick.key?, now);
        Some(pick.id)
    }

    /// Addresses left alone because they came back.
    pub fn lonely(&self) -> usize {
        self.lonely.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(id: u64, ip: &str, since: Instant, in_step: bool) -> Held {
        Held { id, key: Some(ClientKey::of(ip.parse().unwrap())), since, in_step }
    }

    #[test]
    fn a_seed_lets_go_of_the_longest_held_peer_that_is_in_step() {
        let t0 = Instant::now();
        let now = t0 + Duration::from_secs(3 * 3600);
        let mut r = Rotation::default();
        let peers = [
            held(1, "198.51.100.1", t0, false),
            held(2, "198.51.100.2", t0 + Duration::from_secs(60), true),
            held(3, "198.51.100.3", t0 + Duration::from_secs(120), true),
            held(4, "198.51.100.4", now - Duration::from_secs(60), true),
            Held { id: 5, key: None, since: t0, in_step: true },
        ];
        assert_eq!(r.pick(&peers, now, LINGER), Some(2), "a syncing peer and one without an address stay");
        assert_eq!(r.pick(&peers[2..], now + ROTATE_TICK, LINGER), Some(3));
        assert_eq!(r.pick(&peers[3..], now + 2 * ROTATE_TICK, LINGER), None, "a peer that just came stays");
    }

    #[test]
    fn a_peer_that_comes_back_at_once_is_left_alone() {
        let t0 = Instant::now();
        let now = t0 + LINGER;
        let mut r = Rotation::default();
        assert_eq!(r.pick(&[held(1, "198.51.100.1", t0, true)], now, LINGER), Some(1));
        // Back after 20 s: it has nobody else.
        let back = held(2, "198.51.100.1", now + Duration::from_secs(20), true);
        let later = now + Duration::from_secs(20) + LINGER;
        assert_eq!(r.pick(std::slice::from_ref(&back), later, LINGER), None);
        assert_eq!(r.lonely(), 1);
        assert_eq!(r.pick(std::slice::from_ref(&back), later + LONELY, LINGER), Some(2), "for a while");
        // One that comes back much later is let go again in its turn.
        let mut r = Rotation::default();
        assert_eq!(r.pick(&[held(1, "198.51.100.9", t0, true)], now, LINGER), Some(1));
        let late = held(3, "198.51.100.9", now + CAME_BACK + Duration::from_secs(1), true);
        assert_eq!(r.pick(std::slice::from_ref(&late), now + CAME_BACK + LINGER + Duration::from_secs(1), LINGER), Some(3));
    }
}
