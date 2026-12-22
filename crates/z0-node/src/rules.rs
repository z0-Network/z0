//! The consensus changes a node schedules after genesis, so peers can tell whether they follow
//! the same rules at the height the chain has reached. A node of a release that does not know
//! a fork follows the genesis rules past its height; its blocks are then invalid here, which
//! says nothing about its honesty, so such a peer is dropped rather than banned.

use sha3::{Digest, Sha3_256};

use crate::params::NetworkParams;

/// Most scheduled changes a node announces.
pub const MAX_CHANGES: usize = 64;

/// Scheduled changes: activation height and a digest of what changes, sorted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules(pub Vec<(u64, [u8; 32])>);

fn change(what: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"z0 rule change\0");
    for p in std::iter::once(what.as_bytes()).chain(parts.iter().copied()) {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

impl Rules {
    /// The changes `p` schedules: protocol activations, the aux lock, aggregation and payment
    /// suite forks (local key paths left out), and on a dev network the state commitments and
    /// weekly keys, which main and test start with suite 4.
    pub fn of(p: &NetworkParams) -> Self {
        let mut v = vec![];
        if let Ok(crate::profile::Profile::Dev) = crate::profile::Profile::of(p) {
            if let Ok(Some(h)) = p.state_commit_height() {
                v.push((h, change("state commitments", &[])));
            }
            if let Some(h) = p.finality_params().ok().flatten().and_then(|f| f.weekly_from) {
                v.push((h, change("weekly keys", &[])));
            }
        }
        for a in p.protocol_activations().iter().filter(|a| a.height > 0) {
            v.push((a.height, change("protocol", &[&a.version.to_be_bytes()])));
        }
        if let Ok(Some(l)) = p.aux_lock_pins() {
            v.push((l.height, change("aux lock", &[&[u8::from(l.free_parents)]])));
        }
        if let Ok(Some(a)) = p.aggregation_pins() {
            let leaves: Vec<u8> = a.leaves.iter().flat_map(|l| l.to_be_bytes()).collect();
            let root = a.root_suite.to_be_bytes();
            v.push((a.activation_height, change("aggregation", &[&root, a.kind.as_bytes(), &a.max_root_proof_bytes.to_be_bytes(), &leaves, a.manifest_sha3_512.as_bytes()])));
            if let Some(h) = a.sunset_height {
                v.push((h, change("aggregation sunset", &[&root])));
            }
        }
        for f in p.payment_forks().unwrap_or_default() {
            let s = &f.suite;
            let id = s.suite.to_be_bytes();
            v.push((s.activation_height, change("payment suite", &[&id, s.kind.as_bytes(), s.params_id.as_bytes(), s.manifest_sha3_512.as_bytes()])));
            if let Some(h) = s.sunset_height {
                v.push((h, change("payment suite sunset", &[&id])));
            }
            if let Some(h) = f.retirement_height {
                v.push((h, change("payment suite retired", &[&f.retires.to_be_bytes()])));
            }
        }
        v.sort();
        v.dedup();
        v.truncate(MAX_CHANGES);
        Self(v)
    }

    /// The rules in force at `height`.
    fn at(&self, height: u64) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"z0 rules\0");
        for (at, d) in self.0.iter().filter(|(at, _)| *at <= height) {
            h.update(at.to_be_bytes());
            h.update(d);
        }
        h.finalize().into()
    }

    /// The first height at which `self` and `other` differ (`None`: the same rules at every
    /// height either knows of).
    pub fn diverge(&self, other: &Rules) -> Option<u64> {
        let mut heights: Vec<u64> = self.0.iter().chain(&other.0).map(|(h, _)| *h).collect();
        heights.sort_unstable();
        heights.dedup();
        heights.into_iter().find(|h| self.at(*h) != other.at(*h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_differ_from_the_first_change_only_one_side_has() {
        let fork = Rules(vec![(100, [1; 32])]);
        let genesis = Rules::default();
        assert_eq!(fork.diverge(&genesis), Some(100));
        assert_eq!(genesis.diverge(&fork), Some(100));
        assert_eq!(fork.diverge(&fork.clone()), None);
        // A later release that adds a second fork agrees until that one.
        let later = Rules(vec![(100, [1; 32]), (500, [2; 32])]);
        assert_eq!(fork.diverge(&later), Some(500));
        // The same height with another change.
        assert_eq!(fork.diverge(&Rules(vec![(100, [3; 32])])), Some(100));
        assert_eq!(Rules::of(&crate::params::NetworkParams::dev(0)), Rules::default());
    }

    #[test]
    fn dev_networks_announce_their_state_commitments_and_weekly_keys() {
        let plain = crate::params::NetworkParams::dev(0);
        let mut committed = plain.clone();
        committed.state_commitments = Some(50);
        assert_eq!(Rules::of(&committed).diverge(&Rules::of(&plain)), Some(50));
        let mut weekly = plain.clone();
        weekly.finality = Some(crate::params::FinalityPins { weekly_from: Some(70), ..crate::params::FinalityPins::dev(10) });
        let mut later = weekly.clone();
        later.finality = Some(crate::params::FinalityPins { weekly_from: Some(140), ..crate::params::FinalityPins::dev(10) });
        assert_eq!(Rules::of(&weekly).diverge(&Rules::of(&later)), Some(70));
    }
}
