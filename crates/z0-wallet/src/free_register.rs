//! Free registration of a short address (docs/short-addresses.md): proof of work instead of a
//! payment, for a wallet that holds no coins yet. The work runs here, on one thread; the node
//! only checks it.

use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{json, Value};
use z0_ledger::freereg::{search, FreeRegParams, FreeRegistration};
use z0_ledger::BlockId;
use z0_relation::{ChainId, Digest64};

use crate::{NodeRpc, WalletError};

/// What the node offers for free registration (`getfreeregistration`), when the next block
/// takes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeRegInfo {
    pub params: FreeRegParams,
    /// The block the work is bound to (a few blocks below the node's tip).
    pub anchor_height: u64,
    pub anchor_id: Digest64,
}

/// The most memory per evaluation taken from a node, KiB.
const MAX_MEMORY_KIB: u32 = 64 * 1024;
/// The most expected evaluations taken from a node.
const MAX_EXPECTED_TRIES: u64 = 1_000_000;
/// The work ends without a result after this many times the expected evaluations (by chance
/// about once in five hundred million registrations).
const TRIES_MARGIN: u64 = 20;

/// The free registration rule that ships with the wallet for a network whose name fixes its
/// rules (main and test); `None` on dev networks.
fn shipped_rule(chain_id: &ChainId) -> Option<FreeRegParams> {
    let end = chain_id.iter().position(|b| *b == 0).unwrap_or(chain_id.len());
    let name = std::str::from_utf8(&chain_id[..end]).ok()?;
    crate::ChainTiming::for_network(name).map(|_| z0_node::profile::rules::FREE_REGISTRATION.params())
}

/// The rule to work by: the shipped one where there is one, else the node's within bounds.
fn checked_rule(chain_id: &ChainId, node: FreeRegParams) -> Result<FreeRegParams, WalletError> {
    if let Some(rule) = shipped_rule(chain_id) {
        if (node.memory_kib, node.target) != (rule.memory_kib, rule.target) {
            return Err(WalletError::Refused("the node's free registration work is not this network's".into()));
        }
        return Ok(rule);
    }
    if node.memory_kib > MAX_MEMORY_KIB || node.target == 0 || node.expected_tries() > MAX_EXPECTED_TRIES {
        return Err(WalletError::Refused(format!("the node asks for too much free registration work ({} KiB, about {} tries)", node.memory_kib, node.expected_tries())));
    }
    Ok(node)
}

/// The id of the block at `height` in the header chain this wallet checked itself (`headers`,
/// the scan state's), when it follows one and holds that height.
fn checked_block(rpc: &mut dyn NodeRpc, headers: &[String], height: u64) -> Option<BlockId> {
    if headers.is_empty() {
        return None;
    }
    let rules = rpc.verified()?.rules.clone();
    crate::headers::HeaderChain::restore(rules, headers)?.id_at(height)
}

/// The node's free registration rule; `None` when the next block takes none.
pub fn free_registration_info(rpc: &mut dyn NodeRpc) -> Result<Option<FreeRegInfo>, WalletError> {
    let v = rpc.call("getfreeregistration", json!({}))?;
    if v.get("active_next").and_then(Value::as_bool) != Some(true) {
        return Ok(None);
    }
    let bad = || WalletError::Format("getfreeregistration: bad answer".into());
    let num = |k: &str| v.get(k).and_then(Value::as_u64).ok_or_else(bad);
    let target = v.get("target").and_then(Value::as_str).and_then(|t| t.parse::<u64>().ok()).ok_or_else(bad)?;
    let memory_kib = u32::try_from(num("memory_kib")?).map_err(|_| bad())?;
    let anchor_id = v.get("anchor_id").and_then(Value::as_str).and_then(|h| hex::decode(h).ok()).and_then(|b| Digest64::try_from(b).ok()).ok_or_else(bad)?;
    Ok(Some(FreeRegInfo { params: FreeRegParams { activation_height: num("activation_height")?, memory_kib, target }, anchor_height: num("anchor_height")?, anchor_id }))
}

/// Register `capability` (a version 3 address of `chain_id`) with proof of work and submit it.
/// `Ok(None)`: nothing to do (registered already, or the network takes no free registration
/// now) or cancelled. `Ok(Some(id))`: submitted; it is in the registry once a block takes it.
/// `tried` gets the evaluations so far and the expected count.
pub fn free_register(chain_id: &ChainId, capability: &[u8], rpc: &mut dyn NodeRpc, cancel: &AtomicBool, tried: &mut dyn FnMut(u64, u64)) -> Result<Option<String>, WalletError> {
    free_register_checked(chain_id, capability, &[], rpc, cancel, tried)
}

/// As [`free_register`]; in light mode the block the work is bound to must be the one in the
/// wallet's checked `headers` ([`crate::scan::ScanState::headers`]) where they hold its height.
pub fn free_register_checked(
    chain_id: &ChainId,
    capability: &[u8],
    headers: &[String],
    rpc: &mut dyn NodeRpc,
    cancel: &AtomicBool,
    tried: &mut dyn FnMut(u64, u64),
) -> Result<Option<String>, WalletError> {
    let handle = z0_relation::registry_handle(chain_id, capability);
    let v = rpc.call("resolveaddress", json!({ "handle": hex::encode(handle) }))?;
    if v.get("found").and_then(Value::as_bool) == Some(true) {
        return Ok(None);
    }
    let Some(info) = free_registration_info(rpc)? else {
        return Ok(None);
    };
    let rule = checked_rule(chain_id, info.params)?;
    if checked_block(rpc, headers, info.anchor_height).is_some_and(|id| id != info.anchor_id) {
        return Err(WalletError::Refused(format!("the node's block at height {} is not the one this wallet checked", info.anchor_height)));
    }
    let mut start = [0u8; 8];
    getrandom::fill(&mut start).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
    let expected = rule.expected_tries();
    let limit = expected.saturating_mul(TRIES_MARGIN);
    let stop = AtomicBool::new(cancel.load(Ordering::Relaxed));
    let mut count = 0;
    let found = search(&rule, chain_id, &info.anchor_id, capability, u64::from_le_bytes(start), &stop, &mut |n| {
        count = n;
        tried(n, expected);
        stop.store(n >= limit || cancel.load(Ordering::Relaxed), Ordering::Relaxed);
    })
    .map_err(WalletError::Format)?;
    let Some(nonce) = found else {
        if count >= limit && !cancel.load(Ordering::Relaxed) {
            return Err(WalletError::Format(format!("no registration found in {count} tries; try again")));
        }
        return Ok(None);
    };
    let reg = FreeRegistration { anchor_height: info.anchor_height, nonce, capability: capability.to_vec() };
    let r = rpc.call("submitfreeregistration", json!({ "registration_hex": hex::encode(reg.to_bytes()) }))?;
    let id = r.get("id").and_then(Value::as_str).ok_or_else(|| WalletError::Format("submitfreeregistration: bad answer".into()))?;
    Ok(Some(id.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_id_for_network;

    struct Fake {
        memory_kib: u64,
        target: u64,
        submitted: usize,
    }

    impl NodeRpc for Fake {
        fn call(&mut self, method: &str, _: Value) -> Result<Value, WalletError> {
            Ok(match method {
                "resolveaddress" => json!({"found": false}),
                "getfreeregistration" => json!({
                    "active_next": true, "activation_height": 2, "memory_kib": self.memory_kib, "target": self.target.to_string(),
                    "anchor_height": 7, "anchor_id": "55".repeat(64),
                }),
                "submitfreeregistration" => {
                    self.submitted += 1;
                    json!({"id": "ab"})
                }
                m => return Err(WalletError::Node(format!("fake node: {m}"))),
            })
        }
    }

    #[test]
    fn main_and_test_work_by_the_shipped_rule_and_others_within_bounds() {
        let node = |memory_kib, target| FreeRegParams { activation_height: 2, memory_kib, target };
        let shipped = z0_node::profile::rules::FREE_REGISTRATION.params();
        assert_eq!((shipped.memory_kib, shipped.expected_tries()), (16 * 1024, 3_000));
        for network in ["z0-main", "z0-test"] {
            let id = chain_id_for_network(network);
            assert_eq!(checked_rule(&id, node(shipped.memory_kib, shipped.target)).unwrap(), shipped);
            for wrong in [node(shipped.memory_kib * 2, shipped.target), node(shipped.memory_kib, 1), node(8, u64::MAX / 4)] {
                assert!(matches!(checked_rule(&id, wrong), Err(WalletError::Refused(_))), "{network} {wrong:?}");
            }
        }
        let dev = chain_id_for_network("z0-dev");
        assert_eq!(checked_rule(&dev, node(8, u64::MAX / 4)).unwrap(), node(8, u64::MAX / 4));
        assert!(checked_rule(&dev, node(MAX_MEMORY_KIB, u64::MAX / 3_000)).is_ok());
        for wrong in [node(MAX_MEMORY_KIB + 1, u64::MAX / 4), node(8, 0), node(8, 1)] {
            assert!(matches!(checked_rule(&dev, wrong), Err(WalletError::Refused(_))), "{wrong:?}");
        }
    }

    #[test]
    fn the_work_ends_with_a_result_or_a_cancel() {
        let dev = chain_id_for_network("z0-dev");
        let mut node = Fake { memory_kib: 8, target: u64::MAX / 4, submitted: 0 };
        let cancel = AtomicBool::new(false);
        assert_eq!(free_register(&dev, b"capability", &mut node, &cancel, &mut |_, _| {}).unwrap().as_deref(), Some("ab"));
        // Cancelled after the third try, and before the first.
        node.target = u64::MAX / MAX_EXPECTED_TRIES;
        let mut tries = 0;
        let r = free_register(&dev, b"capability", &mut node, &cancel, &mut |n, _| {
            tries = n;
            cancel.store(n == 3, Ordering::Relaxed);
        });
        assert_eq!((r.unwrap(), tries), (None, 3));
        cancel.store(true, Ordering::Relaxed);
        assert_eq!(free_register(&dev, b"capability", &mut node, &cancel, &mut |_, _| panic!("no work")).unwrap(), None);
        node.memory_kib = u64::from(MAX_MEMORY_KIB) + 1;
        assert!(free_register(&dev, b"capability", &mut node, &AtomicBool::new(false), &mut |_, _| panic!("no work")).is_err());
        assert_eq!(node.submitted, 1);
    }
}
