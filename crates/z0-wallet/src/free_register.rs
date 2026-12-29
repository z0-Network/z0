//! Free registration of a short address (docs/short-addresses.md): proof of work instead of a
//! payment, for a wallet that holds no coins yet. The work runs here, on one thread; the node
//! only checks it.

use std::sync::atomic::AtomicBool;

use serde_json::{json, Value};
use z0_ledger::freereg::{search, FreeRegParams, FreeRegistration};
use z0_relation::{ChainId, Digest64};

use crate::{NodeRpc, WalletError};

/// What the node offers for free registration (`getfreeregistration`), when the next block
/// takes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeRegInfo {
    pub params: FreeRegParams,
    /// The block the work is bound to, a few blocks below the node's tip.
    pub anchor_height: u64,
    pub anchor_id: Digest64,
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
    let handle = z0_relation::registry_handle(chain_id, capability);
    let v = rpc.call("resolveaddress", json!({ "handle": hex::encode(handle) }))?;
    if v.get("found").and_then(Value::as_bool) == Some(true) {
        return Ok(None);
    }
    let Some(info) = free_registration_info(rpc)? else {
        return Ok(None);
    };
    let mut start = [0u8; 8];
    getrandom::fill(&mut start).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
    let expected = info.params.expected_tries();
    let found = search(&info.params, chain_id, &info.anchor_id, capability, u64::from_le_bytes(start), cancel, &mut |n| tried(n, expected)).map_err(WalletError::Format)?;
    let Some(nonce) = found else {
        return Ok(None);
    };
    let reg = FreeRegistration { anchor_height: info.anchor_height, nonce, capability: capability.to_vec() };
    let r = rpc.call("submitfreeregistration", json!({ "registration_hex": hex::encode(reg.to_bytes()) }))?;
    let id = r.get("id").and_then(Value::as_str).ok_or_else(|| WalletError::Format("submitfreeregistration: bad answer".into()))?;
    Ok(Some(id.to_string()))
}
