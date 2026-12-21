//! `getstallreport` and `z0d status`: why the tip is not moving. Facts per lane and per anchor
//! chain, and a plain reading of them. Nothing here changes what the node accepts.

use serde_json::{json, Value};
use z0_mining::parents::ProofFamily;

use crate::node::Node;

/// A lane is late when its last block is older than this many of its spacings.
pub const LATE_SPACINGS: u64 = 10;
/// A header feed is quiet when it admitted nothing for this many seconds.
pub const FEED_QUIET: u64 = 600;

/// A refusal the node remembers for the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub time: u64,
    pub reason: String,
}

/// What the header feed of one anchor chain last did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeedState {
    pub last_accepted: Option<u64>,
    pub last_refused: Option<Refused>,
    /// Height of the highest header the feed delivered: the parent chain's tip as its node
    /// last saw it.
    pub best_height: Option<u64>,
}

fn family_name(f: ProofFamily) -> &'static str {
    match f {
        ProofFamily::Sha256dAuxPow => "sha256d",
        ProofFamily::QuantusQpow => "qpow",
        ProofFamily::ScryptAuxPow => "scrypt",
    }
}

fn refused_json(r: Option<&Refused>, now: u64) -> Value {
    r.map_or(Value::Null, |r| json!({"time": r.time, "age": now.saturating_sub(r.time), "reason": r.reason}))
}

/// What to do about a refusal of the header feed.
fn feed_hint(reason: &str) -> &'static str {
    if reason.contains("UnknownPrev") {
        "a header is missing between the relayed tip and the feed; feed the headers from tip_height + 1 upward, oldest first"
    } else if reason.contains("AuxPow") || reason.contains("Encoding") || reason.contains("ChainId") {
        "the node cannot read a header its own chain accepts; keep the header bytes and report them, the lane stays down until a release reads it"
    } else if reason.contains("WrongBits") || reason.contains("MissingAncestor") {
        "the difficulty history behind the relayed tip does not match the feed; check that the parent node is on its main chain"
    } else {
        "check the parent node the feed reads from"
    }
}

/// The report at local time `now`. `peers` is (inbound, outbound), `None` without P2P.
pub fn report(n: &Node, peers: Option<(usize, usize)>, now: u64) -> Value {
    let chain = n.chain();
    let work = chain.work_params();
    let tip = chain.ledger().tip_id();
    let next = n.height() + 1;
    let tip_time = chain.tip_time();
    let registry = chain.tip_registry();
    let anchoring = registry.anchoring.as_deref();
    let mut reasons: Vec<String> = Vec::new();

    if let Some(c) = n.finality_conflict() {
        reasons.push(format!(
            "node: FINALITY CONFLICT at slot {} ({}): another branch has a quorum against this node's checkpoint; no block is followed until an operator acts (docs/deployment.md 5d)",
            c.slot, c.kind
        ));
    }
    if chain.ledger().is_stranded() {
        reasons.push("node: the ledger could not go back to its branch after a trial connection and every later block is refused; restart z0d".into());
    } else if n.is_poisoned() {
        reasons.push("node: a block could not be written to disk and every later block is refused; check the disk, then restart z0d".into());
    }
    match peers {
        Some((0, 0)) => reasons.push("node: no peers; blocks mined elsewhere do not arrive and blocks mined here do not leave".into()),
        Some((_, 0)) => reasons.push("node: no outbound peer; this node only hears from whoever dials it".into()),
        _ => {}
    }
    if tip_time > now + work.future_limit {
        reasons.push(format!("node: the tip is {} s ahead of this clock; check the clock (NTP)", tip_time - now));
    }

    let mut anchors = Vec::new();
    // Per family: (anchor chains that list it, of which usable now).
    let mut cover = vec![(0u32, 0u32); work.families.len()];
    for c in anchoring.map(|p| p.chains.as_slice()).unwrap_or(&[]) {
        let relayed = chain.relay_tip(&tip, c.id).filter(|(h, _)| *h != c.checkpoint.hash).map(|(_, node)| (node.height, node.time));
        let age = relayed.map(|(_, t)| now.saturating_sub(t));
        let implemented = c.unimplemented().is_none();
        let active = c.active_at(next);
        let pooled = n.pooled_relay_headers(c.id);
        let feed = n.feed_state(c.id);
        let fresh = age.is_some_and(|a| a <= c.max_tip_age);
        let usable = active && implemented && (fresh || pooled > 0);
        for f in &c.families {
            if let Some(i) = chain.family_index(*f) {
                cover[i].0 += u32::from(active && implemented);
                cover[i].1 += u32::from(usable);
            }
        }
        if active && implemented {
            let quiet = feed.last_accepted.map(|t| now.saturating_sub(t));
            match (relayed, age) {
                (None, _) if pooled == 0 => reasons.push(format!("{}: no header relayed yet and none waiting; start the header feed", c.ticker)),
                (Some(_), Some(a)) if a > c.max_tip_age && pooled == 0 => reasons.push(format!(
                    "{}: the relayed tip is {a} s old (limit {} s) and no header is waiting; blocks anchored to it are refused until the feed delivers",
                    c.ticker, c.max_tip_age
                )),
                _ => {}
            }
            if pooled == 0 && quiet.is_none_or(|q| q > FEED_QUIET) {
                reasons.push(match quiet {
                    Some(q) => format!("{}: the header feed admitted nothing for {q} s; check the pool's connection to its {} node", c.ticker, c.name),
                    None => format!("{}: the header feed admitted nothing since this node started", c.ticker),
                });
            }
            if let Some(r) = feed.last_refused.as_ref().filter(|r| feed.last_accepted.is_none_or(|t| t < r.time)) {
                reasons.push(format!("{}: the feed's last header was refused ({}); {}", c.ticker, r.reason, feed_hint(&r.reason)));
            }
        }
        anchors.push(json!({
            "id": c.id,
            "ticker": c.ticker,
            "families": c.families.iter().map(|f| family_name(*f)).collect::<Vec<_>>(),
            "active": active,
            "implemented": implemented,
            "tip_height": relayed.map(|(h, _)| h),
            "tip_time": relayed.map(|(_, t)| t),
            "tip_age": age,
            "lag_blocks": relayed.zip(feed.best_height).map(|((h, _), best)| best.saturating_sub(h)),
            "max_tip_age": c.max_tip_age,
            "fresh": fresh,
            "pooled_headers": pooled,
            "max_headers_per_block": c.max_headers_per_block,
            "feed_last_accepted": feed.last_accepted,
            "feed_last_refused": refused_json(feed.last_refused.as_ref(), now),
        }));
    }

    let spacing = chain.tip_family_spacing();
    let mut lanes = Vec::new();
    let mut moving = 0;
    for (i, (f, lane)) in work.families.iter().zip(chain.tip_lanes()).enumerate() {
        let name = family_name(f.family);
        let age = (lane.blocks > 0).then(|| now.saturating_sub(lane.last_time));
        let late = age.is_none_or(|a| a > LATE_SPACINGS * spacing[i]);
        moving += u32::from(!late);
        let earliest = chain.min_time(&tip, i).unwrap_or(0);
        let wait = earliest.saturating_sub(now);
        let exempt = f.family == ProofFamily::QuantusQpow && anchoring.is_some_and(|p| p.dev_qpow_unanchored);
        let needs_anchor = anchoring.is_some_and(|p| next >= p.required_from) && !exempt;
        let refused = n.block_refusal(i);
        if late {
            match age {
                Some(a) => reasons.push(format!("{name}: last block {a} s ago, expected about every {} s", spacing[i])),
                None => reasons.push(format!("{name}: no block yet")),
            }
            if wait > 0 {
                reasons.push(format!("{name}: the next block is not valid for another {wait} s (median time and lane spacing)"));
            }
            if needs_anchor && cover[i].1 == 0 {
                reasons.push(match cover[i].0 {
                    0 => format!("{name}: no active anchor chain lists this lane; no block of it can be valid"),
                    _ => format!("{name}: no anchor chain of this lane has a fresh relayed tip or waiting headers; see the anchor lines"),
                });
            }
            if let Some(r) = refused {
                reasons.push(format!("{name}: last refused block {} s ago: {}", now.saturating_sub(r.time), r.reason));
            }
        }
        lanes.push(json!({
            "family": name,
            "blocks": lane.blocks,
            "last_height": (lane.blocks > 0).then_some(lane.last_height),
            "last_time": (lane.blocks > 0).then_some(lane.last_time),
            "age": age,
            "spacing": spacing[i],
            "late": late,
            "earliest_next_time": earliest,
            "wait": wait,
            "next_target": lane.next_target.to_be_bytes().map(hex::encode),
            "work_bits": 256u32.saturating_sub(lane.next_target.bits()),
            "needs_anchor": needs_anchor,
            "last_refused": refused_json(refused, now),
        }));
    }
    let stalled = moving == 0 || n.finality_conflict().is_some();
    if !stalled && reasons.is_empty() {
        reasons.push("nothing wrong found".into());
    }

    json!({
        "now": now,
        "height": n.height(),
        "tip": hex::encode(tip),
        "tip_time": tip_time,
        "tip_age": now.saturating_sub(tip_time),
        "finalized_height": n.finalized_height(),
        "block_target_seconds": work.block_spacing,
        "stalled": stalled,
        "finality_conflict": n.finality_conflict_json(),
        "peers": peers.map(|(i, o)| json!({"inbound": i, "outbound": o})),
        "lanes": lanes,
        "anchors": anchors,
        "reasons": reasons,
    })
}

fn num(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_u64).map_or("-".into(), |n| n.to_string())
}

/// The report as text for a terminal.
pub fn render(r: &Value) -> String {
    let mut out = String::new();
    let line = |out: &mut String, s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    let state = if r["stalled"] == json!(true) { "STALLED" } else { "moving" };
    line(&mut out, format!("tip      height {}  age {} s  final {}  {state}", num(r, "height"), num(r, "tip_age"), num(r, "finalized_height")));
    match r.get("peers").filter(|p| !p.is_null()) {
        Some(p) => line(&mut out, format!("peers    inbound {}  outbound {}", num(p, "inbound"), num(p, "outbound"))),
        None => line(&mut out, "peers    no P2P".into()),
    }
    for l in r["lanes"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let last = match l["age"].as_u64() {
            Some(age) => format!("last block {age} s ago at height {}", num(l, "last_height")),
            None => "no block yet".into(),
        };
        line(
            &mut out,
            format!(
                "lane     {:<8} {last}  every {} s  work {} bits  wait {} s{}",
                l["family"].as_str().unwrap_or("?"),
                num(l, "spacing"),
                num(l, "work_bits"),
                num(l, "wait"),
                if l["late"] == json!(true) { "  LATE" } else { "" },
            ),
        );
        if let Some(reason) = l["last_refused"]["reason"].as_str() {
            line(&mut out, format!("         last refused block {} s ago: {reason}", num(&l["last_refused"], "age")));
        }
    }
    for a in r["anchors"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        if a["active"] != json!(true) || a["implemented"] != json!(true) {
            continue;
        }
        line(
            &mut out,
            format!(
                "anchor   {:<8} tip {} age {} s (limit {} s)  waiting headers {}{}",
                a["ticker"].as_str().unwrap_or("?"),
                num(a, "tip_height"),
                num(a, "tip_age"),
                num(a, "max_tip_age"),
                num(a, "pooled_headers"),
                if a["fresh"] == json!(true) { "" } else { "  STALE" },
            ),
        );
        if let Some(reason) = a["feed_last_refused"]["reason"].as_str() {
            line(&mut out, format!("         last refused header {} s ago: {reason}", num(&a["feed_last_refused"], "age")));
        }
    }
    for reason in r["reasons"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        line(&mut out, format!("why      {}", reason.as_str().unwrap_or("?")));
    }
    out
}

/// Ask a running z0d at `addr` (host:port, plain HTTP on loopback) for `method`.
pub fn ask(addr: &str, token: &str, method: &str) -> Result<Value, String> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).map_err(|e| format!("{addr}: {e}"))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(30))).map_err(|e| e.to_string())?;
    let body = json!({"method": method, "params": {}}).to_string();
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(request.as_bytes()).map_err(|e| format!("{addr}: {e}"))?;
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).map_err(|e| format!("{addr}: {e}"))?;
    let text = String::from_utf8_lossy(&answer);
    let (head, payload) = text.split_once("\r\n\r\n").ok_or(format!("{addr}: not an HTTP answer"))?;
    if head.starts_with("HTTP/1.1 401") || head.starts_with("HTTP/1.0 401") {
        return Err(format!("{addr}: the RPC token was refused"));
    }
    // tiny_http answers a known length; a chunked answer would start with the chunk size.
    let start = payload.find('{').ok_or(format!("{addr}: no JSON in the answer"))?;
    let end = payload.rfind('}').ok_or(format!("{addr}: no JSON in the answer"))?;
    let v: Value = serde_json::from_str(&payload[start..=end]).map_err(|e| format!("{addr}: {e}"))?;
    match v.get("error").and_then(Value::as_str) {
        Some(e) => Err(format!("{addr}: {e}")),
        None => Ok(v.get("result").cloned().unwrap_or(v)),
    }
}
