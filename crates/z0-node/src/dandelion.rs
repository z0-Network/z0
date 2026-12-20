//! Dandelion++-style payment relay: routing decisions only; `p2p` does the I/O.
//!
//! A payment first travels a random stem (one peer at a time, `Msg::NewStemPayment`), then
//! is fluffed (broadcast to every peer, `Msg::NewPayment`). An observer who sees
//! the fluff learns the node where the stem ended, not the origin.
//!
//! * Epochs ([`DandelionParams::epoch`], default 10 min): at the start of each epoch a node
//!   picks ONE random outbound peer as its stem relay and decides, with probability
//!   [`DandelionParams::fluff_probability`] (default 0.25), to be a *fluff node* for the epoch.
//!   Outbound only: inbound connections are cheap for an attacker to open, outbound peers are
//!   the operator's choice. A relay that disconnects is replaced at once.
//! * Own payments (RPC `submitpayment`) always go to the stem relay (Dandelion++: the origin
//!   never fluffs first), or fluff at once if the node has no outbound peer.
//! * Received stem payments: a fluff node broadcasts them; any other node forwards them to
//!   its relay, never back to the peer it came from (another outbound peer instead, or fluff).
//!   Expected stem length 1/0.1 = 10 hops.
//! * Embargo: every node that sends a payment along the stem starts a timer of
//!   [`DandelionParams::embargo_base`] + an exponential random extra (mean
//!   [`DandelionParams::embargo_mean_extra`]); if it has not seen the payment fluffed (a
//!   `NewPayment` for it) before the timer fires, it fluffs it itself. This survives a stem relay
//!   that drops or withholds payments. The random part makes the first node to fire random,
//!   so it does not single out the origin.
//! * While a payment is embargoed the node keeps it out of its block templates (mining it would
//!   reveal a stem node) but holds it in the mempool. Admission verified the proof, so a stem
//!   cannot carry junk.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::mempool::PaymentId;

/// Dandelion parameters (node policy, not consensus).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DandelionParams {
    /// `false`: every payment is fluffed at once (the pre-Dandelion behaviour).
    pub enabled: bool,
    pub epoch: Duration,
    /// Per-epoch probability that this node fluffs the stem payments it receives.
    pub fluff_probability: f64,
    pub embargo_base: Duration,
    /// Mean of the exponential random extra added to every embargo (capped at 4x).
    pub embargo_mean_extra: Duration,
}

impl Default for DandelionParams {
    fn default() -> Self {
        Self {
            enabled: true,
            epoch: Duration::from_secs(600),
            fluff_probability: 0.25,
            embargo_base: Duration::from_secs(15),
            embargo_mean_extra: Duration::from_secs(3),
        }
    }
}

/// Where a payment goes next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route<P> {
    /// Forward along the stem to this peer (and start an embargo timer).
    Stem(P),
    /// Broadcast to every peer except the sender.
    Fluff,
}

/// A uniform random number in [0, 1) from the OS.
pub fn unit_random() -> f64 {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_err() {
        return 0.0;
    }
    (u64::from_be_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

/// Per-node Dandelion state.
pub struct Dandelion<P: Copy + Eq> {
    params: DandelionParams,
    epoch_started: Option<Instant>,
    fluff_mode: bool,
    relay: Option<P>,
    embargo: HashMap<PaymentId, Instant>,
    rand: fn() -> f64,
}

impl<P: Copy + Eq> Dandelion<P> {
    pub fn new(params: DandelionParams) -> Self {
        Self::with_rng(params, unit_random)
    }

    /// With a given source of uniform [0, 1) numbers (tests).
    pub fn with_rng(params: DandelionParams, rand: fn() -> f64) -> Self {
        Self { params, epoch_started: None, fluff_mode: false, relay: None, embargo: HashMap::new(), rand }
    }

    pub fn params(&self) -> &DandelionParams {
        &self.params
    }

    /// Change the parameters; the next decision starts a new epoch.
    pub fn set_params(&mut self, params: DandelionParams) {
        self.params = params;
        self.epoch_started = None;
    }

    pub fn fluff_mode(&self) -> bool {
        self.fluff_mode
    }

    pub fn relay(&self) -> Option<P> {
        self.relay
    }

    fn pick(&self, from: &[P]) -> Option<P> {
        if from.is_empty() {
            return None;
        }
        let i = ((self.rand)() * from.len() as f64) as usize;
        Some(from[i.min(from.len() - 1)])
    }

    /// Start a new epoch if it is due or the relay is gone.
    fn refresh(&mut self, now: Instant, outbound: &[P]) {
        let due = self.epoch_started.is_none_or(|t| now.duration_since(t) >= self.params.epoch);
        if due {
            self.epoch_started = Some(now);
            self.fluff_mode = (self.rand)() < self.params.fluff_probability;
            self.relay = self.pick(outbound);
        } else if self.relay.is_none_or(|r| !outbound.contains(&r)) {
            self.relay = self.pick(outbound);
        }
    }

    /// Route a payment that is new to this node: `from` is the peer it came from as a stem
    /// payment, `None` for our own (RPC) payment.
    pub fn route(&mut self, now: Instant, outbound: &[P], from: Option<P>) -> Route<P> {
        if !self.params.enabled {
            return Route::Fluff;
        }
        self.refresh(now, outbound);
        if from.is_some() && self.fluff_mode {
            return Route::Fluff;
        }
        match self.relay {
            Some(r) if Some(r) != from => Route::Stem(r),
            _ => {
                let others: Vec<P> = outbound.iter().copied().filter(|p| Some(*p) != from).collect();
                self.pick(&others).map_or(Route::Fluff, Route::Stem)
            }
        }
    }

    /// The embargo length for a payment sent along the stem now.
    pub fn embargo_duration(&self) -> Duration {
        let mean = self.params.embargo_mean_extra.as_secs_f64();
        let u = (self.rand)().clamp(1e-12, 1.0 - 1e-12);
        let extra = (-mean * (1.0 - u).ln()).min(4.0 * mean);
        self.params.embargo_base + Duration::from_secs_f64(extra.max(0.0))
    }

    /// Start (or keep) the embargo of a payment we sent along the stem.
    pub fn embargo(&mut self, id: PaymentId, now: Instant) {
        let d = self.embargo_duration();
        self.embargo.entry(id).or_insert(now + d);
    }

    /// The embargo of a finality vote: `base` + Exp(`mean`), at most `max` in all.
    pub fn embargo_short(&mut self, id: PaymentId, now: Instant, base: Duration, mean: Duration, max: Duration) {
        let u = (self.rand)().clamp(1e-12, 1.0 - 1e-12);
        let extra = Duration::from_secs_f64((-mean.as_secs_f64() * (1.0 - u).ln()).max(0.0));
        self.embargo.entry(id).or_insert(now + (base + extra).min(max));
    }

    pub fn is_embargoed(&self, id: &PaymentId) -> bool {
        self.embargo.contains_key(id)
    }

    /// The payment was seen fluffed (or we fluffed it): stop its timer. Returns whether it was
    /// embargoed.
    pub fn clear(&mut self, id: &PaymentId) -> bool {
        self.embargo.remove(id).is_some()
    }

    /// Payments whose embargo expired (removed from the embargo set).
    pub fn expired(&mut self, now: Instant) -> Vec<PaymentId> {
        let ids: Vec<PaymentId> = self.embargo.iter().filter(|(_, t)| **t <= now).map(|(id, _)| *id).collect();
        for id in &ids {
            self.embargo.remove(id);
        }
        ids
    }

    pub fn embargoed_count(&self) -> usize {
        self.embargo.len()
    }

    /// True with probability `p`.
    pub fn coin(&self, p: f64) -> bool {
        (self.rand)() < p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zero() -> f64 {
        0.0
    }
    fn high() -> f64 {
        0.999
    }

    #[test]
    fn own_payments_always_stem_and_received_ones_follow_the_epoch_mode() {
        let now = Instant::now();
        // rand = 0: fluff mode (0 < 0.1) and relay = first peer.
        let mut d = Dandelion::with_rng(DandelionParams::default(), zero);
        assert_eq!(d.route(now, &[1, 2, 3], None), Route::Stem(1), "the origin stems even in a fluff epoch");
        assert!(d.fluff_mode());
        assert_eq!(d.route(now, &[1, 2, 3], Some(7)), Route::Fluff);
        // rand = 0.999: stem mode, relay = last peer.
        let mut d = Dandelion::with_rng(DandelionParams::default(), high);
        assert_eq!(d.route(now, &[1, 2, 3], Some(7)), Route::Stem(3));
        assert!(!d.fluff_mode());
    }

    #[test]
    fn never_back_to_the_sender_and_fluff_without_outbound_peers() {
        let now = Instant::now();
        let mut d = Dandelion::with_rng(DandelionParams::default(), high);
        assert_eq!(d.route(now, &[1, 2, 3], Some(3)), Route::Stem(2), "relay is the sender: another outbound peer");
        assert_eq!(d.route(now, &[3], Some(3)), Route::Fluff, "only outbound peer is the sender");
        assert_eq!(d.route(now, &[], None), Route::Fluff, "no outbound peer at all");
        let off = DandelionParams { enabled: false, ..Default::default() };
        assert_eq!(Dandelion::with_rng(off, high).route(now, &[1], None), Route::Fluff);
    }

    #[test]
    fn relay_is_fixed_per_epoch_and_replaced_when_gone() {
        let t0 = Instant::now();
        let mut d = Dandelion::with_rng(DandelionParams::default(), high);
        assert_eq!(d.route(t0, &[1, 2, 3], None), Route::Stem(3));
        assert_eq!(d.route(t0 + Duration::from_secs(300), &[1, 2, 3, 4], None), Route::Stem(3), "same epoch, same relay");
        assert_eq!(d.route(t0 + Duration::from_secs(301), &[1, 2], None), Route::Stem(2), "relay disconnected: replaced");
        assert_eq!(d.route(t0 + Duration::from_secs(700), &[1, 2, 5], None), Route::Stem(5), "new epoch: re-picked");
    }

    #[test]
    fn embargo_timers_expire() {
        let t0 = Instant::now();
        let p = DandelionParams { embargo_base: Duration::from_secs(30), embargo_mean_extra: Duration::from_secs(15), ..Default::default() };
        let mut d: Dandelion<u64> = Dandelion::with_rng(p, zero);
        assert_eq!(d.embargo_duration(), Duration::from_secs(30));
        let d_high: Dandelion<u64> = Dandelion::with_rng(p, high);
        assert_eq!(d_high.embargo_duration(), Duration::from_secs(30 + 60), "extra capped at 4x the mean");
        d.embargo([1; 64], t0);
        d.embargo([2; 64], t0 + Duration::from_secs(10));
        assert!(d.expired(t0 + Duration::from_secs(29)).is_empty());
        assert_eq!(d.expired(t0 + Duration::from_secs(30)), vec![[1; 64]]);
        assert!(d.clear(&[2; 64]));
        assert!(!d.clear(&[2; 64]));
        assert_eq!(d.embargoed_count(), 0);
    }

    #[test]
    fn random_is_uniform_enough() {
        let n = 2000;
        let mean: f64 = (0..n).map(|_| unit_random()).sum::<f64>() / n as f64;
        assert!((0.4..0.6).contains(&mean), "{mean}");
    }
}
