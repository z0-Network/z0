//! Send: build a private payment from this wallet's notes and its own node.
//!
//! Flow (`z0-wallet send`, the GUI's Send screen):
//!
//! 1. [`prepare_send`] (keys unlocked, a few seconds): pick an input note, build the recipient
//!    output and the change output, ask the node for the spend witness (`getspendwitness`: the
//!    anchor, the note's membership path under it, the origin record and its path in the origin
//!    snapshot at the reference height r = tip, and the exact `TransportContext`), sign, encrypt the
//!    outputs, and run the pinned relation natively (`evaluate_transport_payment`) so a bad witness is
//!    caught in milliseconds instead of after a 20-minute proof. Produces the prover input file
//!    (secret) and the canonical statement.
//! 2. [`crate::prover::prove`]: the external prover.
//! 3. [`submit`] (`submitpayment` with `reference_height = r`) and [`record_pending`]: the input
//!    is locked until the payment is mined (then spent) or its window passes (then released).
//!
//! Shape (privacy padding, docs/privacy.md): one input note (the smallest spendable note that
//! covers amount + fee) and always two outputs, the recipient's and a change output to
//! ourselves, which is a zero-value note when the input matches exactly. Every payment thus has
//! the public shape 1 -> 2; output order is random. [`prepare_send_inputs`]
//! (`z0-wallet send --max-inputs N`) spends up to 8 notes when no single note covers the
//! payment, e.g. to build the exact note a bond needs; its input count is public.
//!
//! Fees: the fee is public in the statement, so an unusual fee fingerprints the wallet that chose
//! it. [`FEE_TIERS`] are the standard steps this wallet recommends (`--fee low` etc.);
//! [`parse_fee`] accepts a tier name or an amount and [`is_standard_fee`] lets the caller warn
//! about anything else. On a chain with a fee floor (docs/payments.md) the statement's fee is
//! the floor of the payment's shape plus the sender's fee, so the public fee stays one of a few
//! values per shape.
//!
//! Note version 3 chains ([`SendOptions`], docs/short-addresses.md): every statement carries the
//! attachment field. The recipient output can carry a subaddress tag; a payment to the chain's
//! burn address publishes that output's opening in the attachment (a burn: the only way this
//! wallet builds one); and a payment can register this wallet's capability for a short address,
//! which adds the registry burn to the fee.
//!
//! Trust: the wallet uses its own node for the anchor, the paths and the context (the RPC is
//! authenticated and local). The witness is checked locally against that context before proving;
//! a node lying about the context only makes the proof useless, never spends anything else.
//! Privacy: the witness RPC tells the node which note is spent (fine for your own node). A
//! public node is asked for a set with decoys that is kept in the wallet ([`crate::light`]):
//! save the wallet after [`prepare_send`] whether it succeeded or not.

use serde_json::{json, Value};
use z0_core::Amount;
use z0_crypto::seal_for_relation;
use z0_relation::{
    burn_capability, encode_private_transport_input, evaluate_transport_payment, key_binding, output_encryption_context, AttachmentEntry, BurnOpening,
    InputWitness, MerklePath, NoteOpening, NoteParameters, NotePolicy, NullifierSecret, OriginKindClaim, OriginRecord, OutputWitness, PaymentAttachment,
    PaymentOutput, PaymentStatement, PaymentWitness, RecipientCapability, RecoveryContext, RelationError, TransportContext, TransportError,
    TransportOriginWitness, WalletKeys, NATIVE_ASSET_ID, NO_SUBADDRESS_TAG, TAGGED_NOTE_VERSION,
};
use zeroize::Zeroizing;

use crate::node::{node_info, CallFailure, NodeInfo, NodeRpc};
use crate::scan::{hex64, Note, PendingSpend, ScanState};
use crate::{fingerprint, format_amount, Wallet, WalletError};

/// Input notes per payment by default ([`prepare_send`]): one, so every payment of this wallet has
/// the same public shape.
pub const MAX_INPUTS: usize = 1;
/// Most input notes of one payment with [`prepare_send_inputs`]: the largest input count with two
/// outputs among the payment-air suites' shapes (1x2, 2x2, 3x2, 4x2). The input count is public.
pub const MAX_MULTI_INPUTS: usize = 8;

/// Input counts that have a pinned payment shape (n -> 2). The mainnet key package (`pa2-main`)
/// pins 1, 2, 3, 4, 6 and 8 inputs; the package (`pa2-v1`) only up to 4, so a larger
/// payment on a dev network is refused by the prover (shape not in the manifest).
pub const INPUT_SHAPES: [usize; 6] = [1, 2, 3, 4, 6, 8];
/// Outputs of every payment this wallet builds (recipient + change, the change possibly zero).
pub const OUTPUTS: usize = 2;

/// Payment shapes (inputs, outputs) with more than two outputs: one note paying up to three or
/// up to seven recipients plus change, or two notes paying up to seven. Payment suite 4 pins
/// them next to suite 3's n -> 2 shapes.
pub const BATCH_SHAPES: [(usize, usize); 3] = [(1, 4), (1, 8), (2, 8)];
/// Most recipients of one payment ([`prepare_send_many`]): eight outputs less the change.
pub const MAX_RECIPIENTS: usize = 7;

/// Atoms burned per address registration on main and test: 0.01 Z0 (z0-node
/// `profile::rules::REGISTRY_BURN`).
pub const REGISTRY_BURN: u64 = crate::ATOMS_PER_COIN / 100;

/// The fee floor on main and test as (atoms per payment, atoms per input and per output):
/// 0.001 Z0 each, burned (z0-node `profile::rules::FEE_FLOOR`).
pub const FEE_FLOOR: (u64, u64) = (crate::ATOMS_PER_COIN / 1000, crate::ATOMS_PER_COIN / 1000);

/// Standard fee steps in atoms. Wallets that all use the same few values keep the public fee from
/// fingerprinting them. Fees are currently burned (docs/payments.md); `zero` is the default.
pub const FEE_TIERS: [(&str, u64); 4] = [("zero", 0), ("low", 1_000), ("normal", 10_000), ("high", 100_000)];

/// The fee of a named tier (`zero`, `low`, `normal`, `high`; case-insensitive).
pub fn standard_fee(tier: &str) -> Option<u64> {
    FEE_TIERS.iter().find(|(name, _)| name.eq_ignore_ascii_case(tier.trim())).map(|(_, atoms)| *atoms)
}

/// Whether `fee` is one of [`FEE_TIERS`] (anything else fingerprints the sender).
pub fn is_standard_fee(fee: u64) -> bool {
    FEE_TIERS.iter().any(|(_, atoms)| *atoms == fee)
}

/// A fee given as a tier name or as an amount ("0.00001"); empty means `zero`.
pub fn parse_fee(s: &str) -> Result<u64, WalletError> {
    if s.trim().is_empty() {
        return Ok(0);
    }
    match standard_fee(s) {
        Some(atoms) => Ok(atoms),
        None => parse_amount(s),
    }
}


/// What to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendRequest {
    /// The recipient's `RecipientCapability` bytes (hex in the address book).
    pub recipient: Vec<u8>,
    /// Shown in `pending` (contact label or fingerprint).
    pub label: String,
    /// Atoms to the recipient (> 0).
    pub amount: u64,
    /// Atoms of native fee on top of the chain's fee floor and of a registration's burn.
    pub fee: u64,
}

/// What a payment on a note version 3 chain can carry besides [`SendRequest`]. The default is a
/// plain payment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendOptions {
    /// Subaddress tag of the recipient output (all zero: none). From a tagged short address
    /// ([`resolve_address`]).
    pub tag: [u8; 4],
    /// Also register this wallet's capability for its short address. The registry burn
    /// ([`registry_burn`]) is added to the fee. With `amount` 0 the payment does only
    /// that (both outputs return to this wallet).
    pub register: bool,
    /// Also register these capabilities (version 3, this chain), each for the registry burn:
    /// a pool or an exchange registering its users. At most [`MAX_REGISTRATIONS`] with the
    /// wallet's own.
    pub others: Vec<Vec<u8>>,
}

impl SendOptions {
    /// Whether the payment registers anything.
    pub fn registers(&self) -> bool {
        self.register || !self.others.is_empty()
    }

    fn registrations(&self) -> u64 {
        u64::from(self.register) + self.others.len() as u64
    }
}

/// Most registrations in one payment: the entries of one attachment, and the registrations of
/// one block (`profile::rules`).
pub const MAX_REGISTRATIONS: usize = 32;

/// One recipient of a payment to several ([`prepare_send_many`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payee {
    /// The recipient's `RecipientCapability` bytes.
    pub recipient: Vec<u8>,
    /// Shown in `pending` (contact label or fingerprint).
    pub label: String,
    /// Atoms to the recipient (> 0).
    pub amount: u64,
    /// Subaddress tag of the recipient's output (all zero: none).
    pub tag: [u8; 4],
}

/// A recipient output of a payment besides the first ([`PreparedSend::more`]).
#[derive(Clone)]
pub struct SentOutput {
    pub to: String,
    pub recipient: Vec<u8>,
    pub amount: u64,
    pub commitment: String,
    /// The output's opening (SECRET-ish, see [`PreparedSend::recipient_opening`]).
    pub opening: Zeroizing<Vec<u8>>,
}

/// A payment ready to prove. Holds the private prover input: never log, print or store it.
pub struct PreparedSend {
    /// Canonical public statement bytes.
    pub statement: Vec<u8>,
    /// The prover's input file contents (`{"input":["0x01<hex>"]}`). SECRET witness.
    pub prover_input: Zeroizing<Vec<u8>>,
    /// The context the proof is made against (from the node, checked locally).
    pub context: TransportContext,
    pub reference_height: u64,
    pub valid_until_height: u64,
    pub anchor_height: u64,
    /// Input commitments and nullifiers (hex).
    pub inputs: Vec<String>,
    pub nullifiers: Vec<String>,
    /// Output commitments (hex), in statement order.
    pub outputs: Vec<String>,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    pub to: String,
    /// The recipient's capability and the recipient output's commitment (hex) and opening
    /// (SECRET-ish: kept by the sender to prove the payment, see `payproof`).
    pub recipient: Vec<u8>,
    pub recipient_commitment: String,
    pub recipient_opening: Zeroizing<Vec<u8>>,
    /// The payment carries this wallet's address registration ([`SendOptions::register`]).
    pub registration: bool,
    /// The other recipients of a payment to several ([`prepare_send_many`]); `amount`, `to`
    /// and the `recipient` fields above are the first recipient's.
    pub more: Vec<SentOutput>,
    /// This wallet's outputs other than recipients (hex), the change first.
    pub own_outputs: Vec<String>,
}

impl PreparedSend {
    /// Atoms to all recipients.
    pub fn total(&self) -> u64 {
        self.more.iter().fold(self.amount, |t, o| t.saturating_add(o.amount))
    }
}

impl std::fmt::Debug for PreparedSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSend")
            .field("reference_height", &self.reference_height)
            .field("anchor_height", &self.anchor_height)
            .field("amount", &self.amount)
            .field("fee", &self.fee)
            .field("change", &self.change)
            .finish_non_exhaustive()
    }
}

/// `submitpayment`'s answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submitted {
    pub id: String,
    pub reference_height: u64,
    pub valid_until_height: u64,
}

/// What became of a proven payment handed to the node ([`submit_and_record`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// The node took the payment.
    Accepted(Submitted),
    /// The request went out and no answer came back (`reason`): the node may have taken the
    /// payment. The id is computed here the way the node computes it.
    Unconfirmed { submitted: Submitted, reason: String },
}

impl SubmitOutcome {
    pub fn submitted(&self) -> &Submitted {
        match self {
            Self::Accepted(s) | Self::Unconfirmed { submitted: s, .. } => s,
        }
    }

    pub fn into_submitted(self) -> Submitted {
        match self {
            Self::Accepted(s) | Self::Unconfirmed { submitted: s, .. } => s,
        }
    }

    /// Why the node's answer is missing, when it is.
    pub fn unconfirmed(&self) -> Option<&str> {
        match self {
            Self::Accepted(_) => None,
            Self::Unconfirmed { reason, .. } => Some(reason),
        }
    }
}

/// Parse a Z0 amount ("1.5", "0.00000001", "12") into atoms.
pub fn parse_amount(s: &str) -> Result<u64, WalletError> {
    let s = s.trim().trim_end_matches(crate::TICKER).trim();
    let bad = || WalletError::Format(format!("amount {s:?}: expected Z0 with up to 8 decimals"));
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty() && frac.is_empty() || frac.len() > 8 || !whole.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    let whole: u64 = if whole.is_empty() { 0 } else { whole.parse().map_err(|_| bad())? };
    let frac: u64 = if frac.is_empty() { 0 } else { format!("{frac:0<8}").parse().map_err(|_| bad())? };
    whole.checked_mul(crate::ATOMS_PER_COIN).and_then(|a| a.checked_add(frac)).ok_or_else(bad)
}

/// A recipient from the address book (exact label, case-insensitive) or a pasted hex receive
/// identity: (capability bytes, label for display).
pub fn resolve_recipient(book: &crate::AddressBook, chain_id: [u8; 32], text: &str) -> Result<(Vec<u8>, String), WalletError> {
    let t = text.trim();
    if let Some(c) = book.contacts().iter().find(|c| c.label.eq_ignore_ascii_case(t)) {
        let hex_cap = crate::address_book::check_capability(&c.capability, chain_id)?;
        return Ok((hex::decode(hex_cap).expect("canonical hex"), c.label.clone()));
    }
    let hex_cap = crate::address_book::check_capability(t, chain_id)
        .map_err(|e| WalletError::Format(format!("recipient {t:?} is neither a contact label nor a receive identity ({e})")))?;
    // A pasted identity that is in the book is shown with its label.
    let label = book
        .contacts()
        .iter()
        .find(|c| crate::address_book::check_capability(&c.capability, chain_id).ok().as_deref() == Some(hex_cap.as_str()))
        .map(|c| c.label.clone());
    let bytes = hex::decode(hex_cap).expect("canonical hex");
    let label = label.unwrap_or_else(|| fingerprint(&bytes));
    Ok((bytes, label))
}

/// A recipient as the user gives it: `(capability bytes, label, subaddress tag)`. A short
/// address (docs/short-addresses.md) is resolved by the node (`resolveaddress`); the answer is
/// used only if the capability hashes to the address's handle and the registration is final.
/// Anything else is [`resolve_recipient`] (a contact label or a full address), with no tag.
pub fn resolve_address(rpc: &mut dyn NodeRpc, book: &crate::AddressBook, chain_id: [u8; 32], text: &str) -> Result<(Vec<u8>, String, [u8; 4]), WalletError> {
    let t = text.trim();
    if let Some(c) = book.contacts().iter().find(|c| c.label.eq_ignore_ascii_case(t) && crate::address::short::is_short_address(&c.capability)) {
        return resolve_short_address(rpc, chain_id, &c.capability).map(|(cap, tag)| (cap, c.label.clone(), tag));
    }
    if !crate::address::short::is_short_address(t) {
        return resolve_recipient(book, chain_id, t).map(|(c, l)| (c, l, NO_SUBADDRESS_TAG));
    }
    resolve_short_address(rpc, chain_id, t).map(|(c, tag)| (c, crate::address::short_form(t), tag))
}

/// The capability and tag of a short address, from the node's registry (`resolveaddress`):
/// the capability must hash to the address's handle and the registration must be settled or final.
pub fn resolve_short_address(rpc: &mut dyn NodeRpc, chain_id: [u8; 32], text: &str) -> Result<(Vec<u8>, [u8; 4]), WalletError> {
    let t = text.trim();
    let short = crate::address::short::ShortAddress::decode(t, &chain_id)?;
    let v = registry_entry(rpc, &short.handle)?;
    short_recipient_from_entry(&short, chain_id, t, &v)
}

/// The registry's entry for `handle`, as `resolveaddress` answers it. A public node is asked
/// for every entry that shares the first 12 bits, so it does not see which one is meant.
pub fn registry_entry(rpc: &mut dyn NodeRpc, handle: &[u8; 32]) -> Result<Value, WalletError> {
    let text = hex::encode(handle);
    if !rpc.third_party() {
        return rpc.call("resolveaddress", json!({ "handle": text }));
    }
    let bucket = u16::from(handle[0]) << 4 | u16::from(handle[1] >> 4);
    let v = rpc.call("getregistrybucket", json!({ "bucket": bucket }))?;
    let entries = v.get("entries").and_then(Value::as_array).ok_or_else(|| WalletError::Format("node: getregistrybucket answer".into()))?;
    let Some(mut entry) = entries.iter().find(|e| e.get("handle").and_then(Value::as_str) == Some(text.as_str())).cloned() else {
        return Ok(json!({"found": false}));
    };
    entry["found"] = json!(true);
    Ok(entry)
}

/// [`registry_entry`] of this wallet's own capability.
pub fn own_registry_entry(wallet: &Wallet, rpc: &mut dyn NodeRpc) -> Result<Value, WalletError> {
    registry_entry(rpc, &z0_relation::registry_handle(&wallet.chain_id(), wallet.capability()))
}

/// Check the same registry reply for a transfer and for payment-address validation.
pub(crate) fn short_recipient_from_entry(short: &crate::address::short::ShortAddress, chain_id: [u8; 32], t: &str, v: &Value) -> Result<(Vec<u8>, [u8; 4]), WalletError> {
    if v.get("found").and_then(Value::as_bool) != Some(true) {
        return Err(WalletError::Format(format!("short address {t}: not registered on this chain")));
    }
    // Deep enough to be spent against, or final. A node without `settled` reports `final`.
    let settled = |k: &str| v.get(k).and_then(Value::as_bool) == Some(true);
    if !settled("settled") && !settled("final") {
        return Err(WalletError::Node(format!("short address {t}: its registration is not settled yet; try again in a few minutes")));
    }
    let capability = hex::decode(rstr(v, "capability")?).map_err(|_| WalletError::Format("node: resolveaddress capability is not hex".into()))?;
    if !short.matches(&chain_id, &capability) {
        return Err(WalletError::Node(format!("short address {t}: the node answered an address that does not hash to it; nothing was sent")));
    }
    RecipientCapability::from_bytes(&capability, chain_id).map_err(|e| WalletError::Format(format!("short address {t}: {e:?}")))?;
    Ok((capability, short.tag.unwrap_or(NO_SUBADDRESS_TAG)))
}

/// The registry burn a network's profile fixes: main and test. A dev network sets its own in
/// network.json, so the wallet has no value to hold the node to.
pub fn profile_registry_burn(network: &str) -> Option<u64> {
    profile_network(network).then_some(REGISTRY_BURN)
}

/// The fee floor a network's profile fixes, as (atoms per payment, atoms per input and per
/// output): main and test. A dev network sets its own in network.json.
pub fn profile_fee_floor(network: &str) -> Option<(u64, u64)> {
    profile_network(network).then_some(FEE_FLOOR)
}

fn profile_network(network: &str) -> bool {
    matches!(network, "z0" | "z0-main" | "z0-mainnet") || network.starts_with("z0-test")
}

/// The fee floor of a payment of this wallet with `inputs` inputs and [`OUTPUTS`] outputs. On
/// main and test the numbers are the profile's ([`profile_fee_floor`]) and a node that reports
/// others, or none, is refused; elsewhere the node's, bounded by [`crate::node::MAX_FEE_FLOOR`].
pub fn fee_floor(wallet: &Wallet, info: &NodeInfo, inputs: usize) -> Result<u64, WalletError> {
    fee_floor_of_shape(wallet, info, inputs, OUTPUTS)
}

/// [`fee_floor`] of a payment with `inputs` inputs and `outputs` outputs.
pub fn fee_floor_of_shape(wallet: &Wallet, info: &NodeInfo, inputs: usize, outputs: usize) -> Result<u64, WalletError> {
    if let Some(floor) = profile_fee_floor(wallet.network()) {
        if info.fee_floor != Some(floor) {
            let shown = |f: Option<(u64, u64)>| match f {
                Some((base, per_item)) => format!("{} + {} per input and output", format_amount(base), format_amount(per_item)),
                None => "none".into(),
            };
            return Err(WalletError::Node(format!(
                "the fee floor on {} is {} and the node reports {}; nothing was sent, use another node",
                wallet.network(),
                shown(Some(floor)),
                shown(info.fee_floor)
            )));
        }
    }
    info.fee_floor_of(inputs, outputs)
}

/// Spendable notes for `base` atoms plus the fee floor of the payment they make. The floor
/// grows with the input count, so choose again until the notes cover it.
fn select_inputs_with_floor(wallet: &Wallet, info: &NodeInfo, base: u64, max_inputs: usize) -> Result<Vec<Note>, WalletError> {
    let mut notes = select_inputs(wallet.scan(), base.saturating_add(fee_floor(wallet, info, 1)?), max_inputs)?;
    loop {
        let need = base.saturating_add(fee_floor(wallet, info, notes.len())?);
        if notes.iter().map(|n| n.amount).sum::<u64>() >= need {
            return Ok(notes);
        }
        let next = select_inputs(wallet.scan(), need, max_inputs)?;
        if next.len() <= notes.len() {
            return Err(WalletError::Format("the spendable notes do not cover amount + fee with the fee floor".into()));
        }
        notes = next;
    }
}

/// Atoms one registration burns on the wallet's chain; `None`: the chain has no address
/// registry. On main and test the amount is the profile's ([`profile_registry_burn`]) and a
/// node that reports another one is refused: the wallet never pays a burn a node chose.
pub fn registry_burn(wallet: &Wallet, info: &NodeInfo) -> Result<Option<u64>, WalletError> {
    let Some(reported) = info.registry_burn.filter(|_| info.note_version == TAGGED_NOTE_VERSION) else {
        return Ok(None);
    };
    match profile_registry_burn(wallet.network()) {
        Some(burn) if burn != reported => Err(WalletError::Node(format!(
            "a registration costs {} on {} and the node reports {}; nothing was sent, use another node",
            format_amount(burn),
            wallet.network(),
            format_amount(reported)
        ))),
        _ => Ok(Some(reported)),
    }
}

/// The registry burn a payment with these options pays (0 without a registration).
fn registration_burn(wallet: &Wallet, info: &NodeInfo, opts: &SendOptions) -> Result<u64, WalletError> {
    if !opts.registers() {
        return Ok(0);
    }
    if opts.registrations() > MAX_REGISTRATIONS as u64 {
        return Err(WalletError::Format(format!("at most {MAX_REGISTRATIONS} registrations in one payment")));
    }
    let burn = registry_burn(wallet, info)?.ok_or_else(|| WalletError::Format("this network has no address registry".into()))?;
    if !wallet.is_tagged() {
        return Err(WalletError::Format("only a note version 3 address can be registered".into()));
    }
    if info.height + 1 < info.registry_activation {
        return Err(WalletError::Format(format!("the address registry opens at height {}", info.registry_activation)));
    }
    burn.checked_mul(opts.registrations()).ok_or_else(|| WalletError::Format("registry burn overflows".into()))
}

/// Whether this wallet's capability is in the node's address registry (`resolveaddress` on
/// its handle; mined, final or not).
pub fn is_registered(wallet: &Wallet, rpc: &mut dyn NodeRpc) -> Result<bool, WalletError> {
    let v = own_registry_entry(wallet, rpc)?;
    Ok(v.get("found").and_then(Value::as_bool) == Some(true))
}

/// Automatic registration (docs/short-addresses.md 2.3): `Some(burn)` when the payment `req`
/// of this wallet should also register the wallet's capability ([`SendOptions::register`], the
/// registry burn added to the fee). That is when the wallet has a version 3 address, the
/// network's registry is open, the payment is not a burn, no payment of this wallet is waiting
/// to be mined (it may be the registration), at most [`MAX_MULTI_INPUTS`] spendable notes cover
/// amount + fee + burn and the fee floor of that payment ([`fee_floor`]), and
/// the address is not registered yet. Otherwise `None`: the payment goes ahead without it and a
/// later one tries again. Errors are the node's only, a burn that is not the profile's among
/// them ([`registry_burn`]).
pub fn auto_register(wallet: &Wallet, rpc: &mut dyn NodeRpc, req: &SendRequest) -> Result<Option<u64>, WalletError> {
    if !wallet.is_tagged() {
        return Ok(None);
    }
    let info = node_info(rpc)?;
    let chain = wallet.chain_id();
    if info.chain_id != chain || info.height + 1 < info.registry_activation {
        return Ok(None);
    }
    let Some(burn) = registry_burn(wallet, &info)? else {
        return Ok(None);
    };
    if RecipientCapability::from_bytes(&req.recipient, chain).is_ok_and(|to| to == burn_capability(chain)) {
        return Ok(None);
    }
    let scan = wallet.scan();
    if scan.pending.iter().any(|p| p.mined_height.is_none()) {
        return Ok(None);
    }
    let Some(base) = req.amount.checked_add(req.fee).and_then(|n| n.checked_add(burn)) else {
        return Ok(None);
    };
    match select_inputs_with_floor(wallet, &info, base, MAX_MULTI_INPUTS) {
        Ok(_) => {}
        Err(WalletError::Format(_)) => return Ok(None),
        Err(e) => return Err(e),
    }
    Ok((!is_registered(wallet, rpc)?).then_some(burn))
}

/// Where this wallet's short address stands in the node's registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShortState {
    /// No short address: a version 2 wallet, or a network without a registry.
    Unsupported,
    /// Not registered: senders refuse it.
    NotRegistered,
    /// Registered, not settled yet: senders still refuse it.
    Confirming,
    /// Registered and settled: payable.
    Usable,
}

impl ShortState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::NotRegistered => "not_registered",
            Self::Confirming => "confirming",
            Self::Usable => "usable",
        }
    }

    pub fn registered(self) -> bool {
        matches!(self, Self::Confirming | Self::Usable)
    }
}

/// The state of this wallet's short address as a sender's wallet finds it
/// ([`resolve_short_address`]: registered to this capability, and settled or final).
pub fn short_address_state(wallet: &Wallet, rpc: &mut dyn NodeRpc) -> Result<ShortState, WalletError> {
    if !wallet.is_tagged() {
        return Ok(ShortState::Unsupported);
    }
    let info = node_info(rpc)?;
    if info.chain_id != wallet.chain_id() {
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: info.network });
    }
    if registry_burn(wallet, &info)?.is_none() {
        return Ok(ShortState::Unsupported);
    }
    let v = own_registry_entry(wallet, rpc)?;
    let flag = |k: &str| v.get(k).and_then(Value::as_bool) == Some(true);
    if !flag("found") {
        return Ok(ShortState::NotRegistered);
    }
    if v.get("capability").and_then(Value::as_str) != Some(wallet.capability_hex()) {
        return Err(WalletError::Node("the node answered another address for this short address".into()));
    }
    Ok(if flag("settled") || flag("final") { ShortState::Usable } else { ShortState::Confirming })
}

/// Registration with the first incoming funds: the payment that registers this wallet's short
/// address, and its burn, when it should be sent now. That is when the wallet has a version 3
/// address, the network's registry is open, no payment of this wallet waits to be mined, one
/// spendable note covers the burn and the fee floor, and the address is not registered. The
/// payment sends 0 to this wallet, so both outputs return to it. Otherwise `None`, and a later
/// call tries again.
pub fn auto_register_when_funded(wallet: &Wallet, rpc: &mut dyn NodeRpc) -> Result<Option<(SendRequest, SendOptions, u64)>, WalletError> {
    if !wallet.is_tagged() {
        return Ok(None);
    }
    let info = node_info(rpc)?;
    if info.chain_id != wallet.chain_id() || info.height + 1 < info.registry_activation {
        return Ok(None);
    }
    let Some(burn) = registry_burn(wallet, &info)? else {
        return Ok(None);
    };
    let scan = wallet.scan();
    if scan.pending.iter().any(|p| p.mined_height.is_none()) {
        return Ok(None);
    }
    let need = fee_floor(wallet, &info, 1)?.checked_add(burn).ok_or_else(|| WalletError::Format("registration cost overflows".into()))?;
    if !scan.spendable_notes().any(|n| n.amount >= need) {
        return Ok(None);
    }
    if is_registered(wallet, rpc)? {
        return Ok(None);
    }
    let req = SendRequest { recipient: wallet.capability().to_vec(), label: "self".into(), amount: 0, fee: 0 };
    Ok(Some((req, SendOptions { tag: NO_SUBADDRESS_TAG, register: true, others: vec![] }, burn)))
}

/// The smallest spendable note that covers `need` atoms (one input per payment in this version).
pub fn select_input(scan: &ScanState, need: u64) -> Result<Note, WalletError> {
    let spendable: Vec<&Note> = scan.spendable_notes().collect();
    if let Some(n) = spendable.iter().filter(|n| n.amount >= need).min_by_key(|n| n.amount) {
        return Ok((*n).clone());
    }
    let total: u64 = spendable.iter().map(|n| n.amount).sum();
    let largest = spendable.iter().map(|n| n.amount).max().unwrap_or(0);
    Err(WalletError::Format(if total >= need {
        format!(
            "no single spendable note covers {} (largest {}, total {}); allow several inputs (max_inputs, --max-inputs) or consolidate first",
            format_amount(need),
            format_amount(largest),
            format_amount(total)
        )
    } else {
        format!("insufficient spendable funds: need {}, spendable {}", format_amount(need), format_amount(total))
    }))
}

/// The notes of one payment that cover `need` atoms with at most `max_inputs` inputs: the smallest
/// single note when one covers it (as [`select_input`]), otherwise the fewest largest spendable
/// notes. `max_inputs` <= 1 is exactly [`select_input`].
pub fn select_inputs(scan: &ScanState, need: u64, max_inputs: usize) -> Result<Vec<Note>, WalletError> {
    if max_inputs <= 1 {
        return select_input(scan, need).map(|n| vec![n]);
    }
    if let Ok(n) = select_input(scan, need) {
        return Ok(vec![n]);
    }
    let mut spendable: Vec<&Note> = scan.spendable_notes().filter(|n| n.amount > 0).collect();
    spendable.sort_by(|a, b| b.amount.cmp(&a.amount).then_with(|| a.commitment.cmp(&b.commitment)));
    let mut sum = 0u64;
    let mut picked = Vec::new();
    for n in spendable.iter().take(max_inputs) {
        sum = sum.saturating_add(n.amount);
        picked.push((*n).clone());
        if sum >= need {
            // Only some input counts have a pinned shape (5 and 7 do not): add the next largest
            // notes until the count is one that has. The extra value returns as change.
            while !INPUT_SHAPES.contains(&picked.len()) {
                match spendable.get(picked.len()) {
                    Some(extra) if picked.len() < max_inputs => picked.push((*extra).clone()),
                    _ => {
                        return Err(WalletError::Format(format!(
                            "this payment needs {} notes, and no payment shape has that many inputs (shapes: 1, 2, 3, 4, 6, 8); allow more inputs or consolidate first (send to yourself)",
                            picked.len()
                        )))
                    }
                }
            }
            return Ok(picked);
        }
    }
    let total: u64 = spendable.iter().map(|n| n.amount).sum();
    Err(WalletError::Format(if total >= need {
        format!(
            "the {} largest spendable notes total {}, less than {}: send their total to yourself first (consolidate), then pay",
            picked.len(),
            format_amount(sum),
            format_amount(need)
        )
    } else {
        format!("insufficient spendable funds: need {}, spendable {}", format_amount(need), format_amount(total))
    }))
}

/// Rebuild a note's opening from what the wallet stored (reward notes: public serial/blinding;
/// payment notes: the decrypted opening, checked with the keys).
///
/// `keys` are the wallet's spending keys. A note paid to a subaddress uses that subaddress's
/// capability and nullifier secret; a staking claim (`Note::key`) its own derived claim keys
/// ([`crate::stake::keys_for_note`]).
pub fn rebuild_opening(wallet: &Wallet, keys: &WalletKeys, note: &Note) -> Result<NoteOpening, WalletError> {
    if let Some((k, cap)) = crate::stake::claim_owner(wallet, keys, note)? {
        return rebuild_opening_for(wallet.chain_id(), wallet.protocol_version(), &cap, k.nullifier_secret(), note);
    }
    let index = wallet.scan().address_index(&note.commitment);
    let raw = wallet.address_capability(index).ok_or_else(|| WalletError::Format(format!("note paid to unknown subaddress {index}")))?;
    let cap = RecipientCapability::from_bytes(&raw, wallet.chain_id()).map_err(|e| WalletError::Keys(format!("capability: {e:?}")))?;
    let nf = crate::subaddress::nullifier_secret(keys.nullifier_secret(), wallet.nullifier_index(index));
    rebuild_opening_for(wallet.chain_id(), wallet.protocol_version(), &cap, &nf, note)
}

/// [`rebuild_opening`] for an explicit address capability and its nullifier secret.
pub fn rebuild_opening_for(chain: [u8; 32], protocol_version: u32, cap: &RecipientCapability, nf: &NullifierSecret, note: &Note) -> Result<NoteOpening, WalletError> {
    let commitment = hex64(&note.commitment, "note commitment")?;
    let opening = match &note.opening {
        None => {
            let arr32 = |s: &str, what: &str| -> Result<[u8; 32], WalletError> {
                hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| WalletError::Format(format!("{what}: expected 32-byte hex")))
            };
            NoteOpening::new_recipient(
                NoteParameters {
                    chain_id: chain,
                    creation_version: protocol_version,
                    asset_id: NATIVE_ASSET_ID,
                    amount: Amount::from_atomic(note.amount),
                    serial: arr32(&note.serial, "serial")?,
                    policy: NotePolicy::Payment,
                },
                cap,
                arr32(&note.blinding, "blinding")?,
            )
            .map_err(|e| WalletError::Format(format!("note opening: {e:?}")))?
        }
        Some(hex_opening) => {
            let bytes = Zeroizing::new(hex::decode(hex_opening).map_err(|_| WalletError::Format("note opening: not hex".into()))?);
            let ctx = RecoveryContext { chain_id: chain, creation_version: protocol_version, expected_commitment: commitment };
            NoteOpening::recover_recipient(&bytes, &ctx, cap, nf).map_err(|e| WalletError::Format(format!("note opening: {e:?}")))?
        }
    };
    if opening.commitment() != commitment {
        return Err(WalletError::Format("stored note does not recompute to its commitment".into()));
    }
    Ok(opening)
}

fn random<const N: usize>() -> Result<[u8; N], WalletError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
    Ok(b)
}

fn rfield<'a>(v: &'a Value, k: &str) -> Result<&'a Value, WalletError> {
    v.get(k).ok_or_else(|| WalletError::Format(format!("node witness: missing {k}")))
}

fn ru64(v: &Value, k: &str) -> Result<u64, WalletError> {
    rfield(v, k)?.as_u64().ok_or_else(|| WalletError::Format(format!("node witness: {k} is not a number")))
}

fn rstr<'a>(v: &'a Value, k: &str) -> Result<&'a str, WalletError> {
    rfield(v, k)?.as_str().ok_or_else(|| WalletError::Format(format!("node witness: {k} is not a string")))
}

fn rhex<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], WalletError> {
    hex::decode(rstr(v, k)?).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format(format!("node witness: {k}: expected {N}-byte hex")))
}

fn rsiblings(v: &Value) -> Result<Vec<[u8; 64]>, WalletError> {
    let list = rfield(v, "siblings")?.as_array().ok_or_else(|| WalletError::Format("node witness: siblings".into()))?;
    if list.len() != 32 {
        return Err(WalletError::Format("node witness: expected 32 siblings".into()));
    }
    list.iter().map(|s| s.as_str().ok_or_else(|| WalletError::Format("sibling".into())).and_then(|s| hex64(s, "sibling"))).collect()
}

/// Parse a `context` object from the node.
/// A note path from a node must lead from the wallet's own commitment to the anchor of the
/// context the payment is proven in. A path that does not is refused before any proving.
pub fn check_note_path(chain: &[u8; 32], commitment: &[u8; 64], path: &MerklePath, anchor: &[u8; 64]) -> Result<(), WalletError> {
    if path.root(chain, commitment) != *anchor {
        return Err(WalletError::Node("the node answered a note path that does not lead to the anchor; nothing was sent".into()));
    }
    Ok(())
}

/// With several public nodes: every other node that knows the anchor height must give the
/// same context (note tree root, origin snapshot) as the node the witness came from. No
/// header commits to these roots, so one node alone is taken at its word here; a false root
/// costs a payment that honest nodes refuse, never funds. The other nodes learn the anchor
/// and reference heights (public values) and that a payment is being prepared.
fn agree_on_context(rpc: &mut dyn NodeRpc, anchor_height: u64, reference_height: u64, context: &TransportContext) -> Result<(), WalletError> {
    let Some(v) = rpc.verified() else { return Ok(()) };
    for s in v.servers {
        // A node that is behind or ahead refuses the heights: no answer, no disagreement.
        let Ok(a) = s.rpc.call("getpaymentcontext", json!({"anchor_height": anchor_height, "reference_height": reference_height})) else { continue };
        let Some(theirs) = a.get("context").and_then(|c| parse_context(c).ok()) else { continue };
        if theirs != *context {
            return Err(WalletError::Node(format!(
                "{} gives another note tree for height {anchor_height} than the node the witness came from; nothing was sent, sync and try again",
                s.name
            )));
        }
    }
    Ok(())
}

pub fn parse_context(v: &Value) -> Result<TransportContext, WalletError> {
    Ok(TransportContext {
        chain_id: rhex(v, "chain_id")?,
        protocol_version: u32::try_from(ru64(v, "protocol_version")?).map_err(|_| WalletError::Format("protocol_version".into()))?,
        validation_tag: rhex(v, "validation_tag")?,
        anchor: rhex(v, "anchor")?,
        origin_count: ru64(v, "origin_count")?,
        origin_root: rhex(v, "origin_root")?,
        parent_height: ru64(v, "parent_height")?,
    })
}

/// Nullifiers already spent on the node's best chain or used by a payment in its mempool.
pub fn spent_or_pending(rpc: &mut dyn NodeRpc, nullifiers: &[[u8; 64]]) -> Result<Vec<(bool, bool)>, WalletError> {
    let mut out = Vec::with_capacity(nullifiers.len());
    for chunk in nullifiers.chunks(64) {
        let v = rpc.call("isspent", json!({"nullifiers": chunk.iter().map(hex::encode).collect::<Vec<_>>()}))?;
        let (spent, pending) = (rfield(&v, "spent")?.as_array(), rfield(&v, "pending")?.as_array());
        let (Some(spent), Some(pending)) = (spent, pending) else { return Err(WalletError::Format("isspent answer".into())) };
        if spent.len() != chunk.len() || pending.len() != chunk.len() {
            return Err(WalletError::Format("isspent answer length".into()));
        }
        out.extend(spent.iter().zip(pending).map(|(s, p)| (s.as_bool() == Some(true), p.as_bool() == Some(true))));
    }
    Ok(out)
}

/// Build the payment witness, the statement and the prover input (see the module docs).
pub fn prepare_send(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest) -> Result<PreparedSend, WalletError> {
    prepare_send_inputs(wallet, keys, rpc, req, MAX_INPUTS)
}

/// As [`prepare_send`], spending up to `max_inputs` notes (1..=[`MAX_MULTI_INPUTS`]) when no single
/// note covers amount + fee ([`select_inputs`]). The input count is public in the statement, so a
/// payment with several inputs is told apart from the usual 1 -> 2 shape; the proof suite must
/// have the shape (payment-air: up to 4 -> 2).
pub fn prepare_send_inputs(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest, max_inputs: usize) -> Result<PreparedSend, WalletError> {
    prepare_send_with(wallet, keys, rpc, req, max_inputs, &SendOptions::default())
}

/// As [`prepare_send_inputs`] with the options of a note version 3 chain ([`SendOptions`]).
pub fn prepare_send_with(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest, max_inputs: usize, opts: &SendOptions) -> Result<PreparedSend, WalletError> {
    if !(1..=MAX_MULTI_INPUTS).contains(&max_inputs) {
        return Err(WalletError::Format(format!("max inputs must be 1..={MAX_MULTI_INPUTS}")));
    }
    let chain = wallet.chain_id();
    let info = node_info(rpc)?;
    if info.chain_id != chain || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: info.network });
    }
    if !info.payments {
        return Err(WalletError::Node("this node does not accept payments (no payment verifier configured)".into()));
    }
    if req.amount == 0 && !opts.registers() {
        return Err(WalletError::Format("amount must be above zero".into()));
    }
    let burn = registration_burn(wallet, &info, opts)?;
    let base = req.amount.checked_add(req.fee).and_then(|n| n.checked_add(burn)).ok_or_else(|| WalletError::Format("amount + fee overflows".into()))?;
    let notes = select_inputs_with_floor(wallet, &info, base, max_inputs)?;
    prepare_send_notes_with(wallet, keys, rpc, req, notes, opts)
}

/// As [`prepare_send_inputs`] with the input notes chosen by the caller (1..=[`MAX_MULTI_INPUTS`]
/// spendable notes, a pinned input count, together covering amount + fee), e.g. a consolidation
/// ([`crate::consolidate`]).
pub fn prepare_send_notes(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest, notes: Vec<Note>) -> Result<PreparedSend, WalletError> {
    prepare_send_notes_with(wallet, keys, rpc, req, notes, &SendOptions::default())
}

/// As [`prepare_send_notes`] with the options of a note version 3 chain ([`SendOptions`]).
pub fn prepare_send_notes_with(wallet: &Wallet, keys: &WalletKeys, rpc: &mut dyn NodeRpc, req: &SendRequest, notes: Vec<Note>, opts: &SendOptions) -> Result<PreparedSend, WalletError> {
    if notes.is_empty() || !INPUT_SHAPES.contains(&notes.len()) {
        return Err(WalletError::Format(format!("{} input notes: no payment shape has that many inputs (shapes: 1, 2, 3, 4, 6, 8)", notes.len())));
    }
    let payee = Payee { recipient: req.recipient.clone(), label: req.label.clone(), amount: req.amount, tag: opts.tag };
    prepare_payment(wallet, keys, rpc, &[payee], req.fee, notes, opts, OUTPUTS)
}

/// The smallest shape of `shapes` with exactly `inputs` inputs and room for `outputs` outputs
/// (the rest are zero-value notes to this wallet).
pub fn smallest_shape(shapes: &[(usize, usize)], inputs: usize, outputs: usize) -> Option<(usize, usize)> {
    shapes.iter().copied().filter(|&(i, o)| i == inputs && o >= outputs).min_by_key(|&(_, o)| o)
}

/// One payment to several recipients (1..=[`MAX_RECIPIENTS`]): one output each, the change,
/// and zero-value notes to this wallet up to the smallest shape of `shapes` that fits (the
/// shapes of the prover's key package). `fee` is the sender's fee on top of the fee floor of
/// that shape. Inputs as [`prepare_send_inputs`], as many as a shape with that many outputs
/// takes (at most `max_inputs`). The output count is public; one recipient is the usual
/// 1 -> 2 payment.
pub fn prepare_send_many(
    wallet: &Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    payees: &[Payee],
    fee: u64,
    max_inputs: usize,
    shapes: &[(usize, usize)],
) -> Result<PreparedSend, WalletError> {
    if payees.is_empty() || payees.len() > MAX_RECIPIENTS {
        return Err(WalletError::Format(format!("a payment pays 1..={MAX_RECIPIENTS} recipients")));
    }
    if payees.iter().any(|p| p.amount == 0) {
        return Err(WalletError::Format("every amount must be above zero".into()));
    }
    let outputs = payees.len() + 1;
    let fits = |inputs: usize| smallest_shape(shapes, inputs, outputs);
    let most = (1..=max_inputs.min(MAX_MULTI_INPUTS)).rev().find(|&i| fits(i).is_some() && INPUT_SHAPES.contains(&i)).ok_or_else(|| {
        WalletError::Format(format!("no payment shape of this prover's keys has {outputs} outputs ({} recipients and the change); payments to several recipients start with payment suite 4", payees.len()))
    })?;
    let info = node_info(rpc)?;
    let total = payees.iter().try_fold(fee, |t, p| t.checked_add(p.amount)).ok_or_else(|| WalletError::Format("amount + fee overflows".into()))?;
    // The floor depends on the shape, and the shape on the number of notes: choose again until
    // the notes cover it.
    let floor_for = |inputs: usize| -> Result<u64, WalletError> {
        let (i, o) = fits(inputs).ok_or_else(|| WalletError::Format(format!("no payment shape with {inputs} inputs and {outputs} outputs")))?;
        fee_floor_of_shape(wallet, &info, i, o)
    };
    let mut notes = select_inputs(wallet.scan(), total.saturating_add(floor_for(1)?), most)?;
    loop {
        let need = total.saturating_add(floor_for(notes.len())?);
        if notes.iter().map(|n| n.amount).sum::<u64>() >= need {
            break;
        }
        let next = select_inputs(wallet.scan(), need, most)?;
        if next.len() <= notes.len() {
            return Err(WalletError::Format("the spendable notes do not cover the amounts and the fee with the fee floor".into()));
        }
        notes = next;
    }
    let (_, n_out) = fits(notes.len()).ok_or_else(|| WalletError::Format(format!("no payment shape with {} inputs and {outputs} outputs", notes.len())))?;
    prepare_payment(wallet, keys, rpc, payees, fee, notes, &SendOptions::default(), n_out)
}

/// Build the payment: `payees`, the change and zero-value notes to this wallet up to `n_out`
/// outputs, in random order.
#[allow(clippy::too_many_arguments)]
fn prepare_payment(
    wallet: &Wallet,
    keys: &WalletKeys,
    rpc: &mut dyn NodeRpc,
    payees: &[Payee],
    sender_fee: u64,
    notes: Vec<Note>,
    opts: &SendOptions,
    n_out: usize,
) -> Result<PreparedSend, WalletError> {
    if payees.is_empty() || payees.len() >= n_out {
        return Err(WalletError::Format(format!("{} recipients do not fit a payment with {n_out} outputs", payees.len())));
    }
    if notes.iter().any(|n| !wallet.scan().is_spendable(n)) {
        return Err(WalletError::Format("a chosen input note is not spendable (spent, pending or immature)".into()));
    }
    let chain = wallet.chain_id();
    let info = node_info(rpc)?;
    if info.chain_id != chain || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: info.network });
    }
    if !info.payments {
        return Err(WalletError::Node("this node does not accept payments (no payment verifier configured)".into()));
    }
    let total = payees.iter().try_fold(0u64, |t, p| t.checked_add(p.amount)).ok_or_else(|| WalletError::Format("amount overflows".into()))?;
    if total == 0 && !opts.registers() {
        return Err(WalletError::Format("amount must be above zero".into()));
    }
    // The statement's fee: the sender's fee, the chain's fee floor for this shape and, with a
    // registration, the registry burn.
    let floor = fee_floor_of_shape(wallet, &info, notes.len(), n_out)?;
    let fee = sender_fee
        .checked_add(registration_burn(wallet, &info, opts)?)
        .and_then(|f| f.checked_add(floor))
        .ok_or_else(|| WalletError::Format("amount + fee overflows".into()))?;
    let need = total.checked_add(fee).ok_or_else(|| WalletError::Format("amount + fee overflows".into()))?;
    if notes.iter().try_fold(0u64, |s, n| s.checked_add(n.amount)).is_none_or(|t| t < need) {
        return Err(WalletError::Format("the chosen notes do not cover amount + fee".into()));
    }
    let own = RecipientCapability::from_bytes(wallet.capability(), chain).map_err(|e| WalletError::Keys(format!("capability: {e:?}")))?;
    let caps = payees
        .iter()
        .map(|p| RecipientCapability::from_bytes(&p.recipient, chain).map_err(|e| WalletError::Format(format!("recipient is not a receive identity for this network: {e:?}"))))
        .collect::<Result<Vec<_>, _>>()?;
    // Notes have the chain's note version, and so must both addresses.
    if own.version() != info.note_version {
        return Err(WalletError::Format(format!(
            "this wallet's address is for note version {} and this network has note version {}: make a new wallet for this network",
            own.version(),
            info.note_version
        )));
    }
    if let Some(to) = caps.iter().find(|c| c.version() != info.note_version) {
        return Err(WalletError::Format(format!("the recipient's address is for note version {}; this network has note version {}", to.version(), info.note_version)));
    }
    let tagged_chain = info.note_version == TAGGED_NOTE_VERSION;
    if payees.iter().any(|p| p.tag != NO_SUBADDRESS_TAG) && !tagged_chain {
        return Err(WalletError::Format("subaddress tags need a note version 3 network".into()));
    }
    // A payment to the burn address is a burn: its output's opening is published.
    let burn_address = burn_capability(chain);
    let burning = tagged_chain && caps[0] == burn_address;
    if burning && (payees[0].tag != NO_SUBADDRESS_TAG || opts.registers() || payees.len() > 1) {
        return Err(WalletError::Format("a burn carries no subaddress tag and no registration, and pays the burn address alone".into()));
    }
    if tagged_chain && caps[1..].iter().any(|c| *c == burn_address) {
        return Err(WalletError::Format("a burn pays the burn address alone".into()));
    }
    // Per input: its opening, its owner keys (a staking claim note is owned by its own derived
    // keys: a fresh capability per claim, never a subaddress, see `crate::stake`) and its
    // nullifier secret (a note paid to a subaddress uses that subaddress's, see `subaddress`).
    let mut openings = Vec::with_capacity(notes.len());
    let mut derived = Vec::with_capacity(notes.len());
    let mut input_nfs = Vec::with_capacity(notes.len());
    let mut nullifiers = Vec::with_capacity(notes.len());
    for note in &notes {
        let opening = rebuild_opening(wallet, keys, note)?;
        let d = crate::stake::keys_for_note(keys, &chain, note)?;
        let input_nf = crate::subaddress::nullifier_secret(d.as_ref().unwrap_or(keys).nullifier_secret(), wallet.nullifier_index(wallet.scan().address_index(&note.commitment)));
        nullifiers.push(opening.nullifier(&input_nf).map_err(|e| WalletError::Keys(format!("nullifier: {e:?}")))?);
        openings.push(opening);
        derived.push(d);
        input_nfs.push(input_nf);
    }
    for state in spent_or_pending(rpc, &nullifiers)? {
        match state {
            (true, _) => return Err(WalletError::Node("the selected note is already spent on the best chain; sync and try again".into())),
            (_, true) => return Err(WalletError::Node("a payment in the node's mempool already spends the selected note".into())),
            _ => {}
        }
    }

    // One consistent answer: anchor, paths and the exact context, all at the node's tip. A
    // public node gets the inputs hidden among decoys (`light`).
    let real: Vec<crate::light::RealInput> =
        openings.iter().zip(&notes).map(|(o, n)| crate::light::RealInput { commitment: o.commitment(), height: n.height, reward: n.is_reward() }).collect();
    let w = crate::light::spend_witness_kept(rpc, &real, &wallet.scan().witness_sets)?;
    let context = parse_context(rfield(&w, "context")?)?;
    let reference_height = ru64(&w, "reference_height")?;
    if context.chain_id != chain || context.protocol_version != wallet.protocol_version() || context.parent_height != reference_height {
        return Err(WalletError::Format("node witness: context does not match this wallet's chain or the reference height".into()));
    }
    if rpc.third_party() {
        agree_on_context(rpc, ru64(&w, "anchor_height")?, reference_height, &context)?;
    }
    let items = rfield(&w, "inputs")?.as_array().filter(|a| a.len() == notes.len()).ok_or_else(|| WalletError::Format("node witness: inputs".into()))?;
    let mut memberships = Vec::with_capacity(notes.len());
    let mut origins = Vec::with_capacity(notes.len());
    for ((item, note), opening) in items.iter().zip(&notes).zip(&openings) {
        let commitment = opening.commitment();
        if rhex::<64>(item, "commitment")? != commitment {
            return Err(WalletError::Format("node witness: answered a different commitment".into()));
        }
        let np = rfield(item, "note_path")?;
        let path = MerklePath::new(ru64(np, "leaf_index")?, rsiblings(np)?).map_err(|e| WalletError::Format(format!("note path: {e:?}")))?;
        check_note_path(&chain, &commitment, &path, &context.anchor)?;
        memberships.push(path);
        let og = rfield(item, "origin")?;
        let reward = match rstr(og, "kind")? {
            "reward" => true,
            "ordinary" => false,
            k => return Err(WalletError::Format(format!("node witness: origin kind {k}"))),
        };
        if ru64(og, "height")? != note.height || reward != note.is_reward() {
            return Err(WalletError::Format("node witness: origin record does not match the note's height or kind".into()));
        }
        let record = OriginRecord::new(
            chain,
            commitment,
            u16::try_from(ru64(og, "note_version")?).map_err(|_| WalletError::Format("note_version".into()))?,
            u32::try_from(ru64(og, "creation_protocol")?).map_err(|_| WalletError::Format("creation_protocol".into()))?,
            context.validation_tag,
            note.height,
            if reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary },
        );
        origins.push(TransportOriginWitness::new(record, ru64(og, "index")?, rsiblings(og)?).map_err(|e| WalletError::Format(format!("origin path: {e:?}")))?);
    }
    let input_total = notes.iter().try_fold(0u64, |s, n| s.checked_add(n.amount)).ok_or_else(|| WalletError::Format("input total overflows".into()))?;

    // Outputs: the recipients, change to ourselves (a zero-value note when there is none, so a
    // payment to one recipient is always 1 -> 2) and zero-value notes up to the shape; random
    // order. The slot of each output: `Some(k)` for recipient k, `None` for this wallet.
    let change = input_total - need;
    let mut targets: Vec<(&RecipientCapability, u64, [u8; 4], Option<usize>)> = caps.iter().zip(payees).enumerate().map(|(k, (c, p))| (c, p.amount, p.tag, Some(k))).collect();
    targets.push((&own, change, NO_SUBADDRESS_TAG, None));
    targets.resize(n_out, (&own, 0, NO_SUBADDRESS_TAG, None));
    let shuffle = random::<8>()?;
    for i in (1..targets.len()).rev() {
        targets.swap(i, usize::from(shuffle[i]) % (i + 1));
    }
    let mut paid: Vec<(String, Zeroizing<Vec<u8>>)> = vec![(String::new(), Zeroizing::new(Vec::new())); payees.len()];
    let mut own_outputs = Vec::new();
    let (pv, tag) = (context.protocol_version, context.validation_tag);
    let mut outputs = Vec::new();
    let mut output_witnesses = Vec::new();
    let mut entries = Vec::new();
    if opts.register {
        entries.push(AttachmentEntry::Registration(own.clone()));
    }
    for other in &opts.others {
        let c = RecipientCapability::from_bytes(other, chain).map_err(|e| WalletError::Format(format!("an address to register is not one of this network: {e:?}")))?;
        if c.version() != z0_relation::TAGGED_CAPABILITY_VERSION {
            return Err(WalletError::Format("only version 3 addresses can be registered".into()));
        }
        entries.push(AttachmentEntry::Registration(c));
    }
    for (j, (cap, amount, subaddress, slot)) in targets.iter().enumerate() {
        let (serial, blinding): ([u8; 32], [u8; 32]) = (random()?, random()?);
        let parameters = NoteParameters { chain_id: chain, creation_version: pv, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(*amount), serial, policy: NotePolicy::Payment };
        let opening = if *subaddress == NO_SUBADDRESS_TAG { NoteOpening::new_recipient(parameters, cap, blinding) } else { NoteOpening::new_recipient_tagged(parameters, cap, blinding, *subaddress) }
            .map_err(|e| WalletError::Format(format!("output note: {e:?}")))?;
        let c = opening.commitment();
        if slot.is_none() {
            own_outputs.push((*amount, hex::encode(c)));
        }
        if let Some(k) = *slot {
            paid[k] = (hex::encode(c), opening.private_opening_bytes());
            if burning {
                let burn = BurnOpening { output_index: j as u8, amount: *amount, serial, blinding };
                if burn.commitment(chain, pv).ok() != Some(c) {
                    return Err(WalletError::Format("burn opening does not recompute to its output".into()));
                }
                entries.push(AttachmentEntry::Burn(burn));
            }
        }
        let ctx = output_encryption_context(chain, pv, tag, j as u32, &c).map_err(|e| WalletError::Format(format!("{e:?}")))?;
        let (envelope, encryption) =
            seal_for_relation(cap.recipient_public_key(), &ctx, &opening.private_opening_bytes()).map_err(|e| WalletError::Keys(format!("output encryption: {e:?}")))?;
        outputs.push(PaymentOutput { commitment: c, envelope });
        output_witnesses.push(OutputWitness { opening, recipient_public_key: cap.recipient_public_key().to_vec(), encryption });
    }
    let statement = PaymentStatement {
        chain_id: chain,
        protocol_version: pv,
        validation_tag: tag,
        anchor: context.anchor,
        input_nullifiers: nullifiers.clone(),
        outputs,
        native_fee: Amount::from_atomic(fee),
        // A note version 3 chain takes only statements with the attachment field (empty: no
        // entries).
        attachment: match (tagged_chain, entries.is_empty()) {
            (false, _) => None,
            (true, true) => Some(Vec::new()),
            (true, false) => Some(PaymentAttachment::new(chain, entries).map_err(|e| WalletError::Format(format!("attachment: {e:?}")))?.to_bytes()),
        },
    };
    let message = statement.authorization_message().map_err(|e| WalletError::Format(format!("{e:?}")))?;
    let auth = statement.authorization_context().map_err(|e| WalletError::Format(format!("{e:?}")))?;
    let output_commitments: Vec<String> = statement.outputs.iter().map(|o| hex::encode(o.commitment)).collect();
    let mut inputs = Vec::with_capacity(notes.len());
    for (((opening, d), input_nf), membership) in openings.into_iter().zip(&derived).zip(input_nfs).zip(memberships) {
        let owner = d.as_ref().unwrap_or(keys).authorization_key();
        let authorization = owner.sign(&auth, &message).map_err(|e| WalletError::Keys(format!("signature: {e:?}")))?;
        inputs.push(InputWitness { opening, nullifier_secret: input_nf, membership, owner_public_key: owner.public_key(), authorization });
    }
    let witness = PaymentWitness { inputs, outputs: output_witnesses };
    let bytes = encode_private_transport_input(&statement, &context, &witness, &origins).map_err(|e| WalletError::Format(format!("prover input: {e:?}")))?;
    // The pinned relation, natively: a witness it refuses would waste a 20-minute proof.
    match evaluate_transport_payment(&bytes, &context) {
        Ok(_) => {}
        // A d2 owner key binding (version 3 capability under a pa2-d2 suite) is not one the
        // native relation can recompute: it knows `SHA3-512(pk)` only, and stops there. The
        // prover checks the binding and everything after it.
        Err(TransportError::Relation(RelationError::OwnerKeyMismatch)) if key_binding(&keys.authorization_key().public_key()).ok() != Some(own.owner_key_binding()) => {}
        Err(e) => return Err(WalletError::Format(format!("the payment witness does not pass the relation locally: {e:?}"))),
    }
    let mut prover_input = Zeroizing::new(Vec::with_capacity(bytes.len() * 2 + 32));
    prover_input.extend_from_slice(b"{\"input\":[\"0x01");
    let mut hexbuf = Zeroizing::new(vec![0u8; bytes.len() * 2]);
    hex::encode_to_slice(&*bytes, &mut hexbuf).map_err(|_| WalletError::Format("hex".into()))?;
    prover_input.extend_from_slice(&hexbuf);
    prover_input.extend_from_slice(b"\"]}");
    own_outputs.sort_by(|a, b| b.0.cmp(&a.0));
    let mut paid = paid.into_iter();
    let (recipient_commitment, recipient_opening) = paid.next().unwrap_or_default();
    let label = |p: &Payee| if p.label.is_empty() { fingerprint(&p.recipient) } else { p.label.clone() };
    let more = payees[1..]
        .iter()
        .zip(paid)
        .map(|(p, (commitment, opening))| SentOutput { to: label(p), recipient: p.recipient.clone(), amount: p.amount, commitment, opening })
        .collect();
    Ok(PreparedSend {
        statement: statement.canonical_bytes().map_err(|e| WalletError::Format(format!("{e:?}")))?,
        prover_input,
        context,
        reference_height,
        valid_until_height: ru64(&w, "valid_until_height")?,
        anchor_height: ru64(&w, "anchor_height")?,
        inputs: notes.iter().map(|n| n.commitment.clone()).collect(),
        nullifiers: nullifiers.iter().map(hex::encode).collect(),
        outputs: output_commitments,
        amount: payees[0].amount,
        fee,
        change,
        to: label(&payees[0]),
        recipient: payees[0].recipient.clone(),
        recipient_commitment,
        recipient_opening,
        registration: opts.register,
        more,
        own_outputs: own_outputs.into_iter().map(|(_, c)| c).collect(),
    })
}

/// Hand the proven payment to the node (`submitpayment` at the prepared reference height).
pub fn submit(rpc: &mut dyn NodeRpc, prepared: &PreparedSend, proof: &[u8]) -> Result<Submitted, WalletError> {
    submit_suite(rpc, prepared, proof, z0_ledger::DEFAULT_PROOF_SUITE)
}

/// As [`submit`] for a proof of payment suite `suite` (1 = the OpenVM suite, sent
/// without `proof_suite`; others add it). A caller that records the payment uses
/// [`submit_and_record`], which also covers an answer lost on the way.
pub fn submit_suite(rpc: &mut dyn NodeRpc, prepared: &PreparedSend, proof: &[u8], suite: u16) -> Result<Submitted, WalletError> {
    let v = rpc.call("submitpayment", submit_params(prepared, proof, suite))?;
    submitted_from(&v)
}

fn submit_params(prepared: &PreparedSend, proof: &[u8], suite: u16) -> Value {
    let mut params = json!({"statement_hex": hex::encode(&prepared.statement), "proof_hex": hex::encode(proof), "reference_height": prepared.reference_height});
    if suite != z0_ledger::DEFAULT_PROOF_SUITE {
        params["proof_suite"] = json!(suite);
    }
    params
}

fn submitted_from(v: &Value) -> Result<Submitted, WalletError> {
    Ok(Submitted { id: rstr(v, "id")?.to_string(), reference_height: ru64(v, "reference_height")?, valid_until_height: ru64(v, "valid_until_height")? })
}

/// Hand the proven payment to the node and record it as pending ([`record_pending`]). When the
/// request went out and no answer came back, the payment is recorded all the same
/// ([`SubmitOutcome::Unconfirmed`]): its inputs stay locked until it is seen mined or its
/// window passes, so a retry can never pay a second time from other notes. An error means the
/// node refused it or was never reached, and nothing is recorded. The caller saves the wallet.
pub fn submit_and_record(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, prepared: &PreparedSend, proof: &[u8], suite: u16, now_unix: u64) -> Result<SubmitOutcome, WalletError> {
    let outcome = submit_outcome(rpc, prepared, proof, suite)?;
    let mut submitted = outcome.submitted().clone();
    if suite != z0_ledger::DEFAULT_PROOF_SUITE {
        // Best effort: without the node's answer the window alone bounds the lock.
        if let Ok(suites) = rpc.call("getpaymentsuites", json!({})) {
            submitted.valid_until_height = lock_end(submitted.valid_until_height, &suites, suite);
        }
    }
    record_pending(wallet, prepared, &submitted, now_unix);
    Ok(outcome)
}

/// The last height a payment of `suite` can be mined at: the end of its window, or the block
/// before the suite's sunset (`getpaymentsuites`) when that comes first. A payment the node
/// drops at the sunset frees its inputs then, not at the end of its window.
pub fn lock_end(valid_until_height: u64, suites: &Value, suite: u16) -> u64 {
    let sunset = suites["suites"]
        .as_array()
        .and_then(|a| a.iter().find(|s| s["suite"].as_u64() == Some(u64::from(suite))))
        .and_then(|s| s["sunset_height"].as_u64());
    sunset.map_or(valid_until_height, |h| valid_until_height.min(h.saturating_sub(1)))
}

/// The id the node computes for this payment, with its window, before the node is asked.
pub fn expected_submitted(prepared: &PreparedSend, proof: &[u8], suite: u16) -> Submitted {
    let tx = z0_ledger::PaymentTx { statement: prepared.statement.clone(), proof: proof.to_vec(), reference_height: prepared.reference_height, proof_suite: suite };
    Submitted { id: hex::encode(z0_ledger::payment_id(&tx)), reference_height: prepared.reference_height, valid_until_height: prepared.valid_until_height }
}

/// Hand the proven payment to the node and tell what became of it; nothing is recorded. An
/// error means the node refused it or was never reached.
pub fn submit_outcome(rpc: &mut dyn NodeRpc, prepared: &PreparedSend, proof: &[u8], suite: u16) -> Result<SubmitOutcome, WalletError> {
    let lost = match rpc.request("submitpayment", submit_params(prepared, proof, suite)) {
        Ok(v) => match submitted_from(&v) {
            Ok(s) => return Ok(SubmitOutcome::Accepted(s)),
            Err(e) => e.to_string(),
        },
        Err(CallFailure::Lost(why)) => why,
        Err(f) => return Err(f.into_error()),
    };
    Ok(SubmitOutcome::Unconfirmed { submitted: expected_submitted(prepared, proof, suite), reason: lost })
}

/// Lock the input note until the payment is mined or expires, and remember its nullifier. The
/// caller saves the wallet.
pub fn record_pending(wallet: &mut Wallet, prepared: &PreparedSend, submitted: &Submitted, now_unix: u64) {
    let scan = wallet.scan_mut();
    for (c, n) in prepared.inputs.iter().zip(&prepared.nullifiers) {
        scan.nullifiers.insert(c.clone(), n.clone());
    }
    scan.pending.push(PendingSpend {
        id: submitted.id.clone(),
        inputs: prepared.inputs.clone(),
        nullifiers: prepared.nullifiers.clone(),
        outputs: prepared.outputs.clone(),
        amount: prepared.total(),
        fee: prepared.fee,
        change: prepared.change,
        to: prepared.to.clone(),
        reference_height: submitted.reference_height,
        valid_until_height: submitted.valid_until_height,
        created_unix: now_unix,
        mined_height: None,
        registration: prepared.registration,
    });
    if !prepared.recipient_commitment.is_empty() {
        let change_outputs: Vec<String> = if prepared.own_outputs.is_empty() {
            prepared.outputs.iter().filter(|c| **c != prepared.recipient_commitment).cloned().collect()
        } else {
            prepared.own_outputs.clone()
        };
        let first = SentOutput {
            to: prepared.to.clone(),
            recipient: prepared.recipient.clone(),
            amount: prepared.amount,
            commitment: prepared.recipient_commitment.clone(),
            opening: prepared.recipient_opening.clone(),
        };
        for (k, o) in std::iter::once(&first).chain(&prepared.more).enumerate() {
            scan.sent.push(crate::scan::SentPayment {
                id: submitted.id.clone(),
                commitment: o.commitment.clone(),
                opening: hex::encode(&*o.opening),
                recipient: hex::encode(&o.recipient),
                to: o.to.clone(),
                amount: o.amount,
                // The fee once per payment, with its first recipient.
                fee: if k == 0 { prepared.fee } else { 0 },
                inputs: prepared.inputs.clone(),
                change_outputs: change_outputs.clone(),
                created_unix: now_unix,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_smallest_shape_that_fits_is_chosen() {
        let suite4: Vec<(usize, usize)> = [1, 2, 3, 4, 6, 8].iter().map(|&i| (i, 2)).chain(BATCH_SHAPES).collect();
        assert_eq!(smallest_shape(&suite4, 1, 2), Some((1, 2)));
        assert_eq!(smallest_shape(&suite4, 1, 3), Some((1, 4)));
        assert_eq!(smallest_shape(&suite4, 1, 4), Some((1, 4)));
        assert_eq!(smallest_shape(&suite4, 1, 5), Some((1, 8)));
        assert_eq!(smallest_shape(&suite4, 2, 3), Some((2, 8)), "no 2x4: the next wider shape");
        assert_eq!(smallest_shape(&suite4, 1, 9), None);
        assert_eq!(smallest_shape(&suite4, 3, 4), None);
        assert_eq!(smallest_shape(&suite4[..6], 1, 3), None, "suite 3 has no batch shape");
    }

    fn final_payment_notes(amounts: &[u64]) -> ScanState {
        let mut s = ScanState::default();
        s.finalized = 100;
        for (i, a) in amounts.iter().enumerate() {
            s.notes.push(Note {
                height: 1,
                block_id: String::new(),
                index: i as u32,
                role: crate::NoteRole::Payment,
                amount: *a,
                commitment: format!("{i:0128x}"),
                serial: String::new(),
                blinding: String::new(),
                opening: None,
                spent_height: None,
                key: None,
            });
        }
        s
    }

    fn v3_wallet(network: &str) -> Wallet {
        let form = if crate::node::mainnet_rules(network) { crate::CapabilityForm::main_for_tests() } else { crate::CapabilityForm::V3(None) };
        Wallet::create_with_phrase_as(network, b"correct horse battery", crate::KdfParams::insecure_for_tests(), form).unwrap().0
    }

    fn info_with_burn(wallet: &Wallet, burn: u64) -> NodeInfo {
        NodeInfo {
            network: wallet.network().to_string(),
            chain_id: wallet.chain_id(),
            protocol_version: wallet.protocol_version(),
            height: 10,
            payments: true,
            finalized_height: 5,
            anchor_height: 5,
            payment_window: 0,
            anchor_window: 0,
            validation_tag: None,
            note_version: TAGGED_NOTE_VERSION,
            registry_burn: Some(burn),
            registry_activation: 0,
            fee_floor: None,
            genesis_time: 0,
        }
    }

    #[test]
    fn registry_burn_is_the_profile_value_not_the_node_s() {
        assert_eq!(REGISTRY_BURN, z0_node::profile::rules::REGISTRY_BURN);
        let register = SendOptions { tag: NO_SUBADDRESS_TAG, register: true, others: vec![] };
        for network in ["z0-main", "z0-test"] {
            let w = v3_wallet(network);
            assert_eq!(registration_burn(&w, &info_with_burn(&w, REGISTRY_BURN), &register).unwrap(), 1_000_000);
            for lie in [REGISTRY_BURN + 1, 50 * crate::ATOMS_PER_COIN, 0] {
                let e = registration_burn(&w, &info_with_burn(&w, lie), &register).unwrap_err().to_string();
                assert!(e.contains("registration costs"), "{network} {lie}: {e}");
            }
            // Without a registration nothing is added, whatever the node says.
            assert_eq!(registration_burn(&w, &info_with_burn(&w, 7), &SendOptions::default()).unwrap(), 0);
        }
        // A dev network sets its own burn in network.json: there the node's value is the chain's.
        let dev = v3_wallet("z0-dev");
        assert_eq!(registration_burn(&dev, &info_with_burn(&dev, 1_000), &register).unwrap(), 1_000);
        // Each address registered for others burns the same again, up to one block's worth.
        let others = SendOptions { others: vec![dev.capability().to_vec(); 3], ..register.clone() };
        assert_eq!(registration_burn(&dev, &info_with_burn(&dev, 1_000), &others).unwrap(), 4_000);
        let only = SendOptions { register: false, ..others };
        assert!(only.registers());
        assert_eq!(registration_burn(&dev, &info_with_burn(&dev, 1_000), &only).unwrap(), 3_000);
        let many = SendOptions { others: vec![dev.capability().to_vec(); MAX_REGISTRATIONS], ..register };
        assert!(registration_burn(&dev, &info_with_burn(&dev, 1_000), &many).unwrap_err().to_string().contains("at most 32"));
    }

    /// A node whose answer to a submission never arrives (`lost`), or that refuses it.
    struct Submits {
        lost: bool,
        calls: usize,
    }

    impl NodeRpc for Submits {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            self.request(method, params).map_err(CallFailure::into_error)
        }

        fn request(&mut self, method: &str, _: Value) -> Result<Value, CallFailure> {
            if method == "getpaymentsuites" {
                return Err(CallFailure::Lost("cannot reach node".into()));
            }
            assert_eq!(method, "submitpayment");
            self.calls += 1;
            Err(match self.lost {
                true => CallFailure::Lost("cannot reach node: timed out".into()),
                false => CallFailure::Answer(WalletError::Node("refused: bad proof".into())),
            })
        }
    }

    /// Takes every payment; its suite retires at `sunset`.
    struct Retiring {
        sunset: Option<u64>,
    }

    impl NodeRpc for Retiring {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            self.request(method, params).map_err(CallFailure::into_error)
        }

        fn request(&mut self, method: &str, _: Value) -> Result<Value, CallFailure> {
            Ok(match method {
                "submitpayment" => json!({"id": "aa", "reference_height": 100, "valid_until_height": 341}),
                "getpaymentsuites" => json!({"suites": [{"suite": 1, "sunset_height": null}, {"suite": 2, "sunset_height": self.sunset}]}),
                other => panic!("{other}"),
            })
        }
    }

    #[test]
    fn inputs_of_a_retiring_suite_are_locked_until_its_sunset() {
        for (sunset, end) in [(Some(200), 199), (Some(400), 341), (None, 341)] {
            let mut w = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
            *w.scan_mut() = final_payment_notes(&[30, 40]);
            let note = select_input(w.scan(), 20).unwrap();
            let prepared = prepared_spending(&w, &note);
            let outcome = submit_and_record(&mut w, &mut Retiring { sunset }, &prepared, &[7; 16], 2, 5).unwrap();
            assert_eq!(outcome.submitted().valid_until_height, 341, "the node's answer as given");
            assert_eq!(w.scan().pending[0].valid_until_height, end, "sunset {sunset:?}");
            // Released once the last block that could mine it has passed.
            let scan = w.scan_mut();
            assert_eq!(scan.settle_pending(end - 1), (0, 0));
            assert_eq!(scan.settle_pending(end), (1, 0));
            assert!(!scan.is_pending(&note));
        }
        // Suite 1 never asks: it has no sunset.
        assert_eq!(lock_end(341, &json!({"suites": [{"suite": 1, "sunset_height": 9}]}), 2), 341);
    }

    fn prepared_spending(wallet: &Wallet, note: &Note) -> PreparedSend {
        PreparedSend {
            statement: vec![1, 2, 3],
            prover_input: Zeroizing::new(Vec::new()),
            context: TransportContext { chain_id: wallet.chain_id(), protocol_version: 1, validation_tag: [0; 32], anchor: [0; 64], origin_count: 0, origin_root: [0; 64], parent_height: 100 },
            reference_height: 100,
            valid_until_height: 341,
            anchor_height: 90,
            inputs: vec![note.commitment.clone()],
            nullifiers: vec!["ab".repeat(64)],
            outputs: vec!["01".repeat(64), "02".repeat(64)],
            amount: 20,
            fee: 0,
            change: 10,
            to: "someone".into(),
            recipient: vec![],
            recipient_commitment: "01".repeat(64),
            recipient_opening: Zeroizing::new(vec![9]),
            registration: false,
            more: vec![],
            own_outputs: vec![],
        }
    }

    #[test]
    fn a_lost_submit_answer_keeps_the_payment_pending() {
        let mut w = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        *w.scan_mut() = final_payment_notes(&[30, 40]);
        let note = select_input(w.scan(), 20).unwrap();
        assert_eq!(note.amount, 30);
        let prepared = prepared_spending(&w, &note);
        let proof = [7u8; 16];

        // A refusal is the node's answer: nothing is recorded and the note is free again.
        let mut node = Submits { lost: false, calls: 0 };
        let e = submit_and_record(&mut w, &mut node, &prepared, &proof, 2, 5).unwrap_err();
        assert!(e.to_string().contains("refused"), "{e}");
        assert!(w.scan().pending.is_empty() && w.scan().sent.is_empty());

        // No answer after the request went out: the node may hold the payment.
        let mut node = Submits { lost: true, calls: 0 };
        let outcome = submit_and_record(&mut w, &mut node, &prepared, &proof, 2, 5).unwrap();
        assert_eq!(node.calls, 1);
        assert!(outcome.unconfirmed().unwrap().contains("timed out"));
        let tx = z0_ledger::PaymentTx { statement: prepared.statement.clone(), proof: proof.to_vec(), reference_height: 100, proof_suite: 2 };
        let s = outcome.submitted();
        assert_eq!((s.id.as_str(), s.reference_height, s.valid_until_height), (hex::encode(z0_ledger::payment_id(&tx)).as_str(), 100, 341));
        assert_eq!(w.scan().pending.len(), 1);
        assert_eq!((w.scan().pending[0].id.as_str(), w.scan().pending[0].inputs.as_slice()), (s.id.as_str(), &[note.commitment.clone()][..]));
        // A retry cannot spend the same note, and picks no other note for the same payment
        // unless the caller asks again: the first one stays locked.
        assert_eq!(select_input(w.scan(), 20).unwrap().amount, 40);
        assert!(w.scan().is_pending(&note));

        // Seen in a block: mined, the note is spent for good. Otherwise the window passes and
        // the note is free again.
        let mut mined = w.scan().clone();
        mined.pending[0].mined_height = Some(120);
        mined.finalized = 130;
        assert_eq!(mined.settle_pending(131), (0, 1));
        let scan = w.scan_mut();
        assert_eq!(scan.settle_pending(340), (0, 0));
        assert_eq!(scan.settle_pending(341), (1, 0));
        assert_eq!(select_input(scan, 20).unwrap().amount, 30);
    }

    #[test]
    fn several_inputs_only_when_asked_and_needed() {
        let s = final_payment_notes(&[10, 30, 20, 0, 5]);
        let amounts = |v: Vec<Note>| v.iter().map(|n| n.amount).collect::<Vec<_>>();
        // One note covers it: the smallest such note, whatever the limit (the default shape).
        assert_eq!(amounts(select_inputs(&s, 15, 4).unwrap()), vec![20]);
        assert_eq!(amounts(select_inputs(&s, 15, 1).unwrap()), amounts(vec![select_input(&s, 15).unwrap()]));
        // No single note: 1 input refuses as before; more inputs take the fewest largest notes.
        assert!(select_inputs(&s, 45, 1).is_err());
        assert_eq!(amounts(select_inputs(&s, 45, 4).unwrap()), vec![30, 20]);
        assert_eq!(amounts(select_inputs(&s, 65, 4).unwrap()), vec![30, 20, 10, 5]);
        // Zero-value notes are never inputs; more than the limit or the total is refused.
        assert!(select_inputs(&s, 60, 2).unwrap_err().to_string().contains("consolidate"));
        assert!(select_inputs(&s, 66, 4).unwrap_err().to_string().contains("insufficient"));
    }

    #[test]
    fn input_counts_follow_the_pinned_shapes() {
        // Eight notes of 10: paying 45 needs 5 notes, which has no shape, so a 6th is added.
        let s = final_payment_notes(&[10; 8]);
        assert_eq!(select_inputs(&s, 45, 8).unwrap().len(), 6);
        // 65 needs 7 notes: rounded up to 8.
        assert_eq!(select_inputs(&s, 65, 8).unwrap().len(), 8);
        // Counts that have a shape are used as they are.
        assert_eq!(select_inputs(&s, 55, 8).unwrap().len(), 6);
        assert_eq!(select_inputs(&s, 35, 8).unwrap().len(), 4);
        // 5 notes are needed but the limit (or the wallet) has no 6th: refused with advice.
        assert!(select_inputs(&s, 45, 5).unwrap_err().to_string().contains("no payment shape"));
        let five = final_payment_notes(&[10; 5]);
        assert!(select_inputs(&five, 45, 8).unwrap_err().to_string().contains("no payment shape"));
    }

    #[test]
    fn a_note_path_must_lead_to_the_anchor() {
        let chain = [7u8; 32];
        let notes: Vec<[u8; 64]> = (0..11u8).map(|i| [i + 1; 64]).collect();
        let (anchor, siblings) = z0_ledger::paths::note_path(&chain, &notes, 4).unwrap();
        let path = MerklePath::new(4, siblings.clone()).unwrap();
        check_note_path(&chain, &notes[4], &path, &anchor).unwrap();
        // A sibling changed, the path of another leaf, another note, another anchor.
        let mut wrong = siblings.clone();
        wrong[1][0] ^= 1;
        let refused = |r: Result<(), WalletError>| assert!(matches!(r, Err(WalletError::Node(m)) if m.contains("does not lead to the anchor")));
        refused(check_note_path(&chain, &notes[4], &MerklePath::new(4, wrong).unwrap(), &anchor));
        refused(check_note_path(&chain, &notes[4], &MerklePath::new(5, siblings).unwrap(), &anchor));
        refused(check_note_path(&chain, &notes[3], &path, &anchor));
        refused(check_note_path(&chain, &notes[4], &path, &[0; 64]));
    }

    #[test]
    fn amounts_parse() {
        assert_eq!(parse_amount("1").unwrap(), 100_000_000);
        assert_eq!(parse_amount("1.5").unwrap(), 150_000_000);
        assert_eq!(parse_amount("0.00000001").unwrap(), 1);
        assert_eq!(parse_amount(".25 Z0").unwrap(), 25_000_000);
        for bad in ["", ".", "1.000000001", "-1", "1e3", "1,5", "184467440737.09551616"] {
            assert!(parse_amount(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn fee_floor_follows_the_shape_and_is_bounded() {
        let w = v3_wallet("z0-dev");
        let mut info = info_with_burn(&w, 1_000);
        assert_eq!(info.fee_floor_of(8, 2).unwrap(), 0);
        info.fee_floor = Some((100_000, 100_000));
        assert_eq!(info.fee_floor_of(1, 2).unwrap(), 400_000);
        assert_eq!(info.fee_floor_of(8, 2).unwrap(), 1_100_000);
        info.fee_floor = Some((crate::node::MAX_FEE_FLOOR, 1));
        assert!(info.fee_floor_of(1, 2).is_err());
        info.fee_floor = Some((0, u64::MAX));
        assert!(info.fee_floor_of(1, 2).is_err());
    }

    #[test]
    fn fee_floor_is_the_profile_value_not_the_node_s() {
        let rules = z0_node::profile::rules::FEE_FLOOR;
        assert_eq!(FEE_FLOOR, (rules.base, rules.per_item));
        for network in ["z0-main", "z0-test"] {
            let w = v3_wallet(network);
            let mut info = info_with_burn(&w, REGISTRY_BURN);
            info.fee_floor = Some(FEE_FLOOR);
            assert_eq!(fee_floor(&w, &info, 1).unwrap(), 400_000);
            assert_eq!(fee_floor(&w, &info, 8).unwrap(), 1_100_000);
            for lie in [None, Some((0, 0)), Some((FEE_FLOOR.0 + 1, FEE_FLOOR.1)), Some((FEE_FLOOR.0, 1))] {
                info.fee_floor = lie;
                let e = fee_floor(&w, &info, 1).unwrap_err().to_string();
                assert!(e.contains("fee floor on"), "{network} {lie:?}: {e}");
            }
        }
        // A dev network sets its own floor, or none.
        let dev = v3_wallet("z0-dev");
        let mut info = info_with_burn(&dev, 1_000);
        assert_eq!(fee_floor(&dev, &info, 2).unwrap(), 0);
        info.fee_floor = Some((10, 1));
        assert_eq!(fee_floor(&dev, &info, 2).unwrap(), 14);
    }

    /// A node that answers `getinfo` with `info` and knows no registered address.
    struct Unregistered(Value);

    impl NodeRpc for Unregistered {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            self.request(method, params).map_err(CallFailure::into_error)
        }

        fn request(&mut self, method: &str, _: Value) -> Result<Value, CallFailure> {
            match method {
                "getinfo" => Ok(self.0.clone()),
                "resolveaddress" => Ok(json!({"found": false})),
                m => panic!("{m}"),
            }
        }
    }

    fn getinfo(info: &NodeInfo) -> Value {
        json!({
            "network": info.network,
            "chain_id": hex::encode(info.chain_id),
            "protocol_version": info.protocol_version,
            "height": info.height,
            "payments": true,
            "note_version": info.note_version,
            "registry": {"activation_height": 0, "burn": info.registry_burn},
            "fee_floor": info.fee_floor.map(|(base, per_item)| json!({"base": base, "per_item": per_item})),
        })
    }

    #[test]
    fn auto_register_counts_the_fee_floor() {
        let mut w = v3_wallet("z0-test");
        let mut info = info_with_burn(&w, REGISTRY_BURN);
        info.fee_floor = Some(FEE_FLOOR);
        let one_input = 400_000;
        let req = SendRequest { recipient: w.capability().to_vec(), label: "self".into(), amount: 5_000_000, fee: 10_000 };
        let need = req.amount + req.fee + REGISTRY_BURN + one_input;
        let mut node = Unregistered(getinfo(&info));
        *w.scan_mut() = final_payment_notes(&[need]);
        assert_eq!(auto_register(&w, &mut node, &req).unwrap(), Some(REGISTRY_BURN));
        // One atom short of the floor: the payment goes ahead without the registration.
        *w.scan_mut() = final_payment_notes(&[need - 1]);
        assert_eq!(auto_register(&w, &mut node, &req).unwrap(), None);
        // Two notes make a 2-input payment, whose floor is one item more.
        *w.scan_mut() = final_payment_notes(&[need - 1, 1]);
        assert_eq!(auto_register(&w, &mut node, &req).unwrap(), None);
        *w.scan_mut() = final_payment_notes(&[need - 1, 100_001]);
        assert_eq!(auto_register(&w, &mut node, &req).unwrap(), Some(REGISTRY_BURN));
        // A node that reports another floor is refused, not trusted.
        info.fee_floor = Some((0, 0));
        assert!(auto_register(&w, &mut Unregistered(getinfo(&info)), &req).unwrap_err().to_string().contains("fee floor on"));
    }

    /// A node that answers `getinfo` with `.0` and `resolveaddress` with `.1`.
    struct Resolving(Value, Value);

    impl NodeRpc for Resolving {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            self.request(method, params).map_err(CallFailure::into_error)
        }

        fn request(&mut self, method: &str, _: Value) -> Result<Value, CallFailure> {
            match method {
                "getinfo" => Ok(self.0.clone()),
                "resolveaddress" => Ok(self.1.clone()),
                m => panic!("{m}"),
            }
        }
    }

    #[test]
    fn a_short_address_saved_as_a_contact_is_resolved_with_its_tag() {
        let me = Wallet::create("z0-dev", b"short contact", crate::KdfParams::insecure_for_tests()).unwrap();
        let shop = Wallet::create("z0-dev", b"short contact", crate::KdfParams::insecure_for_tests()).unwrap();
        let chain = me.chain_id();
        let short = crate::address::short::ShortAddress::of_capability(&chain, shop.capability()).with_tag([1, 2, 3, 4]).encode(&chain);
        let mut book = crate::AddressBook::new(&me);
        book.add("Exchange", &short.to_uppercase(), chain).unwrap();
        assert_eq!(book.contacts()[0].address(), short);
        let entry = json!({"found": true, "final": true, "capability": shop.capability_hex()});
        let mut node = Resolving(json!({}), entry);
        let (cap, label, tag) = resolve_address(&mut node, &book, chain, "exchange").unwrap();
        assert_eq!((cap.as_slice(), label.as_str(), tag), (shop.capability(), "Exchange", [1, 2, 3, 4]));
        // Without the registry it is never taken for a full address.
        assert!(resolve_recipient(&book, chain, "Exchange").is_err());
        // A registry answer for someone else is refused.
        let mut liar = Resolving(json!({}), json!({"found": true, "final": true, "capability": me.capability_hex()}));
        assert!(resolve_address(&mut liar, &book, chain, "Exchange").is_err());
    }

    /// A public node: one registry bucket, and the requests it saw.
    struct Bucket(Vec<Value>, Vec<String>);

    impl NodeRpc for Bucket {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            self.1.push(format!("{method} {params}"));
            Ok(json!({ "entries": self.0 }))
        }

        fn third_party(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_public_node_is_asked_for_a_bucket_not_for_the_address() {
        let shop = v3_wallet("z0-test");
        let chain = shop.chain_id();
        let handle = z0_relation::registry_handle(&chain, shop.capability());
        let short = crate::address::short::ShortAddress::of_capability(&chain, shop.capability()).encode(&chain);
        let entry = json!({"handle": hex::encode(handle), "capability": shop.capability_hex(), "settled": true, "final": true});
        let other = json!({"handle": "ab".repeat(32), "capability": "00", "settled": true, "final": true});
        let mut node = Bucket(vec![other.clone(), entry], vec![]);
        assert_eq!(resolve_short_address(&mut node, chain, &short).unwrap().0, shop.capability());
        assert!(is_registered(&shop, &mut node).unwrap());
        let want = format!("getregistrybucket {}", json!({"bucket": u16::from_str_radix(&hex::encode(handle)[..3], 16).unwrap()}));
        assert_eq!(node.1, [want.clone(), want]);
        assert!(resolve_short_address(&mut Bucket(vec![other], vec![]), chain, &short).unwrap_err().to_string().contains("not registered"));
        // An entry under the right handle with another capability is refused.
        let forged = json!({"handle": hex::encode(handle), "capability": v3_wallet("z0-test").capability_hex(), "settled": true});
        assert!(resolve_short_address(&mut Bucket(vec![forged], vec![]), chain, &short).unwrap_err().to_string().contains("does not hash"));
    }

    #[test]
    fn registration_with_the_first_funds() {
        let mut w = v3_wallet("z0-test");
        let mut info = info_with_burn(&w, REGISTRY_BURN);
        info.fee_floor = Some(FEE_FLOOR);
        let need = REGISTRY_BURN + 400_000;
        let mut node = Resolving(getinfo(&info), json!({"found": false}));
        // A new wallet: its short address exists and is not usable, and there is nothing to pay with.
        assert_eq!(short_address_state(&w, &mut node).unwrap(), ShortState::NotRegistered);
        assert_eq!(auto_register_when_funded(&w, &mut node).unwrap(), None);
        *w.scan_mut() = final_payment_notes(&[need - 1, need - 1]);
        assert_eq!(auto_register_when_funded(&w, &mut node).unwrap(), None);
        // The first receipt that covers burn and floor in one note.
        *w.scan_mut() = final_payment_notes(&[need - 1, need]);
        let (req, opts, burn) = auto_register_when_funded(&w, &mut node).unwrap().unwrap();
        assert_eq!((req.recipient, req.amount, req.fee, opts, burn), (w.capability().to_vec(), 0, 0, SendOptions { tag: NO_SUBADDRESS_TAG, register: true, others: vec![] }, REGISTRY_BURN));
        // Not while a payment of the wallet waits to be mined (it may be the registration).
        let mut scan = final_payment_notes(&[need]);
        scan.pending.push(PendingSpend {
            id: "p".into(),
            inputs: vec![],
            nullifiers: vec![],
            outputs: vec![],
            amount: 0,
            fee: 0,
            change: 0,
            to: "self".into(),
            reference_height: 0,
            valid_until_height: 99,
            created_unix: 0,
            mined_height: None,
            registration: true,
        });
        *w.scan_mut() = scan;
        assert_eq!(auto_register_when_funded(&w, &mut node).unwrap(), None);
        *w.scan_mut() = final_payment_notes(&[need]);

        // Registered: nothing to send. Usable once settled or final.
        for (answer, state) in [
            (json!({"found": true, "final": false, "capability": w.capability_hex()}), ShortState::Confirming),
            (json!({"found": true, "settled": true, "final": false, "capability": w.capability_hex()}), ShortState::Usable),
            (json!({"found": true, "final": true, "capability": w.capability_hex()}), ShortState::Usable),
        ] {
            let mut node = Resolving(getinfo(&info), answer);
            assert_eq!(auto_register_when_funded(&w, &mut node).unwrap(), None);
            assert_eq!(short_address_state(&w, &mut node).unwrap(), state);
            assert!(state.registered());
        }
        // Another address under the handle is the node's error, not a state.
        let mut node = Resolving(getinfo(&info), json!({"found": true, "final": true, "capability": "00"}));
        assert!(short_address_state(&w, &mut node).is_err());
        // A node with another burn than the profile's is refused.
        let mut node = Resolving(getinfo(&info_with_burn(&w, REGISTRY_BURN * 2)), json!({"found": false}));
        assert!(auto_register_when_funded(&w, &mut node).is_err());
        // A network without a registry has no short address.
        let mut dev = v3_wallet("z0-dev");
        *dev.scan_mut() = final_payment_notes(&[need]);
        let mut plain = info_with_burn(&dev, 0);
        plain.registry_burn = None;
        let mut node = Resolving(getinfo(&plain), json!({"found": false}));
        assert_eq!(short_address_state(&dev, &mut node).unwrap(), ShortState::Unsupported);
        assert_eq!(auto_register_when_funded(&dev, &mut node).unwrap(), None);
    }

    #[test]
    fn fee_tiers() {
        assert_eq!(parse_fee("").unwrap(), 0);
        assert_eq!(parse_fee("Normal").unwrap(), 10_000);
        assert_eq!(parse_fee("high").unwrap(), 100_000);
        assert_eq!(parse_fee("0.00001").unwrap(), 1_000);
        assert_eq!(parse_fee("0.00000003").unwrap(), 3);
        assert!(parse_fee("cheap").is_err());
        assert!(FEE_TIERS.iter().all(|(n, a)| standard_fee(n) == Some(*a) && is_standard_fee(*a)));
        assert!(!is_standard_fee(3));
        assert!(FEE_TIERS.windows(2).all(|w| w[0].1 < w[1].1));
    }
}
