//! Subaddresses: many z0 addresses from one wallet, found with one trial decryption per output.
//!
//! A z0 address is a `RecipientCapability`: the chain id, the owner-key binding
//! `SHA3-512(ML-DSA-87 public key)`, the nullifier-secret binding `H(chain, nf)` and the
//! ML-KEM-1024 public key. A payment output's encrypted note opening carries all three bindings
//! (`NoteOpening::private_opening_bytes`: owner binding, nullifier binding and the KEM key
//! binding), and the commitment commits to them.
//!
//! Scheme: subaddress `i >= 1` keeps the wallet's ML-KEM key and ML-DSA owner key and changes
//! only the nullifier secret:
//!
//! ```text
//! nf_i = SHAKE256( u32be(len D) || D || u32be(4) || u32be(i) || u32be(32) || nf_0 )[..32]
//!        D = "z0.wallet.subaddress.nullifier-secret.v1"
//! capability_i = RecipientCapability::new(chain, owner_pk, kem_pk, nf_i)
//! ```
//!
//! Index 0 is the wallet's primary address (`nf_0` itself), so existing wallets get
//! subaddresses without any change to their keys.
//!
//! * Scan cost: every output is decapsulated once with the single ML-KEM key, whatever the
//!   number of subaddresses. The decrypted opening names its nullifier binding, which selects
//!   the subaddress (a map lookup), and the full `NoteOpening::recover_recipient` check then runs
//!   against that subaddress's capability and `nf_i`.
//! * Distinguishable payments: `H(chain, nf_i)` differs per index, so two customers' payments
//!   are told apart after decryption, and their notes have different nullifier secrets.
//! * Spending: the owner key is shared, so one ML-DSA key signs for every subaddress; the input
//!   witness uses `nf_i`. Change always goes to the primary address.
//! * Linkability (what is and is not proven): two subaddresses share the ML-KEM public key and
//!   the owner binding, so anyone who sees both address strings can tell they belong to one
//!   wallet. Payment outputs on chain carry only a commitment and an ML-KEM ciphertext; neither
//!   names the key or the bindings, so payments to different subaddresses are not linkable
//!   from chain data (to the extent that ML-KEM ciphertexts do not reveal their public key and
//!   the commitment hides its opening, and, today, subject to the proofs not being
//!   zero-knowledge, docs/privacy.md). Reward notes are different: a coinbase publishes the
//!   payout capability in full, so rewards paid to several subaddresses of one wallet are
//!   linkable on chain through the shared KEM key and owner binding.
//! * Watch-only: a full view key (KEM seed, `nf_0` and the owner public key) derives new
//!   subaddresses without the spending key; an incoming-only view key cannot (it lacks `nf_0`)
//!   and watches the addresses listed in it.
//!
//! # Note version 3: tags
//!
//! On a chain with note version 3 the wallet has one capability (version 3) and a subaddress is
//! a 4-byte tag in the note opening, which only the sender and the recipient see:
//!
//! ```text
//! k      = SHAKE256( framed "z0.wallet.subaddress.tag-key.v1", KEM seed )[..32]
//! tag_i  = PRP_k(i)        i >= 1; a 32-bit Feistel permutation, 8 rounds of SHAKE256
//! ```
//!
//! Index 0 has no tag (the zero tag). An index whose tag would be zero is skipped. The address
//! of subaddress `i` is the wallet's short address with `tag_i` (docs/short-addresses.md), so
//! the capability must be registered before subaddresses can be paid. Every note of the wallet
//! has the same nullifier secret; the tag only says whom to credit. The permutation is
//! invertible, so a scan reads the index from the tag with no lookup, and anyone holding the
//! KEM seed (a view key of either level) can do the same. Two tags of one wallet look unrelated
//! to someone who does not have the key; the handle they share does link them.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use z0_crypto::RecipientKey;
use z0_relation::{NoteOpening, NullifierSecret, RecipientCapability, RecoveryContext, WalletKeys};
use zeroize::Zeroizing;

use crate::recovery::shake_framed;
use crate::WalletError;

const NF_DOMAIN: &[u8] = b"z0.wallet.subaddress.nullifier-secret.v1";
const TAG_KEY_DOMAIN: &[u8] = b"z0.wallet.subaddress.tag-key.v1";
const TAG_ROUND_DOMAIN: &[u8] = b"z0.wallet.subaddress.tag-round.v1";
const TAG_ROUNDS: u8 = 8;
/// Largest subaddress index.
pub const MAX_INDEX: u32 = 1 << 31;
/// Most subaddresses one wallet file keeps.
pub const MAX_ADDRESSES: usize = 100_000;
/// Unused indexes past the highest known subaddress that a scan also watches, so a wallet
/// restored from its phrase (which holds no subaddress list) re-finds payments to them. A
/// payment found there adds the subaddress to the wallet. Keep gaps below this when handing
/// out addresses.
pub const LOOKAHEAD: u32 = 50;

/// One generated subaddress, kept in the wallet file (encrypted payload).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressEntry {
    /// Derivation index, 1 or more.
    pub index: u32,
    /// Free text (customer id, "pool"...), may be empty.
    #[serde(default)]
    pub label: String,
    /// Hex `RecipientCapability` bytes (in a note version 3 wallet: the wallet's capability).
    pub capability: String,
    /// Hex subaddress tag (note version 3 wallets only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// The key of a wallet's subaddress tags (note version 3), from its ML-KEM seed.
pub struct TagKey(Zeroizing<[u8; 32]>);

impl TagKey {
    pub fn from_kem_seed(seed: &[u8]) -> Self {
        let mut k = Zeroizing::new([0u8; 32]);
        shake_framed(&[TAG_KEY_DOMAIN, seed], k.as_mut_slice());
        Self(k)
    }

    fn round(&self, round: u8, half: u16) -> u16 {
        let mut out = [0u8; 2];
        shake_framed(&[TAG_ROUND_DOMAIN, self.0.as_slice(), &[round], &half.to_be_bytes()], &mut out);
        u16::from_be_bytes(out)
    }

    /// `PRP_k(index)`: the tag of subaddress `index`. All zero for at most one index, which is
    /// then not a usable subaddress ([`TagKey::usable`]).
    pub fn tag(&self, index: u32) -> [u8; 4] {
        let (mut l, mut r) = ((index >> 16) as u16, index as u16);
        for i in 0..TAG_ROUNDS {
            (l, r) = (r, l ^ self.round(i, r));
        }
        (u32::from(l) << 16 | u32::from(r)).to_be_bytes()
    }

    /// The index whose tag is `tag` (the inverse permutation).
    pub fn index(&self, tag: [u8; 4]) -> u32 {
        let t = u32::from_be_bytes(tag);
        let (mut l, mut r) = ((t >> 16) as u16, t as u16);
        for i in (0..TAG_ROUNDS).rev() {
            (l, r) = (r ^ self.round(i, l), l);
        }
        u32::from(l) << 16 | u32::from(r)
    }

    /// Whether `index` can be a subaddress: 1 or more, below [`MAX_INDEX`], and its tag is not
    /// the zero tag (which means "no subaddress").
    pub fn usable(&self, index: u32) -> bool {
        (1..MAX_INDEX).contains(&index) && self.tag(index) != z0_relation::NO_SUBADDRESS_TAG
    }
}

/// The nullifier secret of subaddress `index` (index 0: a copy of the primary secret).
pub fn nullifier_secret(primary: &NullifierSecret, index: u32) -> NullifierSecret {
    let nf0 = primary.export_backup();
    if index == 0 {
        return NullifierSecret::from_backup(nf0);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    shake_framed(&[NF_DOMAIN, &index.to_be_bytes(), nf0.as_slice()], out.as_mut_slice());
    NullifierSecret::from_backup(out)
}

/// Capability of subaddress `index` from public keys and the primary nullifier secret.
pub fn capability(chain: [u8; 32], owner_public_key: &[u8], kem_public_key: &[u8], primary_nf: &NullifierSecret, index: u32) -> Result<RecipientCapability, WalletError> {
    RecipientCapability::new(chain, owner_public_key, kem_public_key, &nullifier_secret(primary_nf, index)).map_err(|e| WalletError::Keys(format!("capability: {e:?}")))
}

/// The spending keys of subaddress `index` (same ML-DSA and ML-KEM keys, `nf_index`).
pub fn keys(keys: &WalletKeys, index: u32) -> Result<WalletKeys, WalletError> {
    let ke = |e: z0_crypto::Error| WalletError::Keys(format!("{e:?}"));
    Ok(WalletKeys::from_parts(
        z0_crypto::AuthorizationKey::from_backup_seed(keys.authorization_key().export_backup_seed()).map_err(ke)?,
        RecipientKey::from_backup_seed(keys.recipient_key().export_backup_seed()).map_err(ke)?,
        nullifier_secret(keys.nullifier_secret(), index),
    ))
}

// Note opening bytes (RecipientV2 and V3 framing, `NoteOpening::private_opening_bytes`).

/// Public fields of a payment opening (note version 2 or 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningFields {
    pub chain_id: [u8; 32],
    pub creation_version: u32,
    pub asset_id: [u8; 32],
    pub amount: u64,
    pub owner_key_binding: [u8; 64],
    pub nullifier_secret_binding: [u8; 64],
    pub encryption_key_binding: [u8; 64],
    /// 2 or 3.
    pub note_version: u16,
    /// The subaddress tag of a version 3 opening (all zero: none, and always in version 2).
    pub tag: [u8; 4],
}

const OPENING_DOMAIN: &[u8] = b"z0.relation.note-opening.v2";
const COMMITMENT_DOMAIN: &[u8] = b"z0.relation.note-commitment.v2";
const OPENING_V3_DOMAIN: &[u8] = b"z0.relation.note-opening.v3";
const COMMITMENT_V3_DOMAIN: &[u8] = b"z0.relation.note-commitment.v3";

/// Parse the framed fields of an ordinary payment opening: version 2 (12 fields, the last the
/// payment policy byte 0) or version 3 (a 13th field, the 4-byte tag). Bond openings and other
/// encodings are refused.
pub fn parse_opening(bytes: &[u8]) -> Option<OpeningFields> {
    if bytes.len() > z0_relation::MAX_RECIPIENT_OPENING_BYTES {
        return None;
    }
    let mut fields: Vec<&[u8]> = Vec::with_capacity(13);
    let mut at = 0usize;
    while at < bytes.len() {
        let len = u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
        fields.push(bytes.get(at + 4..(at + 4).checked_add(len)?)?);
        at += 4 + len;
    }
    let v2 = fields.len() == 12 && fields[0] == OPENING_DOMAIN && fields[1] == [0, 2];
    let v3 = fields.len() == 13 && fields[0] == OPENING_V3_DOMAIN && fields[1] == [0, 3] && fields[12].len() == 4;
    if !(v2 || v3) || fields[11] != [0] || fields[9].len() != 32 || fields[10].len() != 32 {
        return None;
    }
    Some(OpeningFields {
        chain_id: fields[2].try_into().ok()?,
        creation_version: u32::from_be_bytes(fields[3].try_into().ok()?),
        asset_id: fields[4].try_into().ok()?,
        amount: u64::from_be_bytes(fields[5].try_into().ok()?),
        owner_key_binding: fields[6].try_into().ok()?,
        nullifier_secret_binding: fields[7].try_into().ok()?,
        encryption_key_binding: fields[8].try_into().ok()?,
        note_version: if v3 { 3 } else { 2 },
        tag: if v3 { fields[12].try_into().ok()? } else { [0; 4] },
    })
}

/// The note commitment of opening bytes: `SHA3-512` over the length-framed domain
/// `z0.relation.note-commitment.v2` (`.v3` for a version 3 opening) and the opening
/// (`NoteOpening::commitment`; a test checks they agree). Needs no secret.
pub fn opening_commitment(bytes: &[u8]) -> [u8; 64] {
    let v3 = bytes.get(4..4 + OPENING_V3_DOMAIN.len()) == Some(OPENING_V3_DOMAIN);
    let domain = if v3 { COMMITMENT_V3_DOMAIN } else { COMMITMENT_DOMAIN };
    let mut h = Sha3_512::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain);
    h.update((bytes.len() as u32).to_be_bytes());
    h.update(bytes);
    h.finalize().into()
}

/// Whether `bytes` is a payment opening to `cap` that recomputes to `commitment`. Needs no
/// secret: this is what a watch-only wallet and a payment-proof verifier check.
pub fn opening_pays(bytes: &[u8], cap: &RecipientCapability, commitment: &[u8; 64]) -> Option<OpeningFields> {
    let f = parse_opening(bytes)?;
    let ok = f.chain_id == cap.chain_id()
        && f.owner_key_binding == cap.owner_key_binding()
        && f.nullifier_secret_binding == cap.nullifier_secret_binding()
        && f.encryption_key_binding == cap.encryption_key_binding()
        && opening_commitment(bytes) == *commitment;
    ok.then_some(f)
}

// The set of identities one wallet scans for.

/// One address of this wallet: index, capability and (if known) its nullifier secret.
pub struct Ident {
    pub index: u32,
    pub capability: RecipientCapability,
    pub nullifier: Option<NullifierSecret>,
}

/// What trial decryption needs: the ML-KEM key and every address, keyed by nullifier binding.
pub struct ViewSet {
    pub kem: RecipientKey,
    pub idents: BTreeMap<[u8; 64], Ident>,
    /// A note version 3 wallet: its one capability is the only entry of `idents`, and the tag
    /// of an opening selects the subaddress.
    pub tags: Option<TagView>,
}

/// The tag key of a note version 3 wallet and the highest index a scan attributes (known
/// subaddresses and the lookahead window). A tag outside it credits the primary address.
pub struct TagView {
    pub key: TagKey,
    pub top: u32,
}

impl ViewSet {
    /// The scan set of a wallet with its spending keys: [`ViewSet::from_keys`], or for a note
    /// version 3 wallet its one capability and the tag key.
    pub fn for_wallet(wallet: &crate::Wallet, keys: &WalletKeys) -> Result<Self, WalletError> {
        if !wallet.is_tagged() {
            return Self::from_keys(wallet.chain_id(), keys, wallet.addresses());
        }
        if !wallet.owns(keys)? {
            return Err(WalletError::Keys("keys do not belong to this wallet".into()));
        }
        let cap = RecipientCapability::from_bytes(wallet.capability(), wallet.chain_id()).map_err(|e| WalletError::Keys(format!("capability: {e:?}")))?;
        let seed = keys.recipient_key().export_backup_seed();
        let kem = RecipientKey::from_backup_seed(keys.recipient_key().export_backup_seed()).map_err(|e| WalletError::Keys(format!("{e:?}")))?;
        let top = wallet.addresses().iter().map(|a| a.index).max().unwrap_or(0).saturating_add(LOOKAHEAD).min(MAX_INDEX - 1);
        let mut idents = BTreeMap::new();
        idents.insert(cap.nullifier_secret_binding(), Ident { index: 0, capability: cap, nullifier: Some(nullifier_secret(keys.nullifier_secret(), 0)) });
        Ok(Self { kem, idents, tags: Some(TagView { key: TagKey::from_kem_seed(seed.as_slice()), top }) })
    }

    /// The identity that owns notes credited to `index` (a note version 3 wallet has one).
    pub fn ident_for(&self, index: u32) -> Option<&Ident> {
        match &self.tags {
            Some(_) => self.idents.values().next(),
            None => self.idents.values().find(|i| i.index == index),
        }
    }

    /// From the unsealed spending keys and the wallet's subaddress list. Each stored
    /// capability is re-derived and must match.
    pub fn from_keys(chain: [u8; 32], keys: &WalletKeys, addresses: &[AddressEntry]) -> Result<Self, WalletError> {
        let kem = RecipientKey::from_backup_seed(keys.recipient_key().export_backup_seed()).map_err(|e| WalletError::Keys(format!("{e:?}")))?;
        let owner = keys.authorization_key().public_key();
        let kem_pk = keys.recipient_key().public_key();
        let mut idents = BTreeMap::new();
        let top = addresses.iter().map(|a| a.index).max().unwrap_or(0);
        let ahead = top + 1..=top.saturating_add(LOOKAHEAD).min(MAX_INDEX - 1);
        for index in std::iter::once(0).chain(addresses.iter().map(|a| a.index)).chain(ahead) {
            let cap = capability(chain, &owner, &kem_pk, keys.nullifier_secret(), index)?;
            if index > 0 && index <= top {
                let stored = addresses.iter().find(|a| a.index == index).map(|a| a.capability.as_str());
                if stored != Some(hex::encode(cap.to_bytes()).as_str()) {
                    return Err(WalletError::Format(format!("subaddress {index} does not match this wallet's keys")));
                }
            }
            idents.insert(cap.nullifier_secret_binding(), Ident { index, capability: cap, nullifier: Some(nullifier_secret(keys.nullifier_secret(), index)) });
        }
        Ok(Self { kem, idents, tags: None })
    }

    /// Open one payment output with the KEM key and attribute it: `(index, opening bytes,
    /// fields, the verified NoteOpening when the nullifier secret is known)`.
    #[allow(clippy::type_complexity)]
    pub fn open_output(
        &self,
        statement: &z0_relation::PaymentStatement,
        j: usize,
        tag: [u8; 32],
    ) -> Option<(u32, Zeroizing<Vec<u8>>, OpeningFields, Option<NoteOpening>)> {
        let out = statement.outputs.get(j)?;
        if statement.validation_tag != tag {
            return None;
        }
        let ctx = z0_relation::output_encryption_context(statement.chain_id, statement.protocol_version, tag, j as u32, &out.commitment).ok()?;
        let plain = self.kem.open(&ctx, &out.envelope).ok()?;
        let f = parse_opening(&plain)?;
        let id = self.idents.get(&f.nullifier_secret_binding)?;
        opening_pays(&plain, &id.capability, &out.commitment)?;
        if f.creation_version != statement.protocol_version {
            return None;
        }
        let verified = match &id.nullifier {
            Some(nf) => {
                let rc = RecoveryContext { chain_id: statement.chain_id, creation_version: statement.protocol_version, expected_commitment: out.commitment };
                Some(NoteOpening::recover_recipient(&plain, &rc, &id.capability, nf).ok()?)
            }
            None => None,
        };
        let index = match &self.tags {
            Some(t) if f.note_version == 3 && f.tag != z0_relation::NO_SUBADDRESS_TAG => Some(t.key.index(f.tag)).filter(|i| (1..=t.top).contains(i)).unwrap_or(0),
            _ => id.index,
        };
        Some((index, plain, f, verified))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_core::Amount;
    use z0_relation::{NoteParameters, NotePolicy, NATIVE_ASSET_ID};

    const CHAIN: [u8; 32] = *b"z0-dev\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    fn note_to(cap: &RecipientCapability, amount: u64) -> NoteOpening {
        NoteOpening::new_recipient(
            NoteParameters { chain_id: CHAIN, creation_version: 1, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(amount), serial: [3; 32], policy: NotePolicy::Payment },
            cap,
            [4; 32],
        )
        .unwrap()
    }

    #[test]
    fn subaddresses_share_kem_and_owner_but_not_nullifier() {
        let k = WalletKeys::generate().unwrap();
        let primary = k.recipient_capability(CHAIN).unwrap();
        let (pk, kem) = (k.authorization_key().public_key(), k.recipient_key().public_key());
        assert!(capability(CHAIN, &pk, &kem, k.nullifier_secret(), 0).unwrap() == primary, "index 0 is the primary address");
        let s1 = capability(CHAIN, &pk, &kem, k.nullifier_secret(), 1).unwrap();
        let s2 = capability(CHAIN, &pk, &kem, k.nullifier_secret(), 2).unwrap();
        assert_eq!(s1.recipient_public_key(), primary.recipient_public_key());
        assert_eq!(s1.owner_key_binding(), primary.owner_key_binding());
        assert_ne!(s1.nullifier_secret_binding(), primary.nullifier_secret_binding());
        assert_ne!(s1.nullifier_secret_binding(), s2.nullifier_secret_binding());
        // Deterministic.
        assert!(capability(CHAIN, &pk, &kem, k.nullifier_secret(), 1).unwrap() == s1);
        // The derived keys own the subaddress.
        assert!(keys(&k, 2).unwrap().recipient_capability(CHAIN).unwrap() == s2);
    }

    #[test]
    fn commitment_and_parse_agree_with_the_relation() {
        let k = WalletKeys::generate().unwrap();
        let cap = k.recipient_capability(CHAIN).unwrap();
        let o = note_to(&cap, 77);
        let bytes = o.private_opening_bytes();
        assert_eq!(opening_commitment(&bytes), o.commitment());
        let f = opening_pays(&bytes, &cap, &o.commitment()).unwrap();
        assert_eq!((f.amount, f.creation_version), (77, 1));
        let other = WalletKeys::generate().unwrap().recipient_capability(CHAIN).unwrap();
        assert!(opening_pays(&bytes, &other, &o.commitment()).is_none());
        let mut t = bytes.to_vec();
        let n = t.len();
        t[n - 10] ^= 1;
        assert!(opening_pays(&t, &cap, &o.commitment()).is_none(), "tampered blinding");
        assert!(parse_opening(&[0, 0, 0, 1]).is_none());
    }

    #[test]
    fn tags_are_a_permutation_keyed_by_the_kem_seed() {
        let key = TagKey::from_kem_seed(&[7; 64]);
        let mut seen = std::collections::BTreeSet::new();
        for i in (0..2_000u32).chain([65_535, 65_536, 1 << 20, MAX_INDEX - 1, u32::MAX]) {
            let t = key.tag(i);
            assert_eq!(key.index(t), i, "the inverse finds the index");
            assert!(seen.insert(t), "no two indexes share a tag");
        }
        assert_eq!(key.tag(5), TagKey::from_kem_seed(&[7; 64]).tag(5), "deterministic");
        assert_ne!(key.tag(5), TagKey::from_kem_seed(&[8; 64]).tag(5), "another wallet, another tag");
        // Neighbouring indexes do not give neighbouring tags.
        let d = u32::from_be_bytes(key.tag(2)) ^ u32::from_be_bytes(key.tag(3));
        assert!(d.count_ones() >= 4, "{d:08x}");
        assert!(key.usable(1) && !key.usable(0) && !key.usable(MAX_INDEX));
        // The one index whose tag is zero is not a subaddress.
        let zero = key.index([0; 4]);
        assert_eq!(key.tag(zero), [0; 4]);
        assert!(!key.usable(zero));
    }

    #[test]
    fn version_3_openings_carry_the_tag() {
        let k = WalletKeys::generate().unwrap();
        let cap = k.recipient_capability_v3(CHAIN, None).unwrap();
        let p = NoteParameters { chain_id: CHAIN, creation_version: 1, asset_id: NATIVE_ASSET_ID, amount: Amount::from_atomic(9), serial: [3; 32], policy: NotePolicy::Payment };
        let o = NoteOpening::new_recipient_tagged(p, &cap, [4; 32], [1, 2, 3, 4]).unwrap();
        let bytes = o.private_opening_bytes();
        assert_eq!(opening_commitment(&bytes), o.commitment());
        let f = opening_pays(&bytes, &cap, &o.commitment()).unwrap();
        assert_eq!((f.amount, f.note_version, f.tag), (9, 3, [1, 2, 3, 4]));
        // A version 2 opening has no tag, and is not an opening of the version 3 commitment.
        let v2 = note_to(&k.recipient_capability(CHAIN).unwrap(), 9);
        let f2 = parse_opening(&v2.private_opening_bytes()).unwrap();
        assert_eq!((f2.note_version, f2.tag), (2, [0; 4]));
        assert_ne!(v2.commitment(), o.commitment());
    }
}
