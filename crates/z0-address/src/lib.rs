//! z0 addresses: the text form of a receive identity (`RecipientCapability`), used by the
//! wallet and by z0d for payout addresses.
//!
//! ```text
//! address  = hrp "1" data checksum                        (Bech32m, BIP-350; no length limit)
//! hrp      = "z0" (mainnet) | "z0t" (test networks) | "z0dev" (any other network name)
//! data     = 5-bit groups of F4Jumble(version || capability), zero padded (BIP-173 rules)
//! version  = 0x01
//! capability = the canonical `RecipientCapability::to_bytes()` (1789 bytes today: domain,
//!              version, chain id, two bindings and the 1568-byte ML-KEM-1024 public key)
//! ```
//!
//! A mainnet address is 2873 characters (`z01` + 2864 data + 6 checksum); a dev address 2876.
//! The length comes from the ML-KEM-1024 public key it carries.
//!
//! F4Jumble (ZIP-316, checked against its test vectors) makes every character depend on every
//! byte of the capability. Without it, the ends of an address are constant per network or
//! copyable from the victim's key seed `rho`, so a forged address could match the characters
//! people compare. Matching `k` characters of a given address costs about `2^(5k)` work.
//!
//! The Bech32m checksum catches every single-character error and every two-character error
//! less than 1023 positions apart (the generator's period). A corruption that passes it still
//! has to un-jumble to the exact version and domain header and pass
//! `RecipientCapability::from_bytes`, so it is refused with probability about `1 - 2^-350`.
//!
//! Addresses are encoded in lower case. Decoding accepts all-lower or all-upper case (QR
//! alphanumeric mode), refuses mixed case and ignores whitespace.
//!
//! [`short`] is the 62-character registry-handle form (docs/short-addresses.md); [`decode`]
//! refuses it with [`AddressError::ShortAddress`]. [`short_form`] is the display fingerprint:
//! the prefix and the first and last 8 characters.

use std::fmt;

use z0_relation::{RecipientCapability, RelationError};

pub mod short;

/// The version byte in front of the capability.
pub const ADDRESS_VERSION: u8 = 1;
/// Mainnet prefix.
pub const HRP_MAINNET: &str = "z0";
/// Test-network prefix (network names starting `z0-test`).
pub const HRP_TESTNET: &str = "z0t";
/// Any other network (development and private networks).
pub const HRP_DEV: &str = "z0dev";
/// Every prefix this wallet knows.
pub const KNOWN_HRPS: [&str; 3] = [HRP_MAINNET, HRP_TESTNET, HRP_DEV];
/// Longest address accepted (a QR code holds 4296 alphanumeric characters at version 40-L).
pub const MAX_ADDRESS_CHARS: usize = 4296;
/// Characters of each end shown by [`short_form`].
pub const SHORT_CHARS: usize = 8;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const CHECKSUM_CHARS: usize = 6;

/// Why an address was refused. The messages are for people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressError {
    Empty,
    TooLong,
    MixedCase,
    /// Not a z0 address at all (no `z0` prefix or no separator).
    WrongPrefix,
    /// A z0 address for another network (prefix or chain id).
    WrongNetwork { found: String },
    InvalidCharacter { position: usize },
    BadChecksum,
    UnsupportedVersion(u8),
    /// A well-formed short address ([`short`]): it names a capability in the chain's registry
    /// and does not contain one, so it cannot be decoded into a receive identity here.
    ShortAddress,
    /// Decoded, but not a valid receive identity.
    Invalid,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("address is empty"),
            Self::TooLong => write!(f, "address is longer than {MAX_ADDRESS_CHARS} characters"),
            Self::MixedCase => f.write_str("address mixes upper and lower case"),
            Self::WrongPrefix => f.write_str("not a z0 address (it must start with z0)"),
            Self::WrongNetwork { found } => write!(f, "address is for a different network ({found})"),
            Self::InvalidCharacter { position } => write!(f, "address has an invalid character at position {}", position + 1),
            Self::BadChecksum => f.write_str("address checksum is wrong (a typo, or the address is incomplete)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported address version {v}"),
            Self::ShortAddress => f.write_str("this is a short address; it is looked up in the address registry when a payment is sent to it, here only a full address works"),
            Self::Invalid => f.write_str("not a valid receive identity"),
        }
    }
}

impl std::error::Error for AddressError {}

/// The network name a chain id stands for (`chain_id_for_network` reversed: the bytes up to
/// the first zero).
pub fn network_of_chain(chain_id: &[u8; 32]) -> String {
    let n = chain_id.iter().position(|b| *b == 0).unwrap_or(32);
    String::from_utf8_lossy(&chain_id[..n]).into_owned()
}

/// The address prefix of a network name.
pub fn hrp_for_network(network: &str) -> &'static str {
    match network {
        "z0" | "z0-main" | "z0-mainnet" => HRP_MAINNET,
        n if n.starts_with("z0-test") => HRP_TESTNET,
        _ => HRP_DEV,
    }
}

/// The address prefix of a chain id.
pub fn hrp_for_chain(chain_id: &[u8; 32]) -> &'static str {
    hrp_for_network(&network_of_chain(chain_id))
}

/// Encode a capability for `chain_id` as a z0 address. The capability is fully checked first.
pub fn encode(capability: &[u8], chain_id: [u8; 32]) -> Result<String, AddressError> {
    let cap = RecipientCapability::from_bytes(capability, chain_id).map_err(cap_err(chain_id))?;
    Ok(encode_unchecked(&cap.to_bytes(), hrp_for_chain(&chain_id)))
}

/// Decode a z0 address for `chain_id`: checksum, prefix, version and a full
/// `RecipientCapability::from_bytes` check. Returns the canonical capability bytes.
pub fn decode(text: &str, chain_id: [u8; 32]) -> Result<Vec<u8>, AddressError> {
    let (hrp, payload) = decode_raw(text)?;
    let expected = hrp_for_chain(&chain_id);
    if hrp != expected {
        return Err(AddressError::WrongNetwork { found: describe(&hrp) });
    }
    let (&version, capability) = payload.split_first().ok_or(AddressError::Invalid)?;
    if version != ADDRESS_VERSION {
        return Err(AddressError::UnsupportedVersion(version));
    }
    let cap = RecipientCapability::from_bytes(capability, chain_id).map_err(cap_err(chain_id))?;
    Ok(cap.to_bytes())
}

/// Re-encode an address in canonical form (lower case, no whitespace) after a full check.
pub fn canonical(text: &str, chain_id: [u8; 32]) -> Result<String, AddressError> {
    decode(text, chain_id).map(|cap| encode_unchecked(&cap, hrp_for_chain(&chain_id)))
}

/// Whether `text` looks like a z0 address (starts with `z0`/`Z0` after whitespace) rather than
/// hex. Says nothing about validity.
pub fn looks_like_address(text: &str) -> bool {
    let t = text.trim_start();
    t.len() >= 2 && t[..2].eq_ignore_ascii_case("z0") && t.contains(['1'])
}

/// The display fingerprint of an address: `z0dev1abcdefgh...stuvwxyz` (prefix, first and last
/// [`SHORT_CHARS`] characters). Input that is not a plausible address is returned elided.
pub fn short_form(address: &str) -> String {
    let a = address.trim();
    let Some(sep) = a.rfind('1') else { return a.chars().take(2 * SHORT_CHARS).collect() };
    let data = &a[sep + 1..];
    if !data.is_ascii() || data.len() <= 2 * SHORT_CHARS {
        return a.to_string();
    }
    format!("{}{}\u{2026}{}", &a[..=sep], &data[..SHORT_CHARS], &data[data.len() - SHORT_CHARS..])
}

/// The address in upper case, for a QR code's alphanumeric mode (about 1.4x denser than byte
/// mode). Every Bech32 character is in the QR alphanumeric set.
pub fn qr_text(address: &str) -> String {
    address.trim().to_ascii_uppercase()
}

/// The address of capability bytes whose chain id can be read from their header, without
/// checking the rest (used for display only). `None` if the header is not a capability's.
pub fn display_address(capability: &[u8]) -> Option<String> {
    let chain = capability_chain(capability)?;
    Some(encode_unchecked(capability, hrp_for_chain(&chain)))
}

/// The chain id in a capability encoding's header (domain, version, chain frames).
fn capability_chain(bytes: &[u8]) -> Option<[u8; 32]> {
    fn frame(bytes: &[u8], at: usize) -> Option<(&[u8], usize)> {
        let n = u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
        Some((bytes.get(at + 4..at.checked_add(4 + n)?)?, at + 4 + n))
    }
    let (domain, at) = frame(bytes, 0)?;
    let (version, at) = frame(bytes, at)?;
    let (chain, _) = frame(bytes, at)?;
    (domain.starts_with(b"z0.") && version.len() == 2).then_some(())?;
    chain.try_into().ok()
}

/// "a dev network address" and so on, for errors.
fn describe(hrp: &str) -> String {
    let kind = match hrp {
        HRP_MAINNET => "mainnet",
        HRP_TESTNET => "test-network",
        _ => "development-network",
    };
    format!("a {kind} address, {hrp}1\u{2026}")
}

fn cap_err(chain_id: [u8; 32]) -> impl Fn(RelationError) -> AddressError {
    move |e| match e {
        RelationError::ChainMismatch => AddressError::WrongNetwork { found: format!("not for {}", network_of_chain(&chain_id)) },
        _ => AddressError::Invalid,
    }
}

/// Bech32m-encode `version || capability`, jumbled, under `hrp`.
pub fn encode_unchecked(capability: &[u8], hrp: &str) -> String {
    let mut payload = Vec::with_capacity(1 + capability.len());
    payload.push(ADDRESS_VERSION);
    payload.extend_from_slice(capability);
    let jumbled = f4jumble::jumble(&payload).expect("a capability is longer than F4Jumble's minimum");
    bech32m_encode(hrp, &to_5bit(&jumbled))
}

/// Checksum, case and charset checks, then the un-jumbled payload under its prefix.
fn decode_raw(text: &str) -> Result<(String, Vec<u8>), AddressError> {
    let (hrp, bytes) = decode_bech32(text)?;
    if short::is_short_payload(&bytes) {
        return Err(AddressError::ShortAddress);
    }
    let payload = f4jumble::unjumble(&bytes).ok_or(AddressError::Invalid)?;
    Ok((hrp, payload))
}

/// Checksum, case and charset checks, then the Bech32m payload bytes under their prefix (a long
/// address's are still jumbled; a short address's are `version || handle [|| tag]`).
fn decode_bech32(text: &str) -> Result<(String, Vec<u8>), AddressError> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(AddressError::Empty);
    }
    if compact.len() > MAX_ADDRESS_CHARS {
        return Err(AddressError::TooLong);
    }
    if !compact.is_ascii() {
        return Err(AddressError::WrongPrefix);
    }
    let (lower, upper) = (compact.bytes().any(|b| b.is_ascii_lowercase()), compact.bytes().any(|b| b.is_ascii_uppercase()));
    if lower && upper {
        return Err(AddressError::MixedCase);
    }
    let s = compact.to_ascii_lowercase();
    let sep = s.rfind('1').ok_or(AddressError::WrongPrefix)?;
    let (hrp, data) = (&s[..sep], &s[sep + 1..]);
    if !hrp.starts_with("z0") || !hrp.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(AddressError::WrongPrefix);
    }
    if data.len() < CHECKSUM_CHARS {
        return Err(AddressError::BadChecksum);
    }
    let mut values = Vec::with_capacity(data.len());
    for (i, b) in data.bytes().enumerate() {
        let v = CHARSET.iter().position(|c| *c == b).ok_or(AddressError::InvalidCharacter { position: sep + 1 + i })?;
        values.push(v as u8);
    }
    if polymod_with_hrp(hrp, &values) != BECH32M_CONST {
        return Err(AddressError::BadChecksum);
    }
    if !KNOWN_HRPS.contains(&hrp) {
        return Err(AddressError::WrongNetwork { found: format!("unknown prefix {hrp}") });
    }
    let bytes = from_5bit(&values[..values.len() - CHECKSUM_CHARS]).ok_or(AddressError::Invalid)?;
    Ok((hrp.to_string(), bytes))
}

fn polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> impl Iterator<Item = u8> + '_ {
    hrp.bytes().map(|b| b >> 5).chain(std::iter::once(0)).chain(hrp.bytes().map(|b| b & 31))
}

fn polymod_with_hrp(hrp: &str, values: &[u8]) -> u32 {
    polymod(hrp_expand(hrp).chain(values.iter().copied()))
}

fn bech32m_encode(hrp: &str, data: &[u8]) -> String {
    let pm = polymod(hrp_expand(hrp).chain(data.iter().copied()).chain([0u8; CHECKSUM_CHARS])) ^ BECH32M_CONST;
    let checksum = (0..CHECKSUM_CHARS).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8);
    let mut s = String::with_capacity(hrp.len() + 1 + data.len() + CHECKSUM_CHARS);
    s.push_str(hrp);
    s.push('1');
    s.extend(data.iter().copied().chain(checksum).map(|v| CHARSET[v as usize] as char));
    s
}

/// 8-bit bytes to 5-bit groups, zero padded.
fn to_5bit(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

/// 5-bit groups to bytes; refuses more than 4 padding bits or non-zero padding (BIP-173).
fn from_5bit(values: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for v in values {
        acc = ((acc << 5) | u32::from(*v)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    (bits < 5 && (acc << (8 - bits)) & 0xff == 0).then_some(out)
}

/// F4Jumble from ZIP-316 ("Unified Addresses and Unified Viewing Keys", section "Jumbling"),
/// with its BLAKE2b personalizations, so the published test vectors apply.
pub mod f4jumble {
    use blake2b_simd::{Params, OUTBYTES};

    /// Shortest and longest messages F4Jumble is defined for.
    pub const MIN_LEN: usize = 48;
    pub const MAX_LEN: usize = 4_194_368;

    fn h(i: u8, right: &[u8], left_len: usize) -> blake2b_simd::Hash {
        let mut personal = [0u8; 16];
        personal[..13].copy_from_slice(b"UA_F4Jumble_H");
        personal[13] = i;
        Params::new().hash_length(left_len).personal(&personal).hash(right)
    }

    fn g_xor(i: u8, left: &[u8], right: &mut [u8]) {
        for (j, chunk) in right.chunks_mut(OUTBYTES).enumerate() {
            let mut personal = [0u8; 16];
            personal[..13].copy_from_slice(b"UA_F4Jumble_G");
            personal[13] = i;
            personal[14..16].copy_from_slice(&(j as u16).to_le_bytes());
            let hash = Params::new().hash_length(OUTBYTES).personal(&personal).hash(left);
            chunk.iter_mut().zip(hash.as_bytes()).for_each(|(r, k)| *r ^= k);
        }
    }

    fn h_xor(i: u8, left: &mut [u8], right: &[u8]) {
        let hash = h(i, right, left.len());
        left.iter_mut().zip(hash.as_bytes()).for_each(|(l, k)| *l ^= k);
    }

    fn split(m: &mut [u8]) -> (&mut [u8], &mut [u8]) {
        let left_len = OUTBYTES.min(m.len() / 2);
        m.split_at_mut(left_len)
    }

    /// `F4Jumble(M)`; `None` outside `MIN_LEN..=MAX_LEN`.
    pub fn jumble(message: &[u8]) -> Option<Vec<u8>> {
        if !(MIN_LEN..=MAX_LEN).contains(&message.len()) {
            return None;
        }
        let mut m = message.to_vec();
        let (a, b) = split(&mut m);
        g_xor(0, a, b); // x = b ^ G0(a)
        h_xor(0, a, b); // y = a ^ H0(x)
        g_xor(1, a, b); // d = x ^ G1(y)
        h_xor(1, a, b); // c = y ^ H1(d)
        Some(m)
    }

    /// `F4Jumble^-1(M)`; `None` outside `MIN_LEN..=MAX_LEN`.
    pub fn unjumble(message: &[u8]) -> Option<Vec<u8>> {
        if !(MIN_LEN..=MAX_LEN).contains(&message.len()) {
            return None;
        }
        let mut m = message.to_vec();
        let (c, d) = split(&mut m);
        h_xor(1, c, d);
        g_xor(1, c, d);
        h_xor(0, c, d);
        g_xor(0, c, d);
        Some(m)
    }
}

/// Plain Bech32m strings with long payloads and no jumbling, for z0 strings that are not
/// addresses (payment proofs `z0pay1...`). Same checksum, charset, case and padding rules as
/// addresses; the human-readable part must equal `hrp`.
pub mod raw {
    use super::*;

    /// Bech32m of `bytes` under `hrp`.
    pub fn encode(hrp: &str, bytes: &[u8]) -> String {
        bech32m_encode(hrp, &to_5bit(bytes))
    }

    /// Decode a Bech32m string with prefix `hrp` and at most `max_chars` characters
    /// (whitespace ignored, all lower or all upper case).
    pub fn decode(text: &str, hrp: &str, max_chars: usize) -> Result<Vec<u8>, AddressError> {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.is_empty() {
            return Err(AddressError::Empty);
        }
        if compact.len() > max_chars {
            return Err(AddressError::TooLong);
        }
        if !compact.is_ascii() {
            return Err(AddressError::WrongPrefix);
        }
        if compact.bytes().any(|b| b.is_ascii_lowercase()) && compact.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(AddressError::MixedCase);
        }
        let s = compact.to_ascii_lowercase();
        let sep = s.rfind('1').ok_or(AddressError::WrongPrefix)?;
        let (h, data) = (&s[..sep], &s[sep + 1..]);
        if h != hrp {
            return Err(AddressError::WrongPrefix);
        }
        if data.len() < CHECKSUM_CHARS {
            return Err(AddressError::BadChecksum);
        }
        let mut values = Vec::with_capacity(data.len());
        for (i, b) in data.bytes().enumerate() {
            let v = CHARSET.iter().position(|c| *c == b).ok_or(AddressError::InvalidCharacter { position: sep + 1 + i })?;
            values.push(v as u8);
        }
        if polymod_with_hrp(h, &values) != BECH32M_CONST {
            return Err(AddressError::BadChecksum);
        }
        from_5bit(&values[..values.len() - CHECKSUM_CHARS]).ok_or(AddressError::Invalid)
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn round_trip_and_refusals() {
            let data: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();
            let s = super::encode("z0pay", &data);
            assert!(s.starts_with("z0pay1"));
            assert_eq!(super::decode(&s, "z0pay", 8192).unwrap(), data);
            assert_eq!(super::decode(&s.to_uppercase(), "z0pay", 8192).unwrap(), data);
            assert!(super::decode(&s, "z0dev", 8192).is_err());
            assert!(super::decode(&s, "z0pay", 100).is_err());
            let mut t = s.into_bytes();
            let n = t.len() / 2;
            t[n] = if t[n] == b'q' { b'p' } else { b'q' };
            assert!(super::decode(std::str::from_utf8(&t).unwrap(), "z0pay", 8192).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain_id_for_network(network: &str) -> [u8; 32] {
        let mut id = [0u8; 32];
        let n = network.len().min(32);
        id[..n].copy_from_slice(&network.as_bytes()[..n]);
        id
    }
    use serde::Deserialize;
    use z0_relation::WalletKeys;

    fn cap(network: &str) -> Vec<u8> {
        WalletKeys::generate().unwrap().recipient_capability(chain_id_for_network(network)).unwrap().to_bytes()
    }

    #[derive(Deserialize)]
    struct Vectors {
        f4jumble: Vec<JumbleVector>,
        addresses: Vec<AddressVector>,
        invalid: Vec<InvalidVector>,
    }
    #[derive(Deserialize)]
    struct JumbleVector {
        normal: String,
        jumbled: String,
    }
    #[derive(Deserialize)]
    struct AddressVector {
        network: String,
        capability: String,
        address: String,
        short: String,
    }
    #[derive(Deserialize)]
    struct InvalidVector {
        network: String,
        address: String,
        error: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../testdata/address-vectors.json")).unwrap()
    }

    #[test]
    fn f4jumble_spec_vectors() {
        for v in vectors().f4jumble {
            let (n, j) = (hex::decode(&v.normal).unwrap(), hex::decode(&v.jumbled).unwrap());
            assert_eq!(f4jumble::jumble(&n).unwrap(), j, "jumble of {} bytes", n.len());
            assert_eq!(f4jumble::unjumble(&j).unwrap(), n);
        }
        assert!(f4jumble::jumble(&[0u8; 47]).is_none());
        assert!(f4jumble::unjumble(&[0u8; 47]).is_none());
    }

    #[test]
    fn f4jumble_matches_the_zcash_crate() {
        // Our implementation against librustzcash's (dev-dependency) at every length up to a
        // few blocks past 2 * 64 and at the address payload length.
        let mut seed = 7u32;
        for len in (48..400).chain([1798, 2049, 4096]) {
            let m: Vec<u8> = (0..len)
                .map(|_| {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    (seed >> 16) as u8
                })
                .collect();
            let ours = f4jumble::jumble(&m).unwrap();
            assert_eq!(ours, ::f4jumble::f4jumble(&m).unwrap(), "length {len}");
            assert_eq!(f4jumble::unjumble(&ours).unwrap(), m);
        }
    }

    #[test]
    fn address_vectors() {
        let v = vectors();
        assert!(v.addresses.len() >= 3);
        for a in &v.addresses {
            let chain = chain_id_for_network(&a.network);
            let c = hex::decode(&a.capability).unwrap();
            assert_eq!(encode(&c, chain).unwrap(), a.address, "{}", a.network);
            assert_eq!(decode(&a.address, chain).unwrap(), c);
            assert_eq!(short_form(&a.address), a.short);
            assert!(a.address.starts_with(&format!("{}1", hrp_for_network(&a.network))));
        }
        for bad in &v.invalid {
            let e = decode(&bad.address, chain_id_for_network(&bad.network)).unwrap_err();
            assert_eq!(format!("{e:?}"), bad.error, "{}", bad.address.get(..20).unwrap_or(""));
        }
    }

    #[test]
    fn round_trip_and_length() {
        for (net, hrp) in [("z0", "z0"), ("z0-dev", "z0dev"), ("z0-test", "z0t"), ("z0-other", "z0dev")] {
            let chain = chain_id_for_network(net);
            let c = cap(net);
            assert_eq!(c.len(), 1789);
            let a = encode(&c, chain).unwrap();
            assert!(a.starts_with(&format!("{hrp}1")), "{a:.10}");
            assert_eq!(a.len(), hrp.len() + 1 + 2864 + 6);
            assert!(a.len() <= MAX_ADDRESS_CHARS);
            assert_eq!(a, a.to_ascii_lowercase());
            assert_eq!(decode(&a, chain).unwrap(), c);
            assert_eq!(canonical(&a, chain).unwrap(), a);
            assert_eq!(display_address(&c).as_deref(), Some(a.as_str()));
            assert!(looks_like_address(&a));
            let s = short_form(&a);
            assert!(s.starts_with(&format!("{hrp}1")) && s.contains('\u{2026}') && a.ends_with(&s[s.len() - SHORT_CHARS..]));
        }
        assert_eq!(network_of_chain(&chain_id_for_network("z0-dev")), "z0-dev");
        assert!(!looks_like_address("0b30557c"));
    }

    #[test]
    fn case_and_whitespace() {
        let chain = chain_id_for_network("z0-dev");
        let c = cap("z0-dev");
        let a = encode(&c, chain).unwrap();
        // Upper case (QR) is accepted.
        assert_eq!(decode(&qr_text(&a), chain).unwrap(), c);
        // Mixed case is refused, wherever the odd character is.
        let mut mixed = a.clone().into_bytes();
        let i = mixed.iter().rposition(u8::is_ascii_lowercase).unwrap();
        mixed[i] = mixed[i].to_ascii_uppercase();
        assert_eq!(decode(std::str::from_utf8(&mixed).unwrap(), chain), Err(AddressError::MixedCase));
        assert_eq!(decode(&format!("Z0DEV1{}", &a[6..]), chain), Err(AddressError::MixedCase));
        // Wrapped and indented pastes are fine.
        let wrapped = a.as_bytes().chunks(76).map(|l| format!("  {}\r\n", std::str::from_utf8(l).unwrap())).collect::<String>();
        assert_eq!(canonical(&wrapped, chain).unwrap(), a);
        assert_eq!(decode("  ", chain), Err(AddressError::Empty));
        assert_eq!(decode(&"q".repeat(MAX_ADDRESS_CHARS + 1), chain), Err(AddressError::TooLong));
    }

    #[test]
    fn wrong_prefix_or_network() {
        let dev_net = chain_id_for_network("z0-dev");
        let test = chain_id_for_network("z0-test");
        let a = encode(&cap("z0-dev"), dev_net).unwrap();
        // The same address on another network: refused by prefix.
        assert!(matches!(decode(&a, test), Err(AddressError::WrongNetwork { .. })));
        // A dev capability cannot even be encoded for another chain.
        assert!(matches!(encode(&cap("z0-dev"), test), Err(AddressError::WrongNetwork { .. })));
        // Another z0-dev* network shares the prefix: the chain id inside refuses it.
        let dev_net2 = chain_id_for_network("z0-dev2");
        let a2 = encode(&cap("z0-dev2"), dev_net2).unwrap();
        assert!(a2.starts_with("z0dev1"));
        assert!(matches!(decode(&a2, dev_net), Err(AddressError::WrongNetwork { .. })));
        // Re-labelled with another valid prefix: checksum fails (the prefix is checksummed).
        let relabelled = format!("z0t1{}", &a[6..]);
        assert_eq!(decode(&relabelled, test), Err(AddressError::BadChecksum));
        // Not z0 at all.
        assert_eq!(decode("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", dev_net), Err(AddressError::WrongPrefix));
        assert_eq!(decode("deadbeef", dev_net), Err(AddressError::WrongPrefix));
        // A correctly checksummed string under an unknown z0 prefix.
        let unknown = bech32m_encode("z0zz", &to_5bit(&[1u8; 60]));
        assert!(matches!(decode(&unknown, dev_net), Err(AddressError::WrongNetwork { .. })));
        // Correct prefix and checksum, wrong version or garbage payload.
        let mut payload = vec![2u8];
        payload.extend_from_slice(&cap("z0-dev"));
        let v2 = bech32m_encode(HRP_DEV, &to_5bit(&f4jumble::jumble(&payload).unwrap()));
        assert_eq!(decode(&v2, dev_net), Err(AddressError::UnsupportedVersion(2)));
        let junk = bech32m_encode(HRP_DEV, &to_5bit(&[9u8; 100]));
        assert!(decode(&junk, dev_net).is_err());
        // Short payloads (below F4Jumble's minimum) are refused.
        let tiny = bech32m_encode(HRP_DEV, &to_5bit(&[1u8; 10]));
        assert_eq!(decode(&tiny, dev_net), Err(AddressError::Invalid));
    }

    fn flip(c: u8, by: u8) -> u8 {
        let v = CHARSET.iter().position(|x| *x == c).unwrap() as u8;
        CHARSET[((v ^ by) & 31) as usize]
    }

    #[test]
    fn every_single_character_error_is_caught() {
        let chain = chain_id_for_network("z0-dev");
        let a = encode(&cap("z0-dev"), chain).unwrap();
        let data_start = a.rfind('1').unwrap() + 1;
        let mut b = a.clone().into_bytes();
        for i in data_start..b.len() {
            let orig = b[i];
            for by in 1..32u8 {
                b[i] = flip(orig, by);
                // The checksum alone catches it: the cheap check never reaches un-jumbling.
                let s = std::str::from_utf8(&b).unwrap();
                assert_eq!(decode_raw(s).unwrap_err(), AddressError::BadChecksum, "position {i}");
            }
            b[i] = orig;
        }
        // Deleting, inserting or swapping characters is caught too.
        assert!(decode(&format!("{}{}", &a[..100], &a[101..]), chain).is_err());
        assert!(decode(&format!("{}q{}", &a[..100], &a[100..]), chain).is_err());
        let mut sw = a.clone().into_bytes();
        let j = (data_start..sw.len() - 1).find(|&j| sw[j] != sw[j + 1]).unwrap();
        sw.swap(j, j + 1);
        assert!(decode(std::str::from_utf8(&sw).unwrap(), chain).is_err());
    }

    #[test]
    fn double_character_errors_are_caught() {
        let chain = chain_id_for_network("z0-dev");
        let c = cap("z0-dev");
        let a = encode(&c, chain).unwrap();
        let start = a.rfind('1').unwrap() + 1;
        let n = a.len();
        let mut seed = 99u64;
        let mut rnd = |m: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            ((seed >> 33) as usize) % m
        };
        // Random pairs of positions and error values.
        for _ in 0..20_000 {
            let (i, j) = (start + rnd(n - start), start + rnd(n - start));
            if i == j {
                continue;
            }
            let mut b = a.clone().into_bytes();
            b[i] = flip(b[i], 1 + rnd(31) as u8);
            b[j] = flip(b[j], 1 + rnd(31) as u8);
            assert!(decode(std::str::from_utf8(&b).unwrap(), chain).is_err(), "positions {i} {j}");
        }
        // Every pair of adjacent and nearby positions with one error value pattern.
        for i in start..n - 8 {
            for d in 1..8 {
                let mut b = a.clone().into_bytes();
                b[i] = flip(b[i], 5);
                b[i + d] = flip(b[i + d], 17);
                assert_eq!(decode_raw(std::str::from_utf8(&b).unwrap()).unwrap_err(), AddressError::BadChecksum);
            }
        }
        // The one double error Bech32m cannot see at this length: the same error value exactly
        // 1023 characters apart (the generator's period). The checksum passes; the un-jumbled
        // payload does not.
        let mut b = a.clone().into_bytes();
        let i = start + 10;
        b[i] = flip(b[i], 1);
        b[i + 1023] = flip(b[i + 1023], 1);
        let s = std::str::from_utf8(&b).unwrap();
        let (_, payload) = decode_raw(s).expect("bech32m does not detect this pattern");
        assert_ne!(payload[1..49], c[..48], "un-jumbling randomised the capability header");
        assert!(decode(s, chain).is_err());
    }

    #[test]
    fn prefix_and_suffix_depend_on_everything() {
        // Changing one byte deep inside the capability changes both ends of the address.
        let chain = chain_id_for_network("z0-dev");
        let c = cap("z0-dev");
        let a = encode(&c, chain).unwrap();
        let mut c2 = c.clone();
        let mid = c2.len() / 2;
        c2[mid] ^= 1;
        let b = encode_unchecked(&c2, HRP_DEV);
        assert_ne!(a[6..16], b[6..16]);
        assert_ne!(a[a.len() - 10..], b[b.len() - 10..]);
    }

    /// Writes a fresh vectors file (new random keys, so the file changes):
    /// `Z0_ADDRESS_WRITE_VECTORS=1 cargo test -p z0-address write_address_vectors -- --ignored`.
    /// The F4Jumble vectors (external) are kept; the addresses are made for three networks and
    /// the refused inputs are derived from them.
    #[test]
    #[ignore]
    fn write_address_vectors() {
        if std::env::var_os("Z0_ADDRESS_WRITE_VECTORS").is_none() {
            return;
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/address-vectors.json");
        let old: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let made: Vec<(String, Vec<u8>, String)> = ["z0", "z0-dev", "z0-test"]
            .iter()
            .map(|n| {
                let c = cap(n);
                let a = encode(&c, chain_id_for_network(n)).unwrap();
                (n.to_string(), c, a)
            })
            .collect();
        let addresses: Vec<serde_json::Value> =
            made.iter().map(|(n, c, a)| serde_json::json!({ "network": n, "capability": hex::encode(c), "address": a, "short": short_form(a) })).collect();
        let (main, dev, test) = (&made[0].2, &made[1].2, &made[2].2);
        let swap = |a: &str, at: usize, to: char| -> String { a.chars().enumerate().map(|(i, ch)| if i == at { to } else { ch }).collect() };
        // A data character replaced by another character of the Bech32 set.
        let changed = swap(dev, 20, if dev.as_bytes()[20] == b'q' { 'p' } else { 'q' });
        let cases: Vec<(&str, &str, String)> = vec![
            ("mixed case", "z0-dev", swap(dev, 0, 'Z')),
            ("one character changed", "z0-dev", changed),
            ("truncated", "z0-dev", dev[..dev.len() - 1].to_string()),
            ("test-network address on a dev wallet", "z0-dev", test.clone()),
            ("mainnet address on a dev wallet", "z0-dev", main.clone()),
            ("dev address on a test wallet", "z0-test", dev.clone()),
            ("not a z0 address", "z0-dev", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_string()),
            ("character outside the Bech32 set", "z0-dev", swap(dev, 50, 'b')),
        ];
        let invalid: Vec<serde_json::Value> = cases
            .into_iter()
            .map(|(case, network, address)| {
                let e = decode(&address, chain_id_for_network(network)).expect_err(case);
                serde_json::json!({ "case": case, "network": network, "address": address, "error": format!("{e:?}") })
            })
            .collect();
        let out = serde_json::json!({
            "description": "z0 address test vectors: F4Jumble (ZIP-316) vectors, valid addresses (capability hex -> address -> short form) and refused inputs (error is the Rust Debug form of address::AddressError). Written by address::tests::write_address_vectors; the capabilities come from random keys that were thrown away.",
            "f4jumble": old["f4jumble"],
            "addresses": addresses,
            "invalid": invalid,
        });
        std::fs::write(&path, serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
    }
}
