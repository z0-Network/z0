//! Parent-chain address decoding into output scripts, for treasury entries of the anchor
//! registry: Base58Check P2PKH/P2SH (Dogecoin, DigiByte legacy, Litecoin), Bech32 witness v0
//! (DigiByte `dgb1...`) and CashAddr (eCash `ecash:...`). Only what the registry needs; no encoding.

use crate::header::sha256d;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrError {
    Charset,
    Checksum,
    Length,
    /// Version byte / HRP / witness version not the expected one.
    Version,
}

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Plain Base58 (Bitcoin alphabet) to bytes, leading '1's as zero bytes.
pub fn base58(addr: &str) -> Result<Vec<u8>, AddrError> {
    let mut num: Vec<u8> = Vec::new(); // big-endian bytes
    for c in addr.bytes() {
        let d = B58.iter().position(|&x| x == c).ok_or(AddrError::Charset)? as u32;
        let mut carry = d;
        for b in num.iter_mut().rev() {
            let v = *b as u32 * 58 + carry;
            *b = v as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            num.insert(0, carry as u8);
            carry >>= 8;
        }
    }
    let zeros = addr.bytes().take_while(|&c| c == b'1').count();
    let mut bytes = vec![0u8; zeros];
    bytes.extend_from_slice(&num);
    Ok(bytes)
}

/// Bytes to plain Base58 (Bitcoin alphabet), zero bytes leading as '1's.
pub fn base58_encode(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = Vec::new(); // little-endian base-58 digits
    for &b in bytes {
        let mut carry = b as u32;
        for d in digits.iter_mut() {
            let v = ((*d as u32) << 8) + carry;
            *d = (v % 58) as u8;
            carry = v / 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let mut out = "1".repeat(zeros);
    out.extend(digits.iter().rev().map(|&d| B58[d as usize] as char));
    out
}

/// Base58Check: (version byte, 20-byte payload).
pub fn base58check(addr: &str) -> Result<(u8, [u8; 20]), AddrError> {
    let bytes = base58(addr)?;
    if bytes.len() != 25 {
        return Err(AddrError::Length);
    }
    if sha256d(&bytes[..21])[..4] != bytes[21..] {
        return Err(AddrError::Checksum);
    }
    Ok((bytes[0], bytes[1..21].try_into().unwrap()))
}

pub fn p2pkh_script(hash: &[u8; 20]) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], hash, &[0x88, 0xac]].concat()
}

pub fn p2sh_script(hash: &[u8; 20]) -> Vec<u8> {
    [&[0xa9, 0x14][..], hash, &[0x87]].concat()
}

/// Output script of a Base58Check address with the chain's P2PKH and P2SH version bytes.
pub fn base58_script(addr: &str, p2pkh_version: u8, p2sh_version: u8) -> Result<Vec<u8>, AddrError> {
    match base58check(addr)? {
        (v, h) if v == p2pkh_version => Ok(p2pkh_script(&h)),
        (v, h) if v == p2sh_version => Ok(p2sh_script(&h)),
        _ => Err(AddrError::Version),
    }
}

const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk = 1u32;
    for &v in values {
        let b = chk >> 25;
        chk = (chk & 0x1ff_ffff) << 5 ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, AddrError> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    let maxv = (1u32 << to) - 1;
    for &v in data {
        acc = (acc << from) | v as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err(AddrError::Length);
    }
    Ok(out)
}

/// Segwit v0 address (BIP173 Bech32) with human-readable part `hrp`: the witness script
/// `OP_0 <20 or 32 bytes>`. Witness v1+ (Bech32m) is refused.
pub fn segwit_v0_script(addr: &str, hrp: &str) -> Result<Vec<u8>, AddrError> {
    let lower = addr.to_ascii_lowercase();
    if lower != addr && addr.to_ascii_uppercase() != addr {
        return Err(AddrError::Charset);
    }
    let sep = lower.rfind('1').ok_or(AddrError::Charset)?;
    if &lower[..sep] != hrp {
        return Err(AddrError::Version);
    }
    let data: Vec<u8> = lower[sep + 1..]
        .bytes()
        .map(|c| BECH32.iter().position(|&x| x == c).map(|p| p as u8).ok_or(AddrError::Charset))
        .collect::<Result<_, _>>()?;
    if data.len() < 7 {
        return Err(AddrError::Length);
    }
    let mut values: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    values.push(0);
    values.extend(hrp.bytes().map(|b| b & 31));
    values.extend_from_slice(&data);
    if bech32_polymod(&values) != 1 {
        return Err(AddrError::Checksum);
    }
    let (version, program) = (data[0], &data[1..data.len() - 6]);
    if version != 0 {
        return Err(AddrError::Version);
    }
    let program = convert_bits(program, 5, 8, false)?;
    if program.len() != 20 && program.len() != 32 {
        return Err(AddrError::Length);
    }
    Ok([vec![0x00, program.len() as u8], program].concat())
}

fn cashaddr_polymod(values: &[u8]) -> u64 {
    const GEN: [u64; 5] = [0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470];
    let mut c = 1u64;
    for &d in values {
        let c0 = (c >> 35) as u8;
        c = ((c & 0x07_ffff_ffff) << 5) ^ d as u64;
        for (i, g) in GEN.iter().enumerate() {
            if (c0 >> i) & 1 == 1 {
                c ^= g;
            }
        }
    }
    c ^ 1
}

/// CashAddr (`prefix:payload`, e.g. eCash `ecash:q...`): P2PKH (type 0) or P2SH (type 1), 160-bit.
pub fn cashaddr_script(addr: &str, prefix: &str) -> Result<Vec<u8>, AddrError> {
    let lower = addr.to_ascii_lowercase();
    let payload = match lower.split_once(':') {
        Some((p, rest)) if p == prefix => rest,
        Some(_) => return Err(AddrError::Version),
        None => &lower[..],
    };
    let data: Vec<u8> = payload
        .bytes()
        .map(|c| BECH32.iter().position(|&x| x == c).map(|p| p as u8).ok_or(AddrError::Charset))
        .collect::<Result<_, _>>()?;
    if data.len() < 9 {
        return Err(AddrError::Length);
    }
    let mut values: Vec<u8> = prefix.bytes().map(|b| b & 31).collect();
    values.push(0);
    values.extend_from_slice(&data);
    if cashaddr_polymod(&values) != 0 {
        return Err(AddrError::Checksum);
    }
    let bytes = convert_bits(&data[..data.len() - 8], 5, 8, false)?;
    let (version, hash) = bytes.split_first().ok_or(AddrError::Length)?;
    let hash: [u8; 20] = hash.try_into().map_err(|_| AddrError::Length)?;
    match version {
        0x00 => Ok(p2pkh_script(&hash)),
        0x08 => Ok(p2sh_script(&hash)),
        _ => Err(AddrError::Version),
    }
}

/// BLAKE2b-512, unkeyed (RFC 7693), for the SS58 checksum.
pub fn blake2b_512(data: &[u8]) -> [u8; 64] {
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ 64;
    let compress = |h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool| {
        let m: Vec<u64> = block.chunks(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        let g = |v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        };
        for r in 0..12 {
            let s = &SIGMA[r % 10];
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    };
    let mut t: u128 = 0;
    let mut chunks = data.chunks(128).peekable();
    if data.is_empty() {
        compress(&mut h, &[0u8; 128], 0, true);
    }
    while let Some(c) = chunks.next() {
        t += c.len() as u128;
        let mut block = [0u8; 128];
        block[..c.len()].copy_from_slice(c);
        compress(&mut h, &block, t, chunks.peek().is_none());
    }
    let mut out = [0u8; 64];
    for (i, w) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// SS58 address (Substrate/Quantus) to its 32-byte account id, checking the network prefix
/// and the 2-byte BLAKE2b-512("SS58PRE" || prefix || account) checksum.
pub fn ss58_account(addr: &str, network: u16) -> Result<[u8; 32], AddrError> {
    let bytes = base58(addr)?;
    let (prefix_len, ident) = match bytes.first().ok_or(AddrError::Length)? {
        &b @ 0..=63 => (1, b as u16),
        &b @ 64..=127 => {
            let second = *bytes.get(1).ok_or(AddrError::Length)?;
            let lower = ((b as u16) << 2) | ((second as u16) >> 6);
            let upper = (second & 0x3f) as u16;
            (2, (lower & 0xff) | (upper << 8))
        }
        _ => return Err(AddrError::Version),
    };
    if bytes.len() != prefix_len + 32 + 2 {
        return Err(AddrError::Length);
    }
    if ident != network {
        return Err(AddrError::Version);
    }
    let body = &bytes[..prefix_len + 32];
    let check = blake2b_512(&[b"SS58PRE".as_slice(), body].concat());
    if check[..2] != bytes[prefix_len + 32..] {
        return Err(AddrError::Checksum);
    }
    Ok(bytes[prefix_len..prefix_len + 32].try_into().unwrap())
}

/// The SS58 address of a 32-byte account on `network` (one-byte prefix below 64, two-byte
/// prefix up to 16383), the inverse of [`ss58_account`].
pub fn ss58_address(account: &[u8; 32], network: u16) -> String {
    let mut body = if network < 64 {
        vec![network as u8]
    } else {
        vec![(((network & 0xfc) >> 2) as u8) | 0x40, ((network >> 8) as u8) | (((network & 0x03) as u8) << 6)]
    };
    body.extend_from_slice(account);
    let check = blake2b_512(&[b"SS58PRE".as_slice(), &body].concat());
    body.extend_from_slice(&check[..2]);
    base58_encode(&body)
}

/// Quantus SS58 network prefix (runtime `SS58Prefix`, Quantus-Network/chain @ 75fe2ccc).
pub const QUANTUS_SS58: u16 = 189;

/// Dogecoin mainnet P2PKH version byte (`D...`) and P2SH (`9...`/`A...`).
pub const DOGE_P2PKH: u8 = 0x1e;
pub const DOGE_P2SH: u8 = 0x16;
/// DigiByte mainnet P2PKH (`D...`) and P2SH (`S...`); segwit HRP `dgb`.
pub const DGB_P2PKH: u8 = 0x1e;
pub const DGB_P2SH: u8 = 0x3f;
pub const DGB_HRP: &str = "dgb";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base58_p2pkh_known_vectors() {
        // Bitcoin's genesis coinbase address: hash160 62e907b1...8b2c, version 0.
        let (v, h) = base58check("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap();
        assert_eq!(v, 0);
        assert_eq!(hex::encode(h), "62e907b15cbf27d5425399ebf6f0fb50ebb88f18");
        assert_eq!(base58check("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"), Err(AddrError::Checksum));
        assert_eq!(base58check("1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf0a"), Err(AddrError::Charset));
    }

    #[test]
    fn segwit_v0_bip173_vector() {
        // BIP173: bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 -> 0014751e76e8199196d454941c45d1b3a323f1433bd6.
        let s = segwit_v0_script("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "bc").unwrap();
        assert_eq!(hex::encode(s), "0014751e76e8199196d454941c45d1b3a323f1433bd6");
        assert_eq!(segwit_v0_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", "bc"), Err(AddrError::Checksum));
        assert_eq!(segwit_v0_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "dgb"), Err(AddrError::Version));
    }

    #[test]
    fn cashaddr_spec_vector() {
        // CashAddr spec: bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a = P2PKH 76a04053bda0a88bda5177b86a15c3b29f559873.
        let s = cashaddr_script("bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a", "bitcoincash").unwrap();
        assert_eq!(hex::encode(s), "76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac");
        assert_eq!(cashaddr_script("bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6c", "bitcoincash"), Err(AddrError::Checksum));
    }

    #[test]
    fn blake2b_and_ss58_vectors() {
        // RFC 7693 appendix A: BLAKE2b-512("abc").
        assert_eq!(
            hex::encode(blake2b_512(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        // Substrate's well-known //Alice (generic prefix 42).
        let alice = ss58_account("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", 42).unwrap();
        assert_eq!(hex::encode(alice), "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d");
        assert_eq!(ss58_account("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", 189), Err(AddrError::Version));
        assert_eq!(ss58_account("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQZ", 42), Err(AddrError::Checksum));
    }

    /// The treasury addresses (docs/parent-anchoring.md section 3) decode to well-formed scripts.
    #[test]
    fn owner_treasury_addresses_decode() {
        let dgb = segwit_v0_script("dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9", DGB_HRP).unwrap();
        assert_eq!(hex::encode(&dgb), "0014793a6950cd8b390923dbde45e8d1d01357a764f2");
        let doge = base58_script("DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj", DOGE_P2PKH, DOGE_P2SH).unwrap();
        assert_eq!(hex::encode(&doge), "76a9146f0eb21fc9ac9463d96da8dc42e08862c5798af488ac");
        // Not a DOGE P2SH and not a Litecoin address.
        assert_eq!(base58_script("DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj", 0x30, 0x32), Err(AddrError::Version));
        let qtc = ss58_account("qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD", QUANTUS_SS58).unwrap();
        assert_eq!(hex::encode(qtc), "3471d7e76f686b1a8fa5e36d8f6f7a13597e5b7b08adb8d03cc3098f4e4014cb");
    }

    /// The Quantus treasury is the wormhole account of its inner hash: a
    /// Quantus node run with `--rewards-inner-hash 0xf44839bd...` pays exactly this address,
    /// and z0's anchor rule (R5) accepts a seal carrying that preimage.
    #[test]
    fn owner_quantus_treasury_is_the_wormhole_of_its_inner_hash() {
        let inner: [u8; 32] = hex::decode("f44839bda2b3ff14433c7f656ecfb28b59d28b31a1fb5b0d603b72a143cb6f7b").unwrap().try_into().unwrap();
        let account = z0_qpow::rewards_account(&inner).unwrap();
        assert_eq!(ss58_address(&account, QUANTUS_SS58), "qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD");
        assert_eq!(ss58_account("qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD", QUANTUS_SS58).unwrap(), account);
        // The earlier treasury address is a normal account: no preimage is known to pay it.
        assert_ne!(ss58_account("qzmcqZfUUYm3ciLoj2ef3ianMYjWApT3ts2vBwUyFGXQRnfcn", QUANTUS_SS58).unwrap(), account);
    }

    #[test]
    fn ss58_round_trip() {
        let alice = ss58_account("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", 42).unwrap();
        assert_eq!(ss58_address(&alice, 42), "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY");
        assert_eq!(ss58_address(&[0; 32], 189).chars().next(), Some('q'));
        assert_eq!(base58_encode(&[0, 0, 1]), "112");
        assert_eq!(base58(&base58_encode(&[0, 7, 255, 3])).unwrap(), vec![0, 7, 255, 3]);
    }
}
