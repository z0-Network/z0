//! Parent-chain treasury scripts as addresses, for the Treasury page.
//!
//! The registry (`getanchorstate`) publishes each anchor chain's treasury as an output script.
//! The script is authoritative; the address is the same bytes in the form the parent chain's own
//! explorers accept. Only the standard forms are decoded: P2PKH, P2SH and P2WPKH / P2WSH.

use sha2::{Digest, Sha256};

/// Address encodings of one parent chain: (P2PKH version, P2SH version, bech32 prefix).
fn chain_params(ticker: &str) -> Option<(u8, u8, Option<&'static str>)> {
    match ticker.to_ascii_uppercase().as_str() {
        "DGB" => Some((0x1e, 0x3f, Some("dgb"))),
        "DOGE" => Some((0x1e, 0x16, None)),
        "LTC" => Some((0x30, 0x32, Some("ltc"))),
        "BTC" => Some((0x00, 0x05, Some("bc"))),
        _ => None,
    }
}

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub fn base58check(version: u8, payload: &[u8]) -> String {
    let mut data = vec![version];
    data.extend_from_slice(payload);
    let check = Sha256::digest(Sha256::digest(&data));
    data.extend_from_slice(&check[..4]);
    let zeros = data.iter().take_while(|b| **b == 0).count();
    // Base conversion, little-endian digits.
    let mut digits: Vec<u8> = Vec::new();
    for byte in &data {
        let mut carry = u32::from(*byte);
        for d in digits.iter_mut() {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = "1".repeat(zeros);
    out.extend(digits.iter().rev().map(|d| B58[*d as usize] as char));
    out
}

const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    let mut chk = 1u32;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(*v);
        for (i, g) in [0x3b6a_57b2u32, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3].iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// A version 0 segwit address (bech32, BIP173).
pub fn segwit_v0(hrp: &str, program: &[u8]) -> String {
    let mut data = vec![0u8];
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in program {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut values: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    values.push(0);
    values.extend(hrp.bytes().map(|c| c & 31));
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0; 6]);
    let pm = polymod(&values) ^ 1;
    let mut out = format!("{hrp}1");
    out.extend(data.iter().map(|d| BECH32[*d as usize] as char));
    out.extend((0..6).map(|i| BECH32[((pm >> (5 * (5 - i))) & 31) as usize] as char));
    out
}

/// (script kind, address if this chain's encoding is known).
pub fn describe_script(ticker: &str, script: &[u8]) -> (&'static str, Option<String>) {
    let params = chain_params(ticker);
    match script {
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => ("P2PKH", params.map(|p| base58check(p.0, h))),
        [0xa9, 0x14, h @ .., 0x87] if h.len() == 20 => ("P2SH", params.map(|p| base58check(p.1, h))),
        [0x00, 0x14, h @ ..] if h.len() == 20 => ("P2WPKH", params.and_then(|p| p.2).map(|hrp| segwit_v0(hrp, h))),
        [0x00, 0x20, h @ ..] if h.len() == 32 => ("P2WSH", params.and_then(|p| p.2).map(|hrp| segwit_v0(hrp, h))),
        // Quantus: the registry holds the 32-byte account id (a wormhole account), shown as its
        // SS58 address.
        account if ticker.eq_ignore_ascii_case("QTC") && account.len() == 32 => {
            ("account", Some(z0_mining::addr::ss58_address(account.try_into().unwrap(), z0_mining::addr::QUANTUS_SS58)))
        }
        [] => ("none", None),
        _ => ("script", None),
    }
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // BIP173.
        let p = unhex("751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        assert_eq!(segwit_v0("bc", &p), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        // The Bitcoin genesis coinbase key hash.
        let h = unhex("62e907b15cbf27d5425399ebf6f0fb50ebb88f18").unwrap();
        assert_eq!(base58check(0, &h), "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        let mut script = unhex("76a914").unwrap();
        script.extend_from_slice(&h);
        script.extend_from_slice(&[0x88, 0xac]);
        assert_eq!(describe_script("btc", &script), ("P2PKH", Some("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".into())));
        assert_eq!(describe_script("QTC", &script).1, None, "unknown encodings show the script only");
        assert_eq!(describe_script("dgb", &[0x51]).0, "script");
        // The Quantus treasury account (docs/parent-anchoring.md section 3).
        let qtc = unhex("3471d7e76f686b1a8fa5e36d8f6f7a13597e5b7b08adb8d03cc3098f4e4014cb").unwrap();
        assert_eq!(describe_script("QTC", &qtc), ("account", Some("qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD".into())));
    }
}
