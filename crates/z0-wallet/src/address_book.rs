//! The address book: labelled receive identities of other people.
//!
//! Stored next to the wallet file as `<wallet stem>.contacts.json` (for `wallet.json`:
//! `wallet.contacts.json`), written atomically with mode 0600 on unix like the wallet file.
//! A separate file lets the book be edited without rewriting the wallet. It holds no secrets,
//! but its labels reveal who the owner deals with, so it is encrypted like the wallet file:
//! version 2 is AES-256-GCM under the wallet's data key (see `store`), fresh nonce per save.
//!
//! ```text
//! { "format": "z0-address-book", "version": 2, "network": "z0-dev", "nonce": hex12,
//!   "ciphertext": hex }   // AD = length-prefixed "z0.address-book.file.v2", format,
//!                         //      version, network, nonce
//! payload: { "chain_id": hex32, "contacts": [ { "label": "Alice", "capability": "z0dev1..." } ] }
//! ```
//!
//! The `capability` field holds the contact's z0 address (see `address`). Older books held hex
//! capabilities there; [`AddressBook::load_or_new`] converts them.
//!
//! Only version 2 is read. A version 1 book (plaintext) is refused: the wallet never writes
//! one, so it can only have been put there by hand.
//!
//! Every address is checked (checksum, prefix, then `RecipientCapability::from_bytes` against
//! the wallet's chain id) when added and when the file is loaded, and stored in canonical form.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use z0_relation::RecipientCapability;
use zeroize::Zeroizing;

use crate::address;
use crate::store::{probe_version, write_private};
use crate::{Wallet, WalletError};

const FORMAT: &str = "z0-address-book";
const VERSION: u32 = 2;
/// Longest label accepted, in characters.
pub const MAX_LABEL_CHARS: usize = 64;
/// Most contacts one book holds.
pub const MAX_CONTACTS: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub label: String,
    /// The contact's z0 address, canonical (lower case). The field keeps its old name: books
    /// from before the address format held hex here (converted on load).
    pub capability: String,
}

impl Contact {
    /// The display fingerprint: the short form of the address (same as `z0-wallet address`).
    pub fn fingerprint(&self) -> String {
        address::short_form(&self.capability)
    }

    /// The full z0 address.
    pub fn address(&self) -> &str {
        &self.capability
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBook {
    network: String,
    chain_id: String,
    contacts: Vec<Contact>,
}

/// Version 2 file (header + encrypted payload).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BookFile {
    format: String,
    version: u32,
    network: String,
    nonce: String,
    ciphertext: String,
}

/// The encrypted part.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BookPayload {
    chain_id: String,
    contacts: Vec<Contact>,
}

fn book_ad(network: &str, nonce: &[u8; 12]) -> Vec<u8> {
    let mut ad = Vec::with_capacity(64);
    for f in [&b"z0.address-book.file.v2"[..], FORMAT.as_bytes()] {
        ad.extend_from_slice(&(f.len() as u32).to_be_bytes());
        ad.extend_from_slice(f);
    }
    ad.extend_from_slice(&VERSION.to_be_bytes());
    for f in [network.as_bytes(), &nonce[..]] {
        ad.extend_from_slice(&(f.len() as u32).to_be_bytes());
        ad.extend_from_slice(f);
    }
    ad
}

/// Parse and check a pasted receive identity for `chain_id`: a z0 address (`z0dev1...`, see
/// [`address::decode`]) or, for compatibility, the hex of a `RecipientCapability` (whitespace
/// ignored, either case). Returns the canonical capability bytes.
pub fn parse_recipient(text: &str, chain_id: [u8; 32]) -> Result<Vec<u8>, WalletError> {
    if address::looks_like_address(text) {
        return Ok(address::decode(text, chain_id)?);
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(WalletError::Format("receive identity is empty".into()));
    }
    let bytes = hex::decode(&compact).map_err(|_| WalletError::Format("not a z0 address (z0...) or a hex receive identity".into()))?;
    let cap = RecipientCapability::from_bytes(&bytes, chain_id).map_err(|e| match e {
        z0_relation::RelationError::ChainMismatch => WalletError::Format("receive identity is for a different network".into()),
        _ => WalletError::Format("not a valid receive identity".into()),
    })?;
    Ok(cap.to_bytes())
}

/// [`parse_recipient`], as canonical lowercase hex.
pub fn check_capability(text: &str, chain_id: [u8; 32]) -> Result<String, WalletError> {
    parse_recipient(text, chain_id).map(hex::encode)
}

/// [`parse_recipient`], as the canonical z0 address. A short address is kept as it is (checked
/// for this network): the node's registry resolves it, with its tag, at each payment.
pub fn check_address(text: &str, chain_id: [u8; 32]) -> Result<String, WalletError> {
    if address::short::is_short_address(text.trim()) {
        return Ok(address::short::ShortAddress::decode(text.trim(), &chain_id)?.encode(&chain_id));
    }
    let cap = parse_recipient(text, chain_id)?;
    Ok(address::encode_unchecked(&cap, address::hrp_for_chain(&chain_id)))
}

fn check_label(label: &str) -> Result<String, WalletError> {
    let label = label.trim();
    if label.is_empty() {
        return Err(WalletError::Format("label is empty".into()));
    }
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(WalletError::Format(format!("label is longer than {MAX_LABEL_CHARS} characters")));
    }
    if label.chars().any(char::is_control) {
        return Err(WalletError::Format("label contains control characters".into()));
    }
    Ok(label.to_string())
}

impl AddressBook {
    /// An empty book for `wallet`'s network.
    pub fn new(wallet: &Wallet) -> Self {
        Self { network: wallet.network().into(), chain_id: hex::encode(wallet.chain_id()), contacts: Vec::new() }
    }

    /// `<dir>/<stem>.contacts.json` next to `wallet_path`.
    pub fn path_for(wallet_path: &Path) -> PathBuf {
        let stem = wallet_path.file_stem().map_or_else(|| "wallet".into(), |s| s.to_string_lossy().into_owned());
        wallet_path.with_file_name(format!("{stem}.contacts.json"))
    }

    /// Load the book next to `wallet_path`, or an empty one if there is none yet. Refuses a
    /// book for another chain or in another format, and re-checks every capability.
    pub fn load_or_new(wallet_path: &Path, wallet: &Wallet) -> Result<Self, WalletError> {
        let path = Self::path_for(wallet_path);
        if !path.exists() {
            return Ok(Self::new(wallet));
        }
        let bytes = Zeroizing::new(std::fs::read(&path)?);
        let (book, converted) = Self::parse(&bytes, wallet)?;
        if converted {
            // Hex entries from before the address format: store them as addresses.
            book.save(wallet_path, wallet)?;
        }
        Ok(book)
    }

    /// Decrypt a book file for `wallet`.
    pub fn from_bytes(bytes: &[u8], wallet: &Wallet) -> Result<Self, WalletError> {
        Self::parse(bytes, wallet).map(|(b, _)| b)
    }

    /// The book, and whether any entry was converted from hex.
    fn parse(bytes: &[u8], wallet: &Wallet) -> Result<(Self, bool), WalletError> {
        let fmt = |e: serde_json::Error| WalletError::Format(format!("address book: {e}"));
        let (network, chain_id, contacts) = match probe_version(bytes, FORMAT, "address book")? {
            VERSION => {
                let f: BookFile = serde_json::from_slice(bytes).map_err(fmt)?;
                if f.network != wallet.network() {
                    return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: format!("address book for {}", f.network) });
                }
                let nonce: [u8; 12] =
                    hex::decode(&f.nonce).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| WalletError::Format("address book: nonce".into()))?;
                let ct = hex::decode(&f.ciphertext).map_err(|_| WalletError::Format("address book: ciphertext not hex".into()))?;
                let plain = wallet.open_data(&nonce, &book_ad(&f.network, &nonce), &ct).map_err(|_| {
                    WalletError::Format("address book: does not decrypt with this wallet's key (another wallet's book, or altered)".into())
                })?;
                let p: BookPayload = serde_json::from_slice(&plain).map_err(fmt)?;
                (f.network, p.chain_id, p.contacts)
            }
            1 => return Err(WalletError::Format("address book: version 1 (unencrypted) is not supported. Move the contacts file aside and add the contacts again".into())),
            v => return Err(WalletError::Format(format!("address book: unsupported version {v}"))),
        };
        if chain_id != hex::encode(wallet.chain_id()) {
            return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: format!("address book for {network}") });
        }
        if contacts.len() > MAX_CONTACTS {
            return Err(WalletError::Format("address book: too many contacts".into()));
        }
        let mut checked = Self { network, chain_id, contacts: Vec::with_capacity(contacts.len()) };
        for c in &contacts {
            checked.add(&c.label, &c.capability, wallet.chain_id()).map_err(|e| WalletError::Format(format!("address book entry {:?}: {e}", c.label)))?;
        }
        let converted = checked.contacts.iter().zip(&contacts).any(|(new, old)| new.capability != old.capability);
        Ok((checked, converted))
    }

    /// The encrypted file contents for `wallet` (fresh nonce).
    pub fn to_bytes(&self, wallet: &Wallet) -> Result<Vec<u8>, WalletError> {
        if self.chain_id != hex::encode(wallet.chain_id()) {
            return Err(WalletError::Format("address book is for another chain".into()));
        }
        let payload = BookPayload { chain_id: self.chain_id.clone(), contacts: self.contacts.clone() };
        let plain = Zeroizing::new(serde_json::to_vec(&payload).expect("address book serializes"));
        let (nonce, ct) = wallet.seal_data(|n| book_ad(&self.network, n), &plain)?;
        let f = BookFile { format: FORMAT.into(), version: VERSION, network: self.network.clone(), nonce: hex::encode(nonce), ciphertext: hex::encode(ct) };
        Ok(serde_json::to_vec_pretty(&f).expect("address book serializes"))
    }

    /// Write the book next to `wallet_path`, encrypted under `wallet`'s data key (atomic, 0600
    /// on unix).
    pub fn save(&self, wallet_path: &Path, wallet: &Wallet) -> Result<(), WalletError> {
        write_private(&Self::path_for(wallet_path), &self.to_bytes(wallet)?)
    }

    pub fn contacts(&self) -> &[Contact] {
        &self.contacts
    }

    fn chain(&self) -> [u8; 32] {
        let mut id = [0u8; 32];
        if let Ok(b) = hex::decode(&self.chain_id) {
            if b.len() == 32 {
                id.copy_from_slice(&b);
            }
        }
        id
    }

    fn check_unique(&self, label: &str, capability: &str, skip: Option<usize>) -> Result<(), WalletError> {
        for (i, c) in self.contacts.iter().enumerate() {
            if Some(i) == skip {
                continue;
            }
            if c.label.to_lowercase() == label.to_lowercase() {
                return Err(WalletError::Exists(format!("a contact named {:?}", c.label)));
            }
            if c.capability == capability {
                return Err(WalletError::Exists(format!("this receive identity (saved as {:?})", c.label)));
            }
        }
        Ok(())
    }

    /// Add a contact (`capability`: a z0 address, or legacy hex); returns its index. `chain_id`
    /// must be the book's chain.
    pub fn add(&mut self, label: &str, capability: &str, chain_id: [u8; 32]) -> Result<usize, WalletError> {
        if chain_id != self.chain() {
            return Err(WalletError::Format("address book is for another chain".into()));
        }
        if self.contacts.len() >= MAX_CONTACTS {
            return Err(WalletError::Format("address book is full".into()));
        }
        let label = check_label(label)?;
        let capability = check_address(capability, chain_id)?;
        self.check_unique(&label, &capability, None)?;
        self.contacts.push(Contact { label, capability });
        Ok(self.contacts.len() - 1)
    }

    /// Replace contact `index`.
    pub fn update(&mut self, index: usize, label: &str, capability: &str) -> Result<(), WalletError> {
        if index >= self.contacts.len() {
            return Err(WalletError::Format("no such contact".into()));
        }
        let label = check_label(label)?;
        let capability = check_address(capability, self.chain())?;
        self.check_unique(&label, &capability, Some(index))?;
        self.contacts[index] = Contact { label, capability };
        Ok(())
    }

    pub fn remove(&mut self, index: usize) -> Result<Contact, WalletError> {
        if index >= self.contacts.len() {
            return Err(WalletError::Format("no such contact".into()));
        }
        Ok(self.contacts.remove(index))
    }

    /// Indices of contacts matching `query` (case-insensitive substring of the label or the
    /// fingerprint, or a run of 12+ characters of the address), in label order. An empty query
    /// matches everything.
    pub fn search(&self, query: &str) -> Vec<usize> {
        let q = query.trim().to_lowercase();
        let mut hits: Vec<usize> = self
            .contacts
            .iter()
            .enumerate()
            .filter(|(_, c)| q.is_empty() || c.label.to_lowercase().contains(&q) || c.fingerprint().contains(&q) || (q.len() >= 12 && c.capability.contains(&q)))
            .map(|(i, _)| i)
            .collect();
        hits.sort_by_key(|i| self.contacts[*i].label.to_lowercase());
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KdfParams;

    fn wallet(network: &str) -> Wallet {
        Wallet::create(network, b"address book test", KdfParams::insecure_for_tests()).unwrap()
    }

    #[test]
    fn add_edit_remove_search() {
        let me = wallet("z0-dev");
        let (alice, bob) = (wallet("z0-dev"), wallet("z0-dev"));
        let mut book = AddressBook::new(&me);
        let chain = me.chain_id();
        // Pasted with line breaks and upper case: normalised.
        let pasted = alice.capability_hex().to_uppercase().as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n");
        assert_eq!(book.add("  Alice ", &pasted, chain).unwrap(), 0);
        assert_eq!(book.contacts()[0].label, "Alice");
        // Stored as the z0 address, whether pasted as hex or as an address.
        assert_eq!(book.contacts()[0].capability, alice.address());
        assert_eq!(book.contacts()[0].fingerprint(), alice.fingerprint());
        book.add("Bob", &bob.address().to_uppercase(), chain).unwrap();
        assert_eq!(book.contacts()[1].address(), bob.address());
        // Duplicates refused.
        assert!(matches!(book.add("alice", me.capability_hex(), chain), Err(WalletError::Exists(_))));
        assert!(matches!(book.add("Carol", alice.capability_hex(), chain), Err(WalletError::Exists(_))));
        assert!(matches!(book.add("Carol", &alice.address(), chain), Err(WalletError::Exists(_))));
        // Bad input refused.
        assert!(book.add("", me.capability_hex(), chain).is_err());
        assert!(book.add(&"x".repeat(MAX_LABEL_CHARS + 1), me.capability_hex(), chain).is_err());
        assert!(book.add("Me", "zz", chain).is_err());
        assert!(book.add("Me", &me.capability_hex()[..100], chain).is_err());
        // A mistyped address is refused by its checksum.
        let mut typo = me.address().into_bytes();
        typo[500] = if typo[500] == b'q' { b'p' } else { b'q' };
        assert!(book.add("Me", std::str::from_utf8(&typo).unwrap(), chain).unwrap_err().to_string().contains("checksum"));
        // Search.
        assert_eq!(book.search(""), vec![0, 1]);
        assert_eq!(book.search("BO"), vec![1]);
        assert_eq!(book.search(&alice.fingerprint()[..9]), vec![0]);
        assert_eq!(book.search(&bob.address()[bob.address().len() - 16..]), vec![1]);
        // Edit: rename keeps uniqueness rules but may keep its own values.
        book.update(1, "Bobby", bob.capability_hex()).unwrap();
        assert!(book.update(1, "Alice", bob.capability_hex()).is_err());
        assert_eq!(book.remove(0).unwrap().label, "Alice");
        assert_eq!(book.contacts().len(), 1);
        assert!(book.remove(5).is_err());
    }

    #[test]
    fn other_network_refused() {
        let me = wallet("z0-dev");
        let other = wallet("z0-other");
        let mut book = AddressBook::new(&me);
        let e = book.add("Other", other.capability_hex(), me.chain_id()).unwrap_err();
        assert!(e.to_string().contains("different network"), "{e}");
        let e = book.add("Other", &other.address(), me.chain_id()).unwrap_err();
        assert!(e.to_string().contains("different network"), "{e}");
        // A book saved for another wallet's chain does not load.
        let foreign = AddressBook::new(&other).to_bytes(&other).unwrap();
        assert!(matches!(AddressBook::from_bytes(&foreign, &me), Err(WalletError::WrongChain { .. })));
        // A book cannot be written under a different chain's wallet.
        assert!(AddressBook::new(&other).to_bytes(&me).is_err());
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z0-addressbook-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn book_is_encrypted_and_bound_to_its_wallet() {
        let d = dir("encrypted");
        let wp = d.join("wallet.json");
        let me = wallet("z0-dev");
        let friend = wallet("z0-dev");
        let mut book = AddressBook::new(&me);
        book.add("Zebediah Quux", friend.capability_hex(), me.chain_id()).unwrap();
        book.save(&wp, &me).unwrap();
        let path = AddressBook::path_for(&wp);
        let bytes = std::fs::read(&path).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let friend_address = friend.address();
        for needle in ["Zebediah", "Quux", friend.capability_hex(), &friend.capability_hex()[200..264], &friend_address[100..164], friend.fingerprint().as_str(), "contacts", "label", "chain_id"] {
            assert!(!text.contains(needle), "plaintext address book contains {needle:?}");
        }
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["ciphertext", "format", "network", "nonce", "version"]);
        // Fresh nonce per save.
        let n1 = v["nonce"].clone();
        book.save(&wp, &me).unwrap();
        let v2: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_ne!(v2["nonce"], n1);
        assert_ne!(v2["ciphertext"], v["ciphertext"]);
        assert_eq!(AddressBook::load_or_new(&wp, &me).unwrap(), book);
        // The same wallet reopened from disk (data key re-derived) reads it.
        me.save(&wp).unwrap();
        let reopened = Wallet::open(&wp, b"address book test").unwrap();
        assert_eq!(AddressBook::load_or_new(&wp, &reopened).unwrap(), book);
        // Another wallet on the same network cannot read it.
        assert!(AddressBook::load_or_new(&wp, &friend).unwrap_err().to_string().contains("does not decrypt"));
        // Tampering: ciphertext bit, nonce, network header, extra plaintext field, version.
        let tamper = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut t = v2.clone();
            f(&mut t);
            AddressBook::from_bytes(&serde_json::to_vec(&t).unwrap(), &me)
        };
        assert!(tamper(&|_| {}).is_ok());
        assert!(tamper(&|t| {
            let mut ct = hex::decode(t["ciphertext"].as_str().unwrap()).unwrap();
            ct[3] ^= 0x80;
            t["ciphertext"] = hex::encode(ct).into();
        })
        .is_err());
        assert!(tamper(&|t| t["nonce"] = hex::encode([1u8; 12]).into()).is_err());
        assert!(tamper(&|t| t["network"] = "z0-other".into()).is_err());
        assert!(tamper(&|t| t["contacts"] = serde_json::json!([])).is_err());
        assert!(tamper(&|t| t["version"] = 3.into()).unwrap_err().to_string().contains("unsupported version 3"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn v1_book_is_refused() {
        let d = dir("v1");
        let wp = d.join("wallet.json");
        let me = wallet("z0-dev");
        let friend = wallet("z0-dev");
        let path = AddressBook::path_for(&wp);
        let v1 = serde_json::to_vec_pretty(&serde_json::json!({
            "format": "z0-address-book", "version": 1, "network": "z0-dev", "chain_id": hex::encode(me.chain_id()),
            "contacts": [{"label": "Old Friend", "capability": friend.capability_hex()}]
        }))
        .unwrap();
        std::fs::write(&path, &v1).unwrap();
        let e = AddressBook::load_or_new(&wp, &me).unwrap_err().to_string();
        assert!(e.contains("version 1"), "{e}");
        assert!(AddressBook::from_bytes(&v1, &me).is_err());
        // Left as it was: nothing is rewritten or deleted.
        assert_eq!(std::fs::read(&path).unwrap(), v1);
        assert!(!crate::store::v1_backup_path(&path).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hex_entries_become_addresses() {
        let d = dir("hex");
        let wp = d.join("wallet.json");
        let me = wallet("z0-dev");
        let friend = wallet("z0-dev");
        // A version 2 book written before the address format: hex in the capability field.
        let mut old = AddressBook::new(&me);
        old.contacts.push(Contact { label: "Hex Friend".into(), capability: friend.capability_hex().into() });
        std::fs::write(AddressBook::path_for(&wp), old.to_bytes(&me).unwrap()).unwrap();
        let book = AddressBook::load_or_new(&wp, &me).unwrap();
        assert_eq!(book.contacts()[0].capability, friend.address());
        // Rewritten on disk: a raw read (no conversion) already has the address.
        let raw = AddressBook::parse(&std::fs::read(AddressBook::path_for(&wp)).unwrap(), &me).unwrap();
        assert!(!raw.1, "nothing left to convert");
        assert_eq!(raw.0, book);
        // Hex keeps working wherever an identity is pasted.
        assert_eq!(check_address(friend.capability_hex(), me.chain_id()).unwrap(), friend.address());
        assert_eq!(check_capability(&friend.address(), me.chain_id()).unwrap(), friend.capability_hex());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn save_and_load_next_to_wallet() {
        let d = dir("save");
        let wp = d.join("wallet.json");
        assert_eq!(AddressBook::path_for(&wp), d.join("wallet.contacts.json"));
        let me = wallet("z0-dev");
        let friend = wallet("z0-dev");
        assert!(AddressBook::load_or_new(&wp, &me).unwrap().contacts().is_empty());
        let mut book = AddressBook::new(&me);
        book.add("Friend", friend.capability_hex(), me.chain_id()).unwrap();
        book.save(&wp, &me).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(AddressBook::path_for(&wp)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(AddressBook::load_or_new(&wp, &me).unwrap(), book);
        // An invalid entry (even inside a correctly encrypted book) is refused on load.
        let mut bad = book.clone();
        bad.contacts[0].capability = "00".into();
        std::fs::write(AddressBook::path_for(&wp), bad.to_bytes(&me).unwrap()).unwrap();
        assert!(AddressBook::load_or_new(&wp, &me).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
