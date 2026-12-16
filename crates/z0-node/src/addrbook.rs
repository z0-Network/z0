//! Peer addresses learned from other nodes (`crate::p2p` address exchange), kept on disk in
//! `<datadir>/peers.txt`.
//!
//! The book is bounded: [`MAX_ADDRS`] entries in all, [`MAX_PER_GROUP`] per network group
//! (IPv4 /16, IPv6 /32) and [`MAX_PER_SOURCE`] unconfirmed entries learned from one source
//! group, so a peer or a subnet of peers can fill only a small part of it. Addresses that are
//! not publicly routable are refused (dev networks and tests may allow local ones).
//!
//! Selection prefers addresses that were recently connected to, then recently advertised
//! ones, and never offers an address before its retry time (doubling with each failure).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;

pub const MAX_ADDRS: usize = 4096;
pub const MAX_PER_GROUP: usize = 32;
pub const MAX_PER_SOURCE: usize = 256;
/// Addresses advertised longer ago than this are refused, and forgotten unless they worked.
pub const HORIZON_SECS: u64 = 30 * 24 * 3600;
/// Successive failures after which an address that never worked is forgotten.
pub const MAX_FAILURES: u32 = 8;
/// Longest wait between two tries of one address.
pub const MAX_BACKOFF_SECS: u64 = 4 * 3600;
/// Shunned addresses (other rules, dead branch): how many and for how long.
const MAX_SHUNNED: usize = 1024;
const SHUN_SECS: u64 = 24 * 3600;
pub const ADDR_FILE: &str = "peers.txt";
const FILE_HEADER: &str = "z0 peers 1";
/// A connection within this time counts as "recently seen working".
const RECENT_SUCCESS_SECS: u64 = 7 * 24 * 3600;

/// The network group of an address: the unit of outbound diversity and of the book's caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Group([u8; 19]);

impl Group {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    fn from_hex(s: &str) -> Option<Self> {
        hex::decode(s).ok()?.try_into().ok().map(Self)
    }
}

fn v4_of(ip: IpAddr) -> Option<std::net::Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

/// Whether `ip` is a public unicast address.
pub fn is_routable(ip: IpAddr) -> bool {
    if let Some(v4) = v4_of(ip) {
        let o = v4.octets();
        return !(o[0] == 0
            || o[0] == 10
            || o[0] == 127
            || o[0] >= 224
            || (o[0] == 100 && (64..128).contains(&o[1]))
            || (o[0] == 169 && o[1] == 254)
            || (o[0] == 172 && (16..32).contains(&o[1]))
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
            || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            || (o[0] == 198 && o[1] == 51 && o[2] == 100)
            || (o[0] == 203 && o[1] == 0 && o[2] == 113));
    }
    let IpAddr::V6(v6) = ip else { return false };
    let s = v6.segments();
    // Global unicast 2000::/3 only, without documentation, 6to4 and Teredo prefixes.
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8) && s[0] != 0x2002 && !(s[0] == 0x2001 && s[1] == 0)
}

/// The group of `addr`: IPv4 /16, IPv6 /32. With `local` an address that is not routable is
/// its own group (local test networks run many nodes on one host).
pub fn group(addr: &SocketAddr, local: bool) -> Group {
    let mut g = [0u8; 19];
    let ip = addr.ip();
    if local && !is_routable(ip) {
        g[1..17].copy_from_slice(&canonical(ip).octets());
        g[17..].copy_from_slice(&addr.port().to_be_bytes());
        return Group(g);
    }
    match v4_of(ip) {
        Some(v4) => {
            g[0] = 4;
            g[1..3].copy_from_slice(&v4.octets()[..2]);
        }
        None => {
            g[0] = 6;
            g[1..5].copy_from_slice(&canonical(ip).octets()[..4]);
        }
    }
    Group(g)
}

fn canonical(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// `addr` with an IPv4-mapped IPv6 address written as IPv4.
pub fn normalize(addr: SocketAddr) -> SocketAddr {
    match v4_of(addr.ip()) {
        Some(v4) => SocketAddr::new(IpAddr::V4(v4), addr.port()),
        None => addr,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub addr: SocketAddr,
    /// Last advertised or connected to (unix seconds).
    pub seen: u64,
    /// Last successful outbound connection, 0: never.
    pub success: u64,
    pub tried: u64,
    /// Failures since the last success.
    pub failures: u32,
    source: Group,
}

impl Entry {
    fn retry_at(&self) -> u64 {
        if self.failures == 0 {
            return 0;
        }
        self.tried + (30u64 << (self.failures - 1).min(20)).min(MAX_BACKOFF_SECS)
    }

    fn weight(&self, now: u64) -> f64 {
        let base = if self.success > 0 && now.saturating_sub(self.success) < RECENT_SUCCESS_SECS {
            16.0
        } else if self.success > 0 {
            4.0
        } else if now.saturating_sub(self.seen) < 3 * 3600 {
            2.0
        } else {
            1.0
        };
        base / f64::from(1 + self.failures)
    }

    /// Order for eviction: the least worth keeping first.
    fn keep_rank(&self) -> (bool, u64, std::cmp::Reverse<u32>, u64) {
        (self.success > 0, self.success, std::cmp::Reverse(self.failures), self.seen)
    }
}

pub struct AddrBook {
    entries: HashMap<SocketAddr, Entry>,
    per_group: HashMap<Group, usize>,
    /// Unconfirmed entries per source group.
    per_source: HashMap<Group, usize>,
    local: bool,
    rand: fn() -> f64,
    /// The last answer to `GetAddr`, when it was made and the book size then: repeated asks
    /// see the same sample.
    answer: Option<(u64, usize, Vec<(SocketAddr, u64)>)>,
    /// Outbound peers connected at the last save, dialed first after a restart.
    pub anchors: Vec<SocketAddr>,
    changed: bool,
    /// Peers on other consensus rules or a dead branch, kept out until the given time.
    shunned: HashMap<SocketAddr, u64>,
}

impl AddrBook {
    pub fn new(local: bool) -> Self {
        Self::with_rng(local, crate::dandelion::unit_random)
    }

    pub fn with_rng(local: bool, rand: fn() -> f64) -> Self {
        Self { entries: HashMap::new(), per_group: HashMap::new(), per_source: HashMap::new(), local, rand, answer: None, anchors: vec![], changed: false, shunned: HashMap::new() }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn allows_local(&self) -> bool {
        self.local
    }

    pub fn get(&self, addr: &SocketAddr) -> Option<&Entry> {
        self.entries.get(&normalize(*addr))
    }

    pub fn group(&self, addr: &SocketAddr) -> Group {
        group(addr, self.local)
    }

    /// Whether `addr` may enter the book at all.
    pub fn acceptable(&self, addr: &SocketAddr) -> bool {
        addr.port() != 0 && !addr.ip().is_unspecified() && (is_routable(addr.ip()) || (self.local && !addr.ip().is_multicast()))
    }

    /// Learn `addr`, advertised at `seen`, from a peer in group `source`. True if it is new.
    pub fn add(&mut self, addr: SocketAddr, seen: u64, source: Group, now: u64) -> bool {
        let addr = normalize(addr);
        if !self.acceptable(&addr) || self.shunned.get(&addr).is_some_and(|until| *until > now) {
            return false;
        }
        let seen = seen.min(now);
        if now.saturating_sub(seen) > HORIZON_SECS {
            return false;
        }
        if let Some(e) = self.entries.get_mut(&addr) {
            if seen > e.seen {
                e.seen = seen;
                self.changed = true;
            }
            return false;
        }
        let g = self.group(&addr);
        if self.per_source.get(&source).copied().unwrap_or(0) >= MAX_PER_SOURCE {
            return false;
        }
        if self.per_group.get(&g).copied().unwrap_or(0) >= MAX_PER_GROUP && !self.evict_from(Some(g), &addr) {
            return false;
        }
        if self.entries.len() >= MAX_ADDRS && !self.evict_from(None, &addr) {
            return false;
        }
        self.insert(Entry { addr, seen, success: 0, tried: 0, failures: 0, source });
        true
    }

    fn insert(&mut self, e: Entry) {
        let g = self.group(&e.addr);
        *self.per_group.entry(g).or_default() += 1;
        if e.success == 0 {
            *self.per_source.entry(e.source).or_default() += 1;
        }
        self.entries.insert(e.addr, e);
        self.changed = true;
    }

    /// Drop `addr` and refuse it for a day: its node follows other rules or a dead branch.
    pub fn shun(&mut self, addr: SocketAddr, now: u64) {
        let addr = normalize(addr);
        self.remove(&addr);
        self.anchors.retain(|a| *a != addr);
        if self.shunned.len() >= MAX_SHUNNED {
            self.shunned.retain(|_, until| *until > now);
            if self.shunned.len() >= MAX_SHUNNED {
                self.shunned.clear();
            }
        }
        self.shunned.insert(addr, now + SHUN_SECS);
    }

    pub fn remove(&mut self, addr: &SocketAddr) -> bool {
        let Some(e) = self.entries.remove(&normalize(*addr)) else { return false };
        let g = self.group(&e.addr);
        dec(&mut self.per_group, &g);
        if e.success == 0 {
            dec(&mut self.per_source, &e.source);
        }
        self.anchors.retain(|a| *a != e.addr);
        self.changed = true;
        true
    }

    /// Drop the least useful entry (of group `g`, or of all); never a confirmed one for a new
    /// unconfirmed address when the group is full.
    fn evict_from(&mut self, g: Option<Group>, _incoming: &SocketAddr) -> bool {
        let victim = self
            .entries
            .values()
            .filter(|e| g.is_none_or(|g| self.group(&e.addr) == g))
            .filter(|e| g.is_none() || e.success == 0)
            .min_by_key(|e| e.keep_rank())
            .map(|e| e.addr);
        match victim {
            Some(a) => self.remove(&a),
            None => false,
        }
    }

    /// A dial of `addr` begins.
    pub fn attempt(&mut self, addr: &SocketAddr, now: u64) {
        if let Some(e) = self.entries.get_mut(&normalize(*addr)) {
            e.tried = now;
            self.changed = true;
        }
    }

    /// An outbound connection to `addr` succeeded.
    pub fn connected(&mut self, addr: &SocketAddr, now: u64) {
        let addr = normalize(*addr);
        if let Some(e) = self.entries.get_mut(&addr) {
            if e.success == 0 {
                let source = e.source;
                dec(&mut self.per_source, &source);
            }
            e.success = now;
            e.seen = now;
            e.failures = 0;
            self.changed = true;
        }
    }

    /// A dial of `addr` failed; an address that never worked is forgotten after
    /// [`MAX_FAILURES`], one that worked once after twice as many.
    pub fn failed(&mut self, addr: &SocketAddr, now: u64) {
        let addr = normalize(*addr);
        let Some(e) = self.entries.get_mut(&addr) else { return };
        e.tried = now;
        e.failures = e.failures.saturating_add(1);
        let limit = if e.success == 0 { MAX_FAILURES } else { 2 * MAX_FAILURES };
        let gone = e.failures >= limit;
        self.changed = true;
        if gone {
            self.remove(&addr);
        }
    }

    /// Whether some entry may be dialed now (outside `skip` and the groups in `used`).
    pub fn has_candidate(&self, now: u64, used: &HashSet<Group>, skip: &dyn Fn(&SocketAddr) -> bool) -> bool {
        self.entries.values().any(|e| e.retry_at() <= now && !used.contains(&self.group(&e.addr)) && !skip(&e.addr))
    }

    /// An address to dial: due for a try, not in `skip`, of a group not in `used`. Weighted
    /// towards recent successes, then recent advertisements, against failures.
    pub fn select(&self, now: u64, used: &HashSet<Group>, skip: &dyn Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        let candidates: Vec<(&Entry, f64)> = self
            .entries
            .values()
            .filter(|e| e.retry_at() <= now && !used.contains(&self.group(&e.addr)) && !skip(&e.addr))
            .map(|e| (e, e.weight(now)))
            .collect();
        let total: f64 = candidates.iter().map(|(_, w)| w).sum();
        if candidates.is_empty() || total <= 0.0 {
            return None;
        }
        let mut x = (self.rand)() * total;
        for (e, w) in &candidates {
            if x < *w {
                return Some(e.addr);
            }
            x -= w;
        }
        candidates.last().map(|(e, _)| e.addr)
    }

    /// Up to `n` addresses for a `GetAddr` answer: advertised within the horizon and not
    /// failing. A full sample is kept for `keep` seconds, so asking again learns nothing new;
    /// a short one (a young book) only while the book does not grow.
    pub fn answer(&mut self, n: usize, now: u64, keep: u64) -> Vec<(SocketAddr, u64)> {
        if let Some((at, len, a)) = &self.answer {
            if now.saturating_sub(*at) < keep && (a.len() >= n || *len == self.entries.len()) {
                return a.clone();
            }
        }
        let mut pool: Vec<(SocketAddr, u64)> =
            self.entries.values().filter(|e| e.failures < 3 && now.saturating_sub(e.seen) <= HORIZON_SECS).map(|e| (e.addr, e.seen)).collect();
        pool.sort();
        let out = self.shuffle_take(pool, n);
        self.answer = Some((now, self.entries.len(), out.clone()));
        out
    }

    /// Up to `n` addresses that worked recently, for a node this one turns away: outside
    /// group `except` (the newcomer's own), recent successes first, then recent adverts.
    pub fn good(&self, n: usize, now: u64, except: Option<Group>) -> Vec<(SocketAddr, u64)> {
        let mut pool: Vec<&Entry> = self
            .entries
            .values()
            .filter(|e| e.failures == 0 && Some(self.group(&e.addr)) != except)
            .filter(|e| (e.success > 0 && now.saturating_sub(e.success) < 24 * 3600) || now.saturating_sub(e.seen) < 3 * 3600)
            .collect();
        pool.sort_by_key(|e| std::cmp::Reverse((e.success, e.seen)));
        let top: Vec<(SocketAddr, u64)> = pool.into_iter().take(4 * n).map(|e| (e.addr, e.seen.max(e.success))).collect();
        self.shuffle_take(top, n)
    }

    fn shuffle_take<T>(&self, mut v: Vec<T>, n: usize) -> Vec<T> {
        let take = n.min(v.len());
        for i in 0..take {
            let j = i + (((self.rand)() * (v.len() - i) as f64) as usize).min(v.len() - i - 1);
            v.swap(i, j);
        }
        v.truncate(take);
        v
    }

    /// Whether the book changed since the last save.
    pub fn changed(&self) -> bool {
        self.changed
    }

    pub fn to_text(&self) -> String {
        let mut out = format!("{FILE_HEADER}\n");
        for a in &self.anchors {
            out.push_str(&format!("anchor {a}\n"));
        }
        let mut entries: Vec<&Entry> = self.entries.values().collect();
        entries.sort_by_key(|e| e.addr);
        for e in entries {
            out.push_str(&format!("addr {} {} {} {} {} {}\n", e.addr, e.seen, e.success, e.tried, e.failures, e.source.to_hex()));
        }
        out
    }

    /// Read a saved book; unreadable lines are skipped and the caps apply as on `add`.
    pub fn from_text(text: &str, local: bool, now: u64) -> Self {
        let mut b = Self::new(local);
        let mut lines = text.lines();
        if lines.next() != Some(FILE_HEADER) {
            return b;
        }
        for line in lines {
            let f: Vec<&str> = line.split(' ').collect();
            match f.as_slice() {
                ["anchor", a] => {
                    if let Ok(a) = a.parse::<SocketAddr>() {
                        if b.anchors.len() < 2 && b.acceptable(&a) {
                            b.anchors.push(normalize(a));
                        }
                    }
                }
                ["addr", a, seen, success, tried, failures, source] => {
                    let (Ok(a), Ok(seen), Ok(success), Ok(tried), Ok(failures), Some(source)) =
                        (a.parse::<SocketAddr>(), seen.parse::<u64>(), success.parse::<u64>(), tried.parse::<u64>(), failures.parse::<u32>(), Group::from_hex(source))
                    else {
                        continue;
                    };
                    let a = normalize(a);
                    if b.entries.contains_key(&a) || !b.acceptable(&a) || (success == 0 && now.saturating_sub(seen) > HORIZON_SECS) {
                        continue;
                    }
                    let g = b.group(&a);
                    if b.entries.len() >= MAX_ADDRS || b.per_group.get(&g).copied().unwrap_or(0) >= MAX_PER_GROUP {
                        continue;
                    }
                    if success == 0 && b.per_source.get(&source).copied().unwrap_or(0) >= MAX_PER_SOURCE {
                        continue;
                    }
                    b.insert(Entry { addr: a, seen: seen.min(now), success: success.min(now), tried: tried.min(now), failures, source });
                }
                _ => {}
            }
        }
        b.changed = false;
        b
    }

    pub fn load(path: &Path, local: bool, now: u64) -> Self {
        match std::fs::read_to_string(path) {
            Ok(t) => Self::from_text(&t, local, now),
            Err(_) => Self::new(local),
        }
    }

    /// Write the book through a temporary file, so a crash leaves the old one whole.
    pub fn save(&mut self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, self.to_text())?;
        std::fs::rename(&tmp, path)?;
        self.changed = false;
        Ok(())
    }
}

fn dec(m: &mut HashMap<Group, usize>, k: &Group) {
    if let Some(c) = m.get_mut(k) {
        *c -= 1;
        if *c == 0 {
            m.remove(k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn src(s: &str) -> Group {
        group(&a(s), false)
    }

    fn half() -> f64 {
        0.5
    }

    #[test]
    fn only_public_addresses_enter_unless_local_is_allowed() {
        for s in ["10.1.2.3:9931", "127.0.0.1:9931", "192.168.1.5:9931", "100.64.0.1:9931", "169.254.1.1:9931", "172.16.0.1:9931", "0.0.0.0:9931", "224.0.0.1:9931", "203.0.113.5:9931", "[::1]:9931", "[fe80::1]:9931", "[fc00::1]:9931", "[2001:db8::1]:9931", "[::ffff:10.0.0.1]:9931"] {
            assert!(!is_routable(a(s).ip()), "{s}");
            assert!(!AddrBook::new(false).add(a(s), NOW, src("8.8.8.8:1"), NOW), "{s}");
        }
        for s in ["8.8.8.8:9931", "93.184.216.34:9931", "[2a01:4f8::1]:9931", "[::ffff:8.8.4.4]:9931"] {
            assert!(is_routable(a(s).ip()), "{s}");
        }
        let mut b = AddrBook::new(false);
        assert!(!b.add(a("8.8.8.8:0"), NOW, src("1.1.1.1:1"), NOW), "port 0");
        let mut local = AddrBook::new(true);
        assert!(local.add(a("127.0.0.1:4000"), NOW, src("1.1.1.1:1"), NOW));
        assert!(local.add(a("127.0.0.1:4001"), NOW, src("1.1.1.1:1"), NOW));
        assert_ne!(local.group(&a("127.0.0.1:4000")), local.group(&a("127.0.0.1:4001")), "local nodes are their own groups");
        // Mapped IPv4 is the same address as plain IPv4.
        assert!(b.add(a("[::ffff:8.8.4.4]:9931"), NOW, src("1.1.1.1:1"), NOW));
        assert!(!b.add(a("8.8.4.4:9931"), NOW, src("1.1.1.1:1"), NOW));
        assert_eq!(b.len(), 1);
    }

    #[test]
    fn groups_are_ipv4_slash_16_and_ipv6_slash_32() {
        assert_eq!(src("93.184.1.1:1"), src("93.184.200.9:9931"));
        assert_ne!(src("93.184.1.1:1"), src("93.185.1.1:1"));
        assert_eq!(src("[2a01:4f8:1::1]:1"), src("[2a01:4f8:ffff::2]:2"));
        assert_ne!(src("[2a01:4f8::1]:1"), src("[2a01:4f9::1]:1"));
        assert_eq!(src("[::ffff:93.184.1.1]:1"), src("93.184.9.9:1"));
    }

    #[test]
    fn caps_per_group_per_source_and_in_all() {
        let mut b = AddrBook::new(false);
        // One /16 holds at most MAX_PER_GROUP.
        let mut n = 0;
        for i in 0..100u32 {
            if b.add(SocketAddr::from(([44, 1, (i / 200) as u8, (i % 200) as u8 + 1], 9931)), NOW, src(&format!("{}.9.9.9:1", 1 + i % 50)), NOW) {
                n += 1;
            }
        }
        assert_eq!(b.len(), MAX_PER_GROUP);
        assert_eq!(n, 100, "a full group makes room for newer unconfirmed entries");
        // One source group adds at most MAX_PER_SOURCE unconfirmed entries, whatever it sends.
        let mut b = AddrBook::new(false);
        for i in 0..2000u32 {
            b.add(SocketAddr::from(([(i % 200) as u8 + 1, (i / 200) as u8, 1, 1], 9931)), NOW, src("66.66.1.1:1"), NOW);
        }
        assert_eq!(b.len(), MAX_PER_SOURCE);
        // In all, never above MAX_ADDRS.
        let mut b = AddrBook::new(false);
        for s in 0..64u32 {
            let source = src(&format!("77.{s}.1.1:1"));
            for i in 0..200u32 {
                let ip = [((s * 3 + i) % 220) as u8 + 1, (i % 250) as u8, s as u8, 7];
                b.add(SocketAddr::from((ip, 9931)), NOW, source, NOW);
            }
        }
        assert!(b.len() <= MAX_ADDRS && b.len() > MAX_ADDRS / 2, "{}", b.len());
        assert!(b.per_group.values().all(|c| *c <= MAX_PER_GROUP));
    }

    #[test]
    fn stale_or_future_adverts() {
        let mut b = AddrBook::new(false);
        assert!(!b.add(a("8.8.8.8:1"), NOW - HORIZON_SECS - 1, src("1.1.1.1:1"), NOW), "older than the horizon");
        assert!(b.add(a("8.8.8.8:1"), NOW + 9999, src("1.1.1.1:1"), NOW));
        assert_eq!(b.get(&a("8.8.8.8:1")).unwrap().seen, NOW, "a time in the future is clamped");
    }

    #[test]
    fn retries_back_off_and_failing_addresses_are_forgotten() {
        let mut b = AddrBook::new(false);
        let x = a("8.8.8.8:9931");
        b.add(x, NOW, src("1.1.1.1:1"), NOW);
        let none = HashSet::new();
        assert_eq!(b.select(NOW, &none, &|_| false), Some(x));
        b.failed(&x, NOW);
        assert_eq!(b.select(NOW + 29, &none, &|_| false), None, "first retry after 30 s");
        assert_eq!(b.select(NOW + 30, &none, &|_| false), Some(x));
        b.failed(&x, NOW + 30);
        assert_eq!(b.select(NOW + 89, &none, &|_| false), None, "then 60 s");
        for i in 2..MAX_FAILURES {
            b.failed(&x, NOW + 100 * u64::from(i));
        }
        assert!(b.get(&x).is_none(), "never worked: forgotten after {MAX_FAILURES} failures");
        // One that worked is kept longer and is preferred.
        let y = a("9.9.9.9:9931");
        b.add(y, NOW, src("1.1.1.1:1"), NOW);
        b.connected(&y, NOW);
        for i in 0..MAX_FAILURES {
            b.failed(&y, NOW + u64::from(i));
        }
        assert!(b.get(&y).is_some());
        assert!(b.select(NOW + MAX_BACKOFF_SECS + 100, &none, &|_| false).is_some());
    }

    #[test]
    fn selection_prefers_recent_successes_and_respects_groups_and_skips() {
        let mut b = AddrBook::with_rng(false, half);
        let worked = a("8.8.8.8:9931");
        b.add(worked, NOW - 86_400 * 20, src("1.1.1.1:1"), NOW);
        b.connected(&worked, NOW - 3600);
        for i in 0..10u8 {
            b.add(SocketAddr::from(([20 + i, 1, 1, 1], 9931)), NOW - 86_400 * 20, src("1.1.1.1:1"), NOW);
        }
        // Weight 16 against ten of weight 1: the middle of the range falls in the success.
        assert_eq!(b.select(NOW, &HashSet::new(), &|_| false), Some(worked));
        let used: HashSet<Group> = [b.group(&worked)].into();
        let other = b.select(NOW, &used, &|_| false).unwrap();
        assert_ne!(b.group(&other), b.group(&worked), "an outbound group is not dialed twice");
        assert!(b.select(NOW, &HashSet::new(), &|s| s.ip().is_ipv4()).is_none(), "skip");
        assert!(b.has_candidate(NOW, &used, &|_| false));
    }

    #[test]
    fn answers_are_capped_and_kept() {
        let mut b = AddrBook::new(false);
        for i in 0..200u8 {
            b.add(SocketAddr::from(([i % 100 + 1, i, 3, 4], 9931)), NOW, src(&format!("{}.1.1.1:1", i % 50 + 1)), NOW);
        }
        let first = b.answer(64, NOW, 1800);
        assert_eq!(first.len(), 64);
        assert_eq!(b.answer(64, NOW + 100, 1800), first, "the same sample within the keep time");
        let mut young = AddrBook::new(false);
        young.add(a("8.8.8.8:1"), NOW, src("1.1.1.1:1"), NOW);
        assert_eq!(young.answer(64, NOW, 1800).len(), 1);
        assert_eq!(young.answer(64, NOW + 1, 1800).len(), 1);
        young.add(a("9.9.9.9:1"), NOW, src("1.1.1.1:1"), NOW);
        assert_eq!(young.answer(64, NOW + 2, 1800).len(), 2, "a short sample is renewed when the book grows");
        let good = b.good(16, NOW, None);
        assert_eq!(good.len(), 16);
        let g = b.group(&good[0].0);
        assert!(b.good(200, NOW, Some(g)).iter().all(|(x, _)| b.group(x) != g));
    }

    #[test]
    fn the_book_round_trips_through_its_file() {
        let mut b = AddrBook::new(false);
        let x = a("8.8.8.8:9931");
        b.add(x, NOW - 10, src("1.1.1.1:1"), NOW);
        b.add(a("[2a01:4f8::1]:9931"), NOW - 20, src("1.1.1.1:1"), NOW);
        b.connected(&x, NOW);
        b.anchors = vec![x];
        let text = b.to_text();
        let c = AddrBook::from_text(&text, false, NOW);
        assert_eq!(c.to_text(), text);
        assert_eq!(c.anchors, vec![x]);
        assert_eq!(c.get(&x).unwrap().success, NOW);
        // Junk and a wrong header are ignored.
        let junk = format!("{text}addr nonsense\naddr 10.0.0.1:1 1 1 1 1 00\n");
        assert_eq!(AddrBook::from_text(&junk, false, NOW).len(), 2);
        assert!(AddrBook::from_text("other\naddr 8.8.8.8:1 1 1 1 0 00", false, NOW).is_empty());
        let path = std::env::temp_dir().join(format!("z0-addrbook-{}.txt", std::process::id()));
        let mut c = c;
        c.save(&path).unwrap();
        assert_eq!(AddrBook::load(&path, false, NOW).len(), 2);
        let _ = std::fs::remove_file(path);
    }
}
