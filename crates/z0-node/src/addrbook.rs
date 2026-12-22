//! Peer addresses learned from other nodes (`crate::p2p` address exchange), kept on disk in
//! `<datadir>/peers.txt`.
//!
//! Two tables of fixed buckets, placed by a random secret of this node (kept in the file), so
//! nobody can tell where an address lands. Addresses never connected to live in the new table:
//! all those learned from one source group fall in [`SOURCE_BUCKETS`] of its buckets, so a
//! peer or a subnet of peers can fill only a small part of it, and a full bucket takes a new
//! address only in place of one that keeps failing or is past the horizon. An address this
//! node connected to moves to the tried table, where each group reaches [`GROUP_BUCKETS`]
//! buckets; it pushes out the entry of its bucket that worked longest ago, which goes back to
//! the new table. At most [`MAX_PER_GROUP`] entries per network group (IPv4 /16, IPv6 /32)
//! and [`MAX_PER_IP`] per address. Addresses that are not publicly routable are refused (dev
//! networks and tests may allow local ones).
//!
//! Selection takes the tried or the new table at even odds, then a network group uniformly,
//! then an entry of that group weighted towards recent successes, and never offers an address
//! before its retry time (doubling with each failure).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;

use sha3::{Digest as _, Sha3_256};

pub const NEW_BUCKETS: usize = 128;
pub const TRIED_BUCKETS: usize = 64;
pub const BUCKET_SIZE: usize = 16;
/// New-table buckets the addresses from one source group can reach.
pub const SOURCE_BUCKETS: usize = 8;
/// Tried-table buckets one network group can reach.
pub const GROUP_BUCKETS: usize = 4;
pub const MAX_ADDRS: usize = (NEW_BUCKETS + TRIED_BUCKETS) * BUCKET_SIZE;
pub const MAX_PER_GROUP: usize = 32;
pub const MAX_PER_IP: usize = 2;
pub const MAX_PER_SOURCE: usize = SOURCE_BUCKETS * BUCKET_SIZE;
/// Addresses advertised longer ago than this are refused, and forgotten unless they worked.
pub const HORIZON_SECS: u64 = 30 * 24 * 3600;
/// Successive failures after which an address that never worked is forgotten.
pub const MAX_FAILURES: u32 = 8;
/// Failures after which an entry gives up its place to a new address.
const TERRIBLE_FAILURES: u32 = 3;
/// Longest wait between two tries of one address.
pub const MAX_BACKOFF_SECS: u64 = 4 * 3600;
/// Shunned addresses (other rules, dead branch): how many and for how long.
const MAX_SHUNNED: usize = 1024;
const SHUN_SECS: u64 = 24 * 3600;
pub const ADDR_FILE: &str = "peers.txt";
const FILE_HEADER: &str = "z0 peers 1";
/// A connection within this time counts as "recently seen working".
const RECENT_SUCCESS_SECS: u64 = 7 * 24 * 3600;
/// Peers this node connected to within this time are named to a node it turns away.
const GOOD_SECS: u64 = 24 * 3600;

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

fn addr_bytes(a: &SocketAddr) -> [u8; 18] {
    let mut b = [0u8; 18];
    b[..16].copy_from_slice(&canonical(a.ip()).octets());
    b[16..].copy_from_slice(&a.port().to_be_bytes());
    b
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
    /// Its bucket, in the tried table when `success > 0`.
    bucket: usize,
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
        } else {
            1.0
        };
        base / f64::from(1 + self.failures)
    }

    /// Worth no place another address could take.
    fn terrible(&self, now: u64) -> bool {
        self.failures >= TERRIBLE_FAILURES || (self.success == 0 && now.saturating_sub(self.seen) > HORIZON_SECS)
    }
}

pub struct AddrBook {
    entries: HashMap<SocketAddr, Entry>,
    new: Vec<Vec<SocketAddr>>,
    tried: Vec<Vec<SocketAddr>>,
    secret: [u8; 32],
    per_group: HashMap<Group, usize>,
    per_ip: HashMap<IpAddr, usize>,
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
        let mut secret = [0u8; 32];
        if getrandom::fill(&mut secret).is_err() {
            for (i, b) in secret.iter_mut().enumerate() {
                *b = (crate::dandelion::unit_random() * 256.0) as u8 ^ i as u8;
            }
        }
        Self {
            entries: HashMap::new(),
            new: vec![Vec::new(); NEW_BUCKETS],
            tried: vec![Vec::new(); TRIED_BUCKETS],
            secret,
            per_group: HashMap::new(),
            per_ip: HashMap::new(),
            per_source: HashMap::new(),
            local,
            rand,
            answer: None,
            anchors: vec![],
            changed: false,
            shunned: HashMap::new(),
        }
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

    /// The source group of `addr` while no connection to it has worked yet (none for the
    /// local addresses of a local test network).
    pub fn unconfirmed_source(&self, addr: &SocketAddr) -> Option<Group> {
        if self.local && !is_routable(addr.ip()) {
            return None;
        }
        self.get(addr).filter(|e| e.success == 0).map(|e| e.source)
    }

    /// Whether `addr` may enter the book at all.
    pub fn acceptable(&self, addr: &SocketAddr) -> bool {
        addr.port() != 0 && !addr.ip().is_unspecified() && (is_routable(addr.ip()) || (self.local && !addr.ip().is_multicast()))
    }

    fn keyed(&self, tag: &[u8], parts: &[&[u8]], modulo: usize) -> usize {
        let mut h = Sha3_256::new();
        h.update(self.secret);
        h.update(tag);
        for p in parts {
            h.update((p.len() as u32).to_be_bytes());
            h.update(p);
        }
        let d = h.finalize();
        (u64::from_be_bytes(d[..8].try_into().unwrap()) % modulo as u64) as usize
    }

    fn new_bucket(&self, addr: &SocketAddr, source: &Group) -> usize {
        let g = self.group(addr);
        let k = self.keyed(b"new slot", &[&g.0, &source.0], SOURCE_BUCKETS);
        self.keyed(b"new bucket", &[&source.0, &k.to_be_bytes()], NEW_BUCKETS)
    }

    fn tried_bucket(&self, addr: &SocketAddr) -> usize {
        let g = self.group(addr);
        let k = self.keyed(b"tried slot", &[&addr_bytes(addr)], GROUP_BUCKETS);
        self.keyed(b"tried bucket", &[&g.0, &k.to_be_bytes()], TRIED_BUCKETS)
    }

    /// Whether the IP of `addr` has its share of entries; a local test network runs many
    /// nodes on one host.
    fn ip_full(&self, addr: &SocketAddr) -> bool {
        !(self.local && !is_routable(addr.ip())) && self.per_ip.get(&addr.ip()).copied().unwrap_or(0) >= MAX_PER_IP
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
        if self.ip_full(&addr) {
            return false;
        }
        let g = self.group(&addr);
        if self.per_group.get(&g).copied().unwrap_or(0) >= MAX_PER_GROUP && !self.evict_unconfirmed_of(g, now) {
            return false;
        }
        let bucket = self.new_bucket(&addr, &source);
        if self.new[bucket].len() >= BUCKET_SIZE && !self.make_room(bucket, now) {
            return false;
        }
        self.place(Entry { addr, seen, success: 0, tried: 0, failures: 0, source, bucket });
        true
    }

    /// Free a place in new-table bucket `b`: an entry that keeps failing or is past the
    /// horizon, else an unconfirmed one of the most crowded group in it if that group holds
    /// more than half its cap.
    fn make_room(&mut self, b: usize, now: u64) -> bool {
        let victim = self.new[b].iter().copied().find(|a| self.entries[a].terrible(now)).or_else(|| {
            let crowd = |a: &SocketAddr| self.per_group.get(&self.group(a)).copied().unwrap_or(0);
            self.new[b].iter().copied().filter(|a| crowd(a) > MAX_PER_GROUP / 2).max_by_key(|a| (crowd(a), addr_bytes(a)))
        });
        victim.is_some_and(|a| self.remove(&a))
    }

    /// Make room in a full group: one of its unconfirmed entries, a failing one first, else
    /// one at random.
    fn evict_unconfirmed_of(&mut self, g: Group, now: u64) -> bool {
        let mut pool: Vec<&Entry> = self.entries.values().filter(|e| e.success == 0 && self.group(&e.addr) == g).collect();
        if pool.is_empty() {
            return false;
        }
        pool.sort_by_key(|e| addr_bytes(&e.addr));
        let victim = match pool.iter().find(|e| e.terrible(now)) {
            Some(e) => e.addr,
            None => pool[(((self.rand)() * pool.len() as f64) as usize).min(pool.len() - 1)].addr,
        };
        self.remove(&victim)
    }

    /// Put `e` in its bucket (`e.bucket`, of the table its `success` says), which has room.
    fn place(&mut self, e: Entry) {
        let g = self.group(&e.addr);
        *self.per_group.entry(g).or_default() += 1;
        *self.per_ip.entry(e.addr.ip()).or_default() += 1;
        if e.success == 0 {
            *self.per_source.entry(e.source).or_default() += 1;
            self.new[e.bucket].push(e.addr);
        } else {
            self.tried[e.bucket].push(e.addr);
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
        let Some(e) = self.take(&normalize(*addr)) else { return false };
        self.anchors.retain(|a| *a != e.addr);
        true
    }

    fn take(&mut self, addr: &SocketAddr) -> Option<Entry> {
        let e = self.entries.remove(addr)?;
        let g = self.group(&e.addr);
        dec(&mut self.per_group, &g);
        if let Some(c) = self.per_ip.get_mut(&e.addr.ip()) {
            *c -= 1;
            if *c == 0 {
                self.per_ip.remove(&e.addr.ip());
            }
        }
        if e.success == 0 {
            dec(&mut self.per_source, &e.source);
            self.new[e.bucket].retain(|a| a != addr);
        } else {
            self.tried[e.bucket].retain(|a| a != addr);
        }
        self.changed = true;
        Some(e)
    }

    /// A dial of `addr` begins.
    pub fn attempt(&mut self, addr: &SocketAddr, now: u64) {
        if let Some(e) = self.entries.get_mut(&normalize(*addr)) {
            e.tried = now;
            self.changed = true;
        }
    }

    /// An outbound connection to `addr` succeeded: it moves to the tried table.
    pub fn connected(&mut self, addr: &SocketAddr, now: u64) {
        let addr = normalize(*addr);
        let Some(mut e) = self.take(&addr) else { return };
        e.success = now;
        e.seen = now;
        e.failures = 0;
        e.bucket = self.tried_bucket(&addr);
        if self.tried[e.bucket].len() >= BUCKET_SIZE {
            // The entry of the bucket that worked longest ago goes back to the new table.
            let old = self.tried[e.bucket].iter().copied().min_by_key(|a| (self.entries[a].success, addr_bytes(a)));
            if let Some(mut o) = old.and_then(|a| self.take(&a)) {
                o.success = 0;
                o.source = self.group(&o.addr);
                o.bucket = self.new_bucket(&o.addr, &o.source);
                if self.new[o.bucket].len() < BUCKET_SIZE || self.make_room(o.bucket, now) {
                    self.place(o);
                }
            }
        }
        self.place(e);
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

    fn candidates<'a>(&'a self, now: u64, used: &'a HashSet<Group>, skip: &'a dyn Fn(&SocketAddr) -> bool, crowded: &'a HashSet<Group>) -> impl Iterator<Item = &'a Entry> + 'a {
        self.entries.values().filter(move |e| {
            e.retry_at() <= now && !used.contains(&self.group(&e.addr)) && !skip(&e.addr) && !(e.success == 0 && crowded.contains(&e.source))
        })
    }

    /// Whether some entry may be dialed now (outside `skip` and the groups in `used`).
    pub fn has_candidate(&self, now: u64, used: &HashSet<Group>, skip: &dyn Fn(&SocketAddr) -> bool) -> bool {
        self.candidates(now, used, skip, &HashSet::new()).next().is_some()
    }

    /// An address to dial: due for a try, not in `skip`, of a group not in `used`.
    pub fn select(&self, now: u64, used: &HashSet<Group>, skip: &dyn Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        self.select_with(now, used, skip, &HashSet::new())
    }

    /// As `select`, also leaving out unconfirmed entries learned from the source groups in
    /// `crowded`. The tried or the new table at even odds (the other if one has nothing), then
    /// a group uniformly, then an entry of it weighted towards recent successes.
    pub fn select_with(&self, now: u64, used: &HashSet<Group>, skip: &dyn Fn(&SocketAddr) -> bool, crowded: &HashSet<Group>) -> Option<SocketAddr> {
        let all: Vec<&Entry> = self.candidates(now, used, skip, crowded).collect();
        let (tried, new): (Vec<&Entry>, Vec<&Entry>) = all.into_iter().partition(|e| e.success > 0);
        let table = match (tried.is_empty(), new.is_empty()) {
            (true, true) => return None,
            (false, true) => tried,
            (true, false) => new,
            (false, false) if (self.rand)() < 0.5 => tried,
            _ => new,
        };
        let mut groups: Vec<Group> = table.iter().map(|e| self.group(&e.addr)).collect::<HashSet<_>>().into_iter().collect();
        groups.sort();
        let g = groups[(((self.rand)() * groups.len() as f64) as usize).min(groups.len() - 1)];
        let mut members: Vec<(&Entry, f64)> = table.iter().filter(|e| self.group(&e.addr) == g).map(|e| (*e, e.weight(now))).collect();
        members.sort_by_key(|(e, _)| addr_bytes(&e.addr));
        let total: f64 = members.iter().map(|(_, w)| w).sum();
        let mut x = (self.rand)() * total;
        for (e, w) in &members {
            if x < *w {
                return Some(e.addr);
            }
            x -= w;
        }
        members.last().map(|(e, _)| e.addr)
    }

    /// Up to `n` addresses for a `GetAddr` answer: advertised within the horizon and not
    /// failing, those this node reached within a week first. A full sample is kept for `keep`
    /// seconds, so asking again learns nothing new; a short one (a young book) only while the
    /// book does not grow.
    pub fn answer(&mut self, n: usize, now: u64, keep: u64) -> Vec<(SocketAddr, u64)> {
        if let Some((at, len, a)) = &self.answer {
            if now.saturating_sub(*at) < keep && (a.len() >= n || *len == self.entries.len()) {
                return a.clone();
            }
        }
        let (mut reached, mut rest): (Vec<(SocketAddr, u64)>, Vec<(SocketAddr, u64)>) = (Vec::new(), Vec::new());
        for e in self.entries.values().filter(|e| e.failures < 3 && now.saturating_sub(e.seen) <= HORIZON_SECS) {
            let worked = e.failures == 0 && e.success > 0 && now.saturating_sub(e.success) < RECENT_SUCCESS_SECS;
            (if worked { &mut reached } else { &mut rest }).push((e.addr, e.seen));
        }
        reached.sort();
        rest.sort();
        let mut out = self.shuffle_take(reached, n);
        let more = n - out.len();
        out.extend(self.shuffle_take(rest, more));
        self.answer = Some((now, self.entries.len(), out.clone()));
        out
    }

    /// Up to `n` addresses for a node this one turns away: peers this node connected to
    /// within a day, outside group `except` (the newcomer's own), in random order.
    pub fn good(&self, n: usize, now: u64, except: Option<Group>) -> Vec<(SocketAddr, u64)> {
        let mut pool: Vec<(SocketAddr, u64)> = self
            .entries
            .values()
            .filter(|e| e.failures == 0 && e.success > 0 && now.saturating_sub(e.success) < GOOD_SECS && Some(self.group(&e.addr)) != except)
            .map(|e| (e.addr, e.success))
            .collect();
        pool.sort();
        self.shuffle_take(pool, n)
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
        let mut out = format!("{FILE_HEADER}\nsecret {}\n", hex::encode(self.secret));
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
        let lines: Vec<&str> = lines.collect();
        if let Some(s) = lines.iter().find_map(|l| l.strip_prefix("secret ")).and_then(|s| hex::decode(s).ok()).and_then(|s| <[u8; 32]>::try_from(s).ok()) {
            b.secret = s;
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
                    if b.per_group.get(&g).copied().unwrap_or(0) >= MAX_PER_GROUP || b.ip_full(&a) {
                        continue;
                    }
                    let success = success.min(now);
                    let bucket = if success > 0 { b.tried_bucket(&a) } else { b.new_bucket(&a, &source) };
                    let table = if success > 0 { &b.tried } else { &b.new };
                    if table[bucket].len() >= BUCKET_SIZE {
                        continue;
                    }
                    b.place(Entry { addr: a, seen: seen.min(now), success, tried: tried.min(now), failures, source, bucket });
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

    fn quarter() -> f64 {
        0.25
    }

    fn three_quarters() -> f64 {
        0.75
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
    fn caps_per_group_per_address_per_source_and_in_all() {
        let mut b = AddrBook::new(false);
        // One /16 holds at most MAX_PER_GROUP.
        let mut n = 0;
        for i in 0..100u32 {
            if b.add(SocketAddr::from(([44, 1, (i / 200) as u8, (i % 200) as u8 + 1], 9931)), NOW, src(&format!("{}.9.9.9:1", 1 + i % 50)), NOW) {
                n += 1;
            }
        }
        assert_eq!(b.len(), MAX_PER_GROUP);
        assert_eq!(n, 100, "a full group makes room for newer unconfirmed entries of its own");
        // One address, many ports: at most MAX_PER_IP.
        let mut b = AddrBook::new(false);
        for port in 1000..1010 {
            b.add(SocketAddr::from(([45, 2, 3, 4], port)), NOW, src("1.1.1.1:1"), NOW);
        }
        assert_eq!(b.len(), MAX_PER_IP);
        // One source group fills at most its own buckets, whatever it sends.
        let mut b = AddrBook::new(false);
        for i in 0..2000u32 {
            b.add(SocketAddr::from(([(i % 200) as u8 + 1, (i / 200) as u8, 1, 1], 9931)), NOW, src("66.66.1.1:1"), NOW);
        }
        assert!(b.len() <= MAX_PER_SOURCE && b.len() > MAX_PER_SOURCE / 2, "{}", b.len());
        // In all, never above the new table.
        let mut b = AddrBook::new(false);
        for s in 0..64u32 {
            let source = src(&format!("77.{s}.1.1:1"));
            for i in 0..200u32 {
                let ip = [((s * 3 + i) % 220) as u8 + 1, (i % 250) as u8, s as u8, 7];
                b.add(SocketAddr::from((ip, 9931)), NOW, source, NOW);
            }
        }
        let cap = NEW_BUCKETS * BUCKET_SIZE;
        assert!(b.len() <= cap && b.len() > cap / 2, "{}", b.len());
        assert!(b.per_group.values().all(|c| *c <= MAX_PER_GROUP));
        assert!(b.new.iter().all(|k| k.len() <= BUCKET_SIZE));
    }

    #[test]
    fn a_flood_from_one_source_does_not_push_out_what_others_taught() {
        let mut b = AddrBook::new(false);
        let mut honest = vec![];
        for s in 0..40u8 {
            let x = SocketAddr::from(([50 + s, 7, 1, 1], 9931));
            if b.add(x, NOW - 3 * 86_400, src(&format!("{}.8.1.1:1", 100 + s)), NOW) {
                honest.push(x);
            }
        }
        assert!(honest.len() >= 38);
        for i in 0..5000u32 {
            b.add(SocketAddr::from(([(i % 200) as u8 + 1, (i / 200) as u8, 9, 9], 9931)), NOW, src("66.66.1.1:1"), NOW);
        }
        assert!(honest.iter().all(|x| b.get(x).is_some()), "fresher adverts take no place of older ones");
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
    fn selection_takes_a_table_then_a_group_then_an_entry() {
        let mut b = AddrBook::with_rng(false, quarter);
        let worked = a("8.8.8.8:9931");
        b.add(worked, NOW - 86_400 * 20, src("1.1.1.1:1"), NOW);
        b.connected(&worked, NOW - 3600);
        // Thirty entries of one group and one of another: the groups count, not the entries.
        for i in 0..30u8 {
            b.add(SocketAddr::from(([20, 1, 1, i + 1], 9931)), NOW, src(&format!("{}.1.1.1:1", i + 1)), NOW);
        }
        let lone = a("30.1.1.1:9931");
        b.add(lone, NOW, src("2.1.1.1:1"), NOW);
        assert_eq!(b.select(NOW, &HashSet::new(), &|_| false), Some(worked), "the tried table at even odds");
        let mut c = AddrBook::with_rng(false, three_quarters);
        c.secret = b.secret;
        for e in b.entries.values() {
            c.add(e.addr, e.seen, e.source, NOW);
        }
        assert_eq!(c.select(NOW, &HashSet::new(), &|_| false), Some(lone), "one of two groups, however many entries the other has");
        let used: HashSet<Group> = [b.group(&worked)].into();
        let other = b.select(NOW, &used, &|_| false).unwrap();
        assert_ne!(b.group(&other), b.group(&worked), "an outbound group is not dialed twice");
        assert!(b.select(NOW, &HashSet::new(), &|s| s.ip().is_ipv4()).is_none(), "skip");
        assert!(b.has_candidate(NOW, &used, &|_| false));
        let crowded: HashSet<Group> = [src("2.1.1.1:1")].into();
        assert_ne!(c.select_with(NOW, &HashSet::new(), &|_| false, &crowded), Some(lone), "not from a crowded source");
    }

    #[test]
    fn a_connection_moves_an_entry_to_the_tried_table() {
        let mut b = AddrBook::new(false);
        let x = a("8.8.8.8:9931");
        b.add(x, NOW, src("1.1.1.1:1"), NOW);
        assert_eq!(b.unconfirmed_source(&x), Some(src("1.1.1.1:1")));
        b.connected(&x, NOW);
        assert_eq!(b.unconfirmed_source(&x), None);
        assert!(b.tried.iter().any(|k| k.contains(&x)) && !b.new.iter().any(|k| k.contains(&x)));
        // A full tried bucket sends the entry that worked longest ago back to the new table.
        let mut b = AddrBook::new(false);
        let mut n = 0u32;
        let mut first = None;
        while n < 4000 && b.tried.iter().all(|k| k.len() < BUCKET_SIZE) {
            let y = SocketAddr::from(([60, 1, (n / 250) as u8, (n % 250) as u8 + 1], 9931));
            n += 1;
            if b.add(y, NOW, src(&format!("{}.2.2.2:1", 1 + n % 200)), NOW) {
                b.connected(&y, NOW + u64::from(n));
                first.get_or_insert(y);
            }
            if b.per_group.values().any(|c| *c >= MAX_PER_GROUP) {
                break;
            }
        }
        assert!(b.entries.len() <= MAX_PER_GROUP);
        assert!(b.tried.iter().all(|k| k.len() <= BUCKET_SIZE));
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
    }

    #[test]
    fn answers_name_the_peers_this_node_reached_first() {
        let mut b = AddrBook::new(false);
        let mut reached = Vec::new();
        for i in 0..200u8 {
            let addr = SocketAddr::from(([i % 100 + 1, i, 3, 4], 9931));
            b.add(addr, NOW, src(&format!("{}.1.1.1:1", i % 50 + 1)), NOW);
            if i % 20 == 0 {
                b.connected(&addr, NOW);
                reached.push(addr);
            }
        }
        let answer = b.answer(32, NOW + 10, 1800);
        assert_eq!(answer.len(), 32);
        let first: HashSet<SocketAddr> = answer[..reached.len()].iter().map(|(a, _)| *a).collect();
        assert_eq!(first, reached.iter().copied().collect(), "all of them, ahead of the others");
        // A failure since takes it out of the front.
        b.failed(&reached[0], NOW + 20);
        let answer = b.answer(32, NOW + 4000, 1800);
        assert!(!answer[..reached.len() - 1].iter().any(|(a, _)| *a == reached[0]));
    }

    #[test]
    fn a_node_turned_away_hears_only_of_peers_this_node_connected_to() {
        let mut b = AddrBook::new(false);
        for i in 0..40u8 {
            b.add(SocketAddr::from(([i + 1, i, 3, 4], 9931)), NOW, src("1.1.1.1:1"), NOW);
        }
        assert!(b.good(16, NOW, None).is_empty(), "advertised only");
        let mut worked = vec![];
        for i in 0..20u8 {
            let x = SocketAddr::from(([i + 101, 1, 3, 4], 9931));
            b.add(x, NOW, src(&format!("{}.5.5.5:1", i + 1)), NOW);
            b.connected(&x, NOW - 100);
            worked.push(x);
        }
        let good = b.good(16, NOW, None);
        assert_eq!(good.len(), 16);
        assert!(good.iter().all(|(x, _)| worked.contains(x)));
        let g = b.group(&good[0].0);
        assert!(b.good(200, NOW, Some(g)).iter().all(|(x, _)| b.group(x) != g));
        assert!(b.good(16, NOW + GOOD_SECS, None).is_empty(), "a day later");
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
        assert_eq!(c.secret, b.secret, "placement survives a restart");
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
