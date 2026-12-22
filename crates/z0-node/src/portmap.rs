//! Opening the P2P port on a home router: NAT-PMP (RFC 6886) to the default gateway, then
//! UPnP IGD (SSDP discovery and a SOAP `AddPortMapping`). Used by nodes that ask for it
//! (`z0d --upnp`, the desktop wallet when it accepts incoming peers); never with a proxy.
//! The mapping is for TCP, for the P2P port only, leased for an hour and renewed; it is
//! removed when the node stops.
//!
//! Behind a VPN no port is opened: it would publish the home address the VPN hides. That is
//! when the default route goes through a tunnel interface ([`tunnel`]), or when the router's
//! public address is not the one peers see this node at ([`hides_this_node`]).
//!
//! A mapping only makes the port reachable in principle. The node advertises its address
//! only after a peer has dialed it back (`crate::p2p`, `CheckReach`).

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A port mapping made on the router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub external_port: u16,
    /// The router's public address, when it told us.
    pub external_ip: Option<Ipv4Addr>,
    pub how: &'static str,
    pub gateway: Gateway,
}

/// Where a mapping was made, to remove it there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gateway {
    NatPmp(SocketAddr),
    Upnp { addr: SocketAddrV4, control: String, service: &'static str },
}

const NATPMP_PORT: u16 = 5351;
const SSDP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const HTTP_LIMIT: usize = 64 * 1024;
const IGD_SERVICES: [&str; 3] = ["urn:schemas-upnp-org:service:WANIPConnection:2", "urn:schemas-upnp-org:service:WANIPConnection:1", "urn:schemas-upnp-org:service:WANPPPConnection:1"];

static HELD: Mutex<Option<(Mapping, u16)>> = Mutex::new(None);

/// Map TCP `port` for `lifetime` (renew before it ends). `None` when no router agreed.
pub fn map(port: u16, lifetime: Duration) -> Option<Mapping> {
    let local = local_ipv4()?;
    for gw in gateways(local) {
        if let Some(m) = natpmp_map(SocketAddr::from((gw, NATPMP_PORT)), port, lifetime) {
            return Some(m);
        }
    }
    upnp_map(local, port, lifetime)
}

/// Remove mapping `m` of `port` from the router.
pub fn unmap(m: &Mapping, port: u16) {
    match &m.gateway {
        Gateway::NatPmp(gw) => {
            let mut req = vec![0u8, 2, 0, 0];
            req.extend_from_slice(&port.to_be_bytes());
            req.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            natpmp_request(*gw, &req, 16);
        }
        Gateway::Upnp { addr, control, service } => {
            let args = format!("<NewRemoteHost></NewRemoteHost><NewExternalPort>{}</NewExternalPort><NewProtocol>TCP</NewProtocol>", m.external_port);
            soap(*addr, control, service, "DeletePortMapping", &args);
        }
    }
}

/// Keep `m` of `port` to remove it at [`release`], in place of one held before.
pub fn hold(m: Mapping, port: u16) {
    let old = HELD.lock().unwrap_or_else(|e| e.into_inner()).replace((m.clone(), port));
    if let Some((o, p)) = old.filter(|(o, p)| o.gateway != m.gateway || *p != port) {
        unmap(&o, p);
    }
}

/// Remove the mapping this node holds, if any.
pub fn release() {
    let held = HELD.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some((m, port)) = held {
        unmap(&m, port);
    }
}

/// Whether the router's public address `router` is not the one peers see this node at: its
/// traffic leaves through another network (a VPN), whose exit the router does not know.
pub fn hides_this_node(router: Option<Ipv4Addr>, seen: Option<IpAddr>) -> bool {
    matches!((router, seen), (Some(r), Some(s)) if IpAddr::V4(r) != s)
}

/// The tunnel or VPN interface the default route goes through, if it does.
pub fn tunnel() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let table = std::fs::read_to_string("/proc/net/route").ok()?;
        let iface = route_interface(&table)?;
        let kind = std::fs::read_to_string(format!("/sys/class/net/{iface}/type")).ok().and_then(|t| t.trim().parse().ok());
        (tunnel_name(&iface) || kind.is_some_and(tunnel_type)).then_some(iface)
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("route").args(["-n", "get", "default"]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let iface = text.lines().find_map(|l| l.trim().strip_prefix("interface:"))?.trim().to_string();
        tunnel_name(&iface).then_some(iface)
    }
    #[cfg(windows)]
    {
        let query = "$r = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1; \
                     if ($r) { $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex; $a.Name + '|' + $a.InterfaceDescription + '|' + $a.MediaType }";
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", query]).creation_flags(0x0800_0000).output().ok()?;
        let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
        windows_tunnel(&line).then_some(line)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

/// Interface names of tunnels and VPNs: tun, tap, WireGuard, PPP, macOS utun and ipsec.
fn tunnel_name(name: &str) -> bool {
    ["tun", "tap", "wg", "ppp", "utun", "ipsec", "vpn", "zt", "tailscale", "nordlynx"].iter().any(|p| name.starts_with(p))
}

/// Linux `ARPHRD_*` link types without an Ethernet frame: PPP, IP tunnels, `tun` (none).
#[cfg(any(target_os = "linux", test))]
fn tunnel_type(kind: u32) -> bool {
    matches!(kind, 512 | 768 | 769 | 776 | 778 | 823 | 65534)
}

/// A Windows adapter as `name|description|media type` that is a tunnel or VPN.
#[cfg(any(windows, test))]
fn windows_tunnel(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    ["wireguard", "wintun", "tap-windows", "tap-", "openvpn", "vpn", "ppp", "tunnel", "wan miniport"].iter().any(|k| l.contains(k))
}

/// The interface of the default route in a `/proc/net/route` table.
#[cfg(any(target_os = "linux", test))]
fn route_interface(table: &str) -> Option<String> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() >= 3 && f[1] == "00000000").then(|| f[0].to_string())
    })
}

/// This host's LAN address: the source address of a route to a public address (a UDP
/// connect sends nothing).
pub fn local_ipv4() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if v4.is_private() => Some(v4),
        _ => None,
    }
}

/// The default gateway from the routing table where it can be read, else the usual first
/// address of the LAN.
fn gateways(local: Ipv4Addr) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if let Ok(t) = std::fs::read_to_string("/proc/net/route") {
        out.extend(route_gateway(&t));
    }
    let o = local.octets();
    let guess = Ipv4Addr::new(o[0], o[1], o[2], 1);
    if !out.contains(&guess) && guess != local {
        out.push(guess);
    }
    out
}

/// The gateway of the default route in a `/proc/net/route` table.
fn route_gateway(table: &str) -> Option<Ipv4Addr> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 3 || f[1] != "00000000" {
            return None;
        }
        let g = u32::from_str_radix(f[2], 16).ok().filter(|g| *g != 0)?;
        Some(Ipv4Addr::from(g.to_le_bytes()))
    })
}

fn natpmp_request(gw: SocketAddr, req: &[u8], want: usize) -> Option<Vec<u8>> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect(gw).ok()?;
    let mut wait = Duration::from_millis(250);
    for _ in 0..3 {
        s.send(req).ok()?;
        s.set_read_timeout(Some(wait)).ok()?;
        let mut buf = [0u8; 32];
        if let Ok(n) = s.recv(&mut buf) {
            if n >= want && buf[0] == 0 && buf[1] == req[1] + 128 && buf[2..4] == [0, 0] {
                return Some(buf[..n].to_vec());
            }
            return None;
        }
        wait *= 2;
    }
    None
}

fn natpmp_map(gw: SocketAddr, port: u16, lifetime: Duration) -> Option<Mapping> {
    let mut req = vec![0u8, 2, 0, 0];
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&(lifetime.as_secs().min(u64::from(u32::MAX)) as u32).to_be_bytes());
    let r = natpmp_request(gw, &req, 16)?;
    let external_port = u16::from_be_bytes([r[10], r[11]]);
    let external_ip = natpmp_request(gw, &[0, 0], 12).map(|r| Ipv4Addr::new(r[8], r[9], r[10], r[11]));
    Some(Mapping { external_port, external_ip, how: "NAT-PMP", gateway: Gateway::NatPmp(gw) })
}

/// The `LOCATION` header of an SSDP answer.
fn ssdp_location(answer: &str) -> Option<String> {
    answer.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("location").then(|| v.trim().to_string())
    })
}

/// Host, port and path of an `http://` URL whose host is a private IPv4 address (the router
/// on this LAN; anything else is not followed).
fn split_url(url: &str) -> Option<(SocketAddrV4, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let addr: SocketAddrV4 = if host.contains(':') { host.parse().ok()? } else { SocketAddrV4::new(host.parse().ok()?, 80) };
    addr.ip().is_private().then(|| (addr, if path.is_empty() { "/".into() } else { path.to_string() }))
}

/// The text between `<tag>` and `</tag>` after position `from`.
fn element<'a>(xml: &'a str, tag: &str, from: usize) -> Option<(&'a str, usize)> {
    let open = format!("<{tag}>");
    let start = xml[from..].find(&open)? + from + open.len();
    let end = xml[start..].find(&format!("</{tag}>"))? + start;
    Some((xml[start..end].trim(), end))
}

/// The service type and control URL of the first WAN connection service in a device
/// description.
fn control_url(xml: &str) -> Option<(&'static str, String)> {
    for service in IGD_SERVICES {
        let Some(at) = xml.find(&format!("<serviceType>{service}</serviceType>")) else { continue };
        if let Some((url, _)) = element(xml, "controlURL", at) {
            return Some((service, url.to_string()));
        }
    }
    None
}

fn http(addr: SocketAddrV4, request: &str) -> Option<String> {
    let mut s = TcpStream::connect_timeout(&SocketAddr::V4(addr), Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(3))).ok()?;
    s.write_all(request.as_bytes()).ok()?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(4);
    while out.len() < HTTP_LIMIT && Instant::now() < deadline {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&out).into_owned();
    text.starts_with("HTTP/1.").then_some(text).filter(|t| t.split(' ').nth(1) == Some("200"))
}

fn soap(addr: SocketAddrV4, path: &str, service: &str, action: &str, args: &str) -> Option<String> {
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>"
    );
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service}#{action}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    http(addr, &req)
}

/// A path the router may name: it goes into a request line as is.
fn url_path(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 512 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/%?".contains(&b))
}

fn upnp_map(local: Ipv4Addr, port: u16, lifetime: Duration) -> Option<Mapping> {
    let s = UdpSocket::bind((local, 0)).ok()?;
    let search = format!("M-SEARCH * HTTP/1.1\r\nHOST: {SSDP}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n");
    s.send_to(search.as_bytes(), SSDP).ok()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; 2048];
    while let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
        s.set_read_timeout(Some(left)).ok()?;
        let Ok((n, _)) = s.recv_from(&mut buf) else { break };
        let Some((addr, path)) = ssdp_location(&String::from_utf8_lossy(&buf[..n])).as_deref().and_then(split_url).filter(|(_, p)| url_path(p)) else { continue };
        if let Some(m) = upnp_map_at(addr, &path, local, port, lifetime) {
            return Some(m);
        }
    }
    None
}

/// Map `port` at the gateway whose device description is at `addr` and `path`.
fn upnp_map_at(addr: SocketAddrV4, path: &str, local: Ipv4Addr, port: u16, lifetime: Duration) -> Option<Mapping> {
    let desc = http(addr, &format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"))?;
    let (service, control) = control_url(&desc)?;
    let control = if control.starts_with("http://") { split_url(&control).map(|(_, p)| p)? } else { control };
    if !url_path(&control) {
        return None;
    }
    let args = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>{local}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>z0d</NewPortMappingDescription><NewLeaseDuration>{}</NewLeaseDuration>",
        lifetime.as_secs()
    );
    soap(addr, &control, service, "AddPortMapping", &args)?;
    let external_ip = soap(addr, &control, service, "GetExternalIPAddress", "").and_then(|r| element(&r, "NewExternalIPAddress", 0).and_then(|(ip, _)| ip.parse().ok()));
    Some(Mapping { external_port: port, external_ip, how: "UPnP", gateway: Gateway::Upnp { addr, control, service } })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn router_paths_are_plain_url_paths() {
        assert!(url_path("/ctl/IPConn"));
        assert!(url_path("/upnp/control?id=1"));
        for p in ["ctl", "/a b", "/a\r\nHost: x", "/a\u{0}", "/<x>", "/a\"b"] {
            assert!(!url_path(p), "{p:?}");
        }
    }

    #[test]
    fn default_gateway_from_the_route_table() {
        let t = "Iface\tDestination\tGateway \tFlags\nwlan0\t0000A8C0\t00000000\t0001\nwlan0\t00000000\t0101A8C0\t0003\n";
        assert_eq!(route_gateway(t), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(route_gateway("Iface\tDestination\tGateway\n"), None);
        assert_eq!(route_interface(t).as_deref(), Some("wlan0"));
    }

    #[test]
    fn ssdp_answers_and_urls() {
        let a = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        let loc = ssdp_location(a).unwrap();
        assert_eq!(split_url(&loc), Some(("192.168.1.1:5000".parse().unwrap(), "/rootDesc.xml".into())));
        assert_eq!(split_url("http://10.0.0.1"), Some(("10.0.0.1:80".parse().unwrap(), "/".into())));
        assert_eq!(split_url("http://8.8.8.8:80/x"), None, "only a router on this LAN");
        assert_eq!(split_url("https://192.168.1.1/x"), None);
    }

    #[test]
    fn the_wan_service_and_its_control_url() {
        let xml = "<root><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3f</controlURL></service>\
                   <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><SCPDURL>/x.xml</SCPDURL><controlURL>/ctl/IPConn</controlURL></service></root>";
        assert_eq!(control_url(xml), Some(("urn:schemas-upnp-org:service:WANIPConnection:1", "/ctl/IPConn".into())));
        assert_eq!(control_url("<root/>"), None);
        let r = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.9</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
        assert_eq!(element(r, "NewExternalIPAddress", 0).map(|(v, _)| v), Some("203.0.113.9"));
    }

    #[test]
    fn no_mapping_through_a_tunnel() {
        for name in ["tun0", "wg0", "ppp0", "utun3", "tap1", "tailscale0"] {
            assert!(tunnel_name(name), "{name}");
        }
        for name in ["eth0", "wlan0", "en0", "enp3s0", "wlp2s0"] {
            assert!(!tunnel_name(name), "{name}");
        }
        assert!(tunnel_type(65534) && tunnel_type(512) && !tunnel_type(1));
        assert!(windows_tunnel("Wi-Fi 2|WireGuard Tunnel|Unspecified"));
        assert!(windows_tunnel("Ethernet 3|TAP-Windows Adapter V9|802.3"));
        assert!(windows_tunnel("VPN|Wintun Userspace Tunnel|Unspecified"));
        assert!(!windows_tunnel("Wi-Fi|Intel(R) Wi-Fi 6 AX201 160MHz|Native 802.11"));
        let t = "Iface\tDestination\tGateway\nwg0\t00000000\t00000000\t0001\neth0\t0000A8C0\t00000000\t0001\n";
        assert_eq!(route_interface(t).as_deref(), Some("wg0"));
    }

    #[test]
    fn no_mapping_when_peers_see_another_address_than_the_router() {
        let home = Some(Ipv4Addr::new(203, 0, 113, 7));
        assert!(hides_this_node(home, Some("198.51.100.20".parse().unwrap())), "a VPN exit");
        assert!(!hides_this_node(home, Some("203.0.113.7".parse().unwrap())));
        assert!(!hides_this_node(home, None), "not known yet: the caller waits");
        assert!(!hides_this_node(None, Some("198.51.100.20".parse().unwrap())));
    }

    /// A NAT-PMP gateway on loopback that maps, renews and removes; it keeps the lifetimes asked.
    fn natpmp_gateway() -> (SocketAddr, Arc<Mutex<Vec<u32>>>) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            while let Ok((n, from)) = s.recv_from(&mut buf) {
                let answer = match (n, buf[1]) {
                    (2, 0) => vec![0, 128, 0, 0, 0, 0, 0, 1, 203, 0, 113, 7],
                    (12, 2) => {
                        seen.lock().unwrap().push(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]));
                        let mut a = vec![0, 130, 0, 0, 0, 0, 0, 1];
                        a.extend_from_slice(&buf[4..12]);
                        a
                    }
                    _ => continue,
                };
                let _ = s.send_to(&answer, from);
            }
        });
        (addr, asked)
    }

    #[test]
    fn a_nat_pmp_mapping_is_made_renewed_and_removed() {
        let (gw, asked) = natpmp_gateway();
        let m = natpmp_map(gw, 9935, Duration::from_secs(3600)).unwrap();
        assert_eq!((m.external_port, m.external_ip, m.how), (9935, Some(Ipv4Addr::new(203, 0, 113, 7)), "NAT-PMP"));
        assert_eq!(natpmp_map(gw, 9935, Duration::from_secs(3600)), Some(m.clone()), "renewed");
        hold(m.clone(), 9935);
        release();
        assert_eq!(*asked.lock().unwrap(), [3600, 3600, 0], "removed with a lifetime of 0");
        release();
        assert_eq!(asked.lock().unwrap().len(), 3, "once");
    }

    /// A UPnP gateway on loopback: its description and the WAN service; it keeps the actions.
    fn upnp_gateway() -> (SocketAddrV4, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = l.local_addr().unwrap() else { unreachable!() };
        let actions = Arc::new(Mutex::new(Vec::new()));
        let seen = actions.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { continue };
                let mut req = vec![0u8; 8192];
                let n = c.read(&mut req).unwrap_or(0);
                let req = String::from_utf8_lossy(&req[..n]).to_string();
                let body = if req.starts_with("GET /desc.xml") {
                    "<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></root>".to_string()
                } else if let Some(action) = req.split("SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#").nth(1).and_then(|r| r.split('"').next()) {
                    seen.lock().unwrap().push(action.to_string());
                    format!("<s:Envelope><s:Body><u:{action}Response><NewExternalIPAddress>203.0.113.8</NewExternalIPAddress></u:{action}Response></s:Body></s:Envelope>")
                } else {
                    continue;
                };
                let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        (addr, actions)
    }

    #[test]
    fn a_upnp_mapping_is_made_renewed_and_removed() {
        let (gw, actions) = upnp_gateway();
        let local = Ipv4Addr::new(192, 168, 1, 20);
        let m = upnp_map_at(gw, "/desc.xml", local, 9935, Duration::from_secs(3600)).unwrap();
        assert_eq!((m.external_port, m.external_ip, m.how), (9935, Some(Ipv4Addr::new(203, 0, 113, 8)), "UPnP"));
        assert!(upnp_map_at(gw, "/desc.xml", local, 9935, Duration::from_secs(3600)).is_some());
        unmap(&m, 9935);
        assert_eq!(*actions.lock().unwrap(), ["AddPortMapping", "GetExternalIPAddress", "AddPortMapping", "GetExternalIPAddress", "DeletePortMapping"]);
    }
}
