//! Opening the P2P port on a home router: NAT-PMP (RFC 6886) to the default gateway, then
//! UPnP IGD (SSDP discovery and a SOAP `AddPortMapping`). Used by nodes that ask for it
//! (`z0d --upnp`, the desktop wallet unless turned off); never with a proxy.
//!
//! A mapping only makes the port reachable in principle. The node advertises its address
//! only after a peer has dialed it back (`crate::p2p`, `CheckReach`).

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// A port mapping made on the router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub external_port: u16,
    /// The router's public address, when it told us.
    pub external_ip: Option<Ipv4Addr>,
    pub how: &'static str,
}

const NATPMP_PORT: u16 = 5351;
const SSDP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const HTTP_LIMIT: usize = 64 * 1024;
const IGD_SERVICES: [&str; 3] = ["urn:schemas-upnp-org:service:WANIPConnection:2", "urn:schemas-upnp-org:service:WANIPConnection:1", "urn:schemas-upnp-org:service:WANPPPConnection:1"];

/// Map TCP `port` for `lifetime` (renew before it ends). `None` when no router agreed.
pub fn map(port: u16, lifetime: Duration) -> Option<Mapping> {
    let local = local_ipv4()?;
    for gw in gateways(local) {
        if let Some(m) = natpmp_map(gw, port, lifetime) {
            return Some(m);
        }
    }
    upnp_map(local, port, lifetime)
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

fn natpmp_request(gw: Ipv4Addr, req: &[u8], want: usize) -> Option<Vec<u8>> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect((gw, NATPMP_PORT)).ok()?;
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

fn natpmp_map(gw: Ipv4Addr, port: u16, lifetime: Duration) -> Option<Mapping> {
    let mut req = vec![0u8, 2, 0, 0];
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&(lifetime.as_secs().min(u64::from(u32::MAX)) as u32).to_be_bytes());
    let r = natpmp_request(gw, &req, 16)?;
    let external_port = u16::from_be_bytes([r[10], r[11]]);
    let external_ip = natpmp_request(gw, &[0, 0], 12).map(|r| Ipv4Addr::new(r[8], r[9], r[10], r[11]));
    Some(Mapping { external_port, external_ip, how: "NAT-PMP" })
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
        let Some(desc) = http(addr, &format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")) else { continue };
        let Some((service, control)) = control_url(&desc) else { continue };
        let control = if control.starts_with("http://") { split_url(&control).map(|(_, p)| p)? } else { control };
        if !url_path(&control) {
            continue;
        }
        let args = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>{local}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>z0d</NewPortMappingDescription><NewLeaseDuration>{}</NewLeaseDuration>",
            lifetime.as_secs()
        );
        soap(addr, &control, service, "AddPortMapping", &args)?;
        let external_ip = soap(addr, &control, service, "GetExternalIPAddress", "")
            .and_then(|r| element(&r, "NewExternalIPAddress", 0).and_then(|(ip, _)| ip.parse().ok()));
        return Some(Mapping { external_port: port, external_ip, how: "UPnP" });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
