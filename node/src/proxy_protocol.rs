//! The HAProxy PROXY protocol, versions 1 and 2, as a server reads it.
//!
//! A reverse proxy that forwards clients from loopback (a Tor onion service,
//! HAProxy, nginx `proxy_protocol on`) can send one header at the start of
//! each connection naming the client it is forwarding. The Electrum and
//! Esplora servers read it when their `-electrumproxyprotocol` /
//! `-esploraproxyprotocol` option is on and key their per-client limits on
//! the address it names, so every client behind the proxy is not one
//! loopback address. Tor's `HiddenServiceExportCircuitID haproxy` sends a v1
//! header whose source address is `fc00:dead:beef:4dad::/64` with the
//! circuit's id in the low 32 bits: one key per circuit.
//!
//! The header is trusted only from a loopback peer: anyone who can reach the
//! listener directly could otherwise name any address they like. See
//! <https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt>.
//!
//! [`parse`] is the pure parser (fuzzed: `fuzz/fuzz_targets/proxy_header.rs`);
//! [`read_header`] reads one header off a stream without reading past it, so
//! the bytes that follow (a TLS handshake, an HTTP request, an Electrum line)
//! are left for the server.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// The longest v1 header, CRLF included (spec section 2.1).
pub const V1_MAX_LEN: usize = 107;
/// The v2 signature (spec section 2.2).
pub const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
/// The most bytes a v2 header may carry after its fixed 16, addresses and
/// TLVs together. The spec allows 65,535; the addresses need at most 216
/// (AF_UNIX) and the TLVs a proxy sends in practice (ALPN, authority, a
/// unique id, SSL details) a few hundred, so a larger header is refused
/// rather than buffered.
pub const V2_MAX_PAYLOAD: usize = 1024;
/// How long a connection may take to send its header before it is closed
/// when the option is on. A proxy sends the header with the connection, so
/// this only has to outlast a busy host.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// What a header says about the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyHeader {
    /// The client's address, or `None` when the header carries none: a v1
    /// `UNKNOWN`, a v2 `LOCAL` (a proxy's own health check), or a v2 family
    /// other than TCP or UDP over IPv4 or IPv6. The spec says the receiver
    /// then uses the connection's own addresses.
    pub source: Option<SocketAddr>,
}

/// Why a header was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    /// More bytes are needed (from [`parse`] only).
    #[error("incomplete PROXY header")]
    Incomplete,
    /// Neither a v1 nor a v2 header.
    #[error("not a PROXY protocol header")]
    NotProxy,
    /// A v1 or v2 header that does not follow the spec.
    #[error("malformed PROXY header: {0}")]
    Malformed(&'static str),
    /// The connection closed, or failed, before the header was complete.
    #[error("connection ended before the PROXY header: {0}")]
    Io(String),
    /// No complete header within [`HEADER_TIMEOUT`].
    #[error("no PROXY header within {0:?}")]
    Timeout(Duration),
}

/// Parse one header from the start of `buf`. On success returns the header
/// and the number of bytes it took; bytes after it are not looked at.
/// [`ProxyError::Incomplete`] means `buf` is a valid prefix so far.
pub fn parse(buf: &[u8]) -> Result<(ProxyHeader, usize), ProxyError> {
    if buf.is_empty() {
        return Err(ProxyError::Incomplete);
    }
    if buf[0] == b'P' {
        return parse_v1(buf);
    }
    if buf[0] == V2_SIGNATURE[0] {
        return parse_v2(buf);
    }
    Err(ProxyError::NotProxy)
}

fn parse_v1(buf: &[u8]) -> Result<(ProxyHeader, usize), ProxyError> {
    const PREFIX: &[u8] = b"PROXY ";
    let n = buf.len().min(PREFIX.len());
    if buf[..n] != PREFIX[..n] {
        return Err(ProxyError::NotProxy);
    }
    // The line ends at the first CRLF, which must come within the limit.
    let window = &buf[..buf.len().min(V1_MAX_LEN)];
    let Some(cr) = window.windows(2).position(|w| w == b"\r\n") else {
        if buf.len() >= V1_MAX_LEN {
            return Err(ProxyError::Malformed("v1 line longer than 107 bytes"));
        }
        // A lone '\n', or a '\r' followed by anything but '\n', can never
        // become a valid line.
        if let Some(i) = window.iter().position(|&b| b == b'\n' || b == b'\r')
            && (window[i] == b'\n' || i + 1 < window.len())
        {
            return Err(ProxyError::Malformed("v1 line has a bare CR or LF"));
        }
        return Err(ProxyError::Incomplete);
    };
    let len = cr + 2;
    // The prefix holds no CR, so the CRLF comes after it.
    let line = std::str::from_utf8(&buf[PREFIX.len()..cr])
        .map_err(|_| ProxyError::Malformed("v1 line is not ASCII"))?;
    let mut fields = line.split(' ');
    let proto = fields.next().unwrap_or("");
    match proto {
        // "UNKNOWN" may be followed by anything up to the CRLF.
        "UNKNOWN" => Ok((ProxyHeader { source: None }, len)),
        "TCP4" | "TCP6" => {
            let parts: Vec<&str> = fields.collect();
            let [src, dst, sport, dport] = parts[..] else {
                return Err(ProxyError::Malformed(
                    "v1 TCP line needs four single-space-separated fields",
                ));
            };
            let (src, _dst): (IpAddr, IpAddr) = if proto == "TCP4" {
                (
                    IpAddr::V4(
                        src.parse::<Ipv4Addr>()
                            .map_err(|_| ProxyError::Malformed("bad v1 TCP4 source"))?,
                    ),
                    IpAddr::V4(
                        dst.parse::<Ipv4Addr>()
                            .map_err(|_| ProxyError::Malformed("bad v1 TCP4 destination"))?,
                    ),
                )
            } else {
                (
                    IpAddr::V6(
                        src.parse::<Ipv6Addr>()
                            .map_err(|_| ProxyError::Malformed("bad v1 TCP6 source"))?,
                    ),
                    IpAddr::V6(
                        dst.parse::<Ipv6Addr>()
                            .map_err(|_| ProxyError::Malformed("bad v1 TCP6 destination"))?,
                    ),
                )
            };
            let sport = parse_port(sport)?;
            parse_port(dport)?;
            Ok((
                ProxyHeader {
                    source: Some(SocketAddr::new(src, sport)),
                },
                len,
            ))
        }
        _ => Err(ProxyError::Malformed("unknown v1 protocol")),
    }
}

/// A v1 port: 1 to 5 decimal digits, at most 65535.
fn parse_port(s: &str) -> Result<u16, ProxyError> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::Malformed("bad v1 port"));
    }
    s.parse::<u16>()
        .map_err(|_| ProxyError::Malformed("bad v1 port"))
}

fn parse_v2(buf: &[u8]) -> Result<(ProxyHeader, usize), ProxyError> {
    let n = buf.len().min(V2_SIGNATURE.len());
    if buf[..n] != V2_SIGNATURE[..n] {
        return Err(ProxyError::NotProxy);
    }
    if buf.len() < 16 {
        return Err(ProxyError::Incomplete);
    }
    let ver_cmd = buf[12];
    if ver_cmd >> 4 != 2 {
        return Err(ProxyError::Malformed("v2 version is not 2"));
    }
    let local = match ver_cmd & 0x0F {
        0 => true,
        1 => false,
        _ => {
            return Err(ProxyError::Malformed(
                "v2 command is neither LOCAL nor PROXY",
            ));
        }
    };
    let fam = buf[13];
    let payload = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if payload > V2_MAX_PAYLOAD {
        return Err(ProxyError::Malformed("v2 header longer than satd accepts"));
    }
    let len = 16 + payload;
    // A LOCAL header (a proxy's own connection, such as a health check)
    // carries no client: the spec says its address block is ignored, so its
    // length is not checked against the family.
    if local {
        if buf.len() < len {
            return Err(ProxyError::Incomplete);
        }
        return Ok((ProxyHeader { source: None }, len));
    }
    // The address block's length for TCP/UDP over IPv4 (0x11, 0x12) and
    // IPv6 (0x21, 0x22). Other families carry no address satd uses.
    let addr_len = match fam {
        0x11 | 0x12 => Some(12),
        0x21 | 0x22 => Some(36),
        _ => None,
    };
    if let Some(need) = addr_len
        && payload < need
    {
        return Err(ProxyError::Malformed(
            "v2 length shorter than its addresses",
        ));
    }
    if buf.len() < len {
        return Err(ProxyError::Incomplete);
    }
    let a = &buf[16..len];
    let source = match fam {
        0x11 | 0x12 => {
            let ip = Ipv4Addr::new(a[0], a[1], a[2], a[3]);
            let port = u16::from_be_bytes([a[8], a[9]]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x21 | 0x22 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&a[..16]);
            let port = u16::from_be_bytes([a[32], a[33]]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    };
    Ok((ProxyHeader { source }, len))
}

/// Read one header off `stream`, consuming exactly its bytes, within
/// [`HEADER_TIMEOUT`].
///
/// A v1 header is at least 15 bytes (`PROXY UNKNOWN\r\n`) and a v2 header at
/// least 16, so the first 15 are read whole, and the rest a byte at a time
/// (v1) or by the length the header gives (v2). Byte-at-a-time is at most 92
/// small reads from a loopback proxy, once per connection.
pub async fn read_header<R>(stream: &mut R) -> Result<ProxyHeader, ProxyError>
where
    R: AsyncRead + Unpin,
{
    read_header_within(stream, HEADER_TIMEOUT).await
}

/// [`read_header`] under an explicit budget, for tests.
pub async fn read_header_within<R>(
    stream: &mut R,
    budget: Duration,
) -> Result<ProxyHeader, ProxyError>
where
    R: AsyncRead + Unpin,
{
    match tokio::time::timeout(budget, read_header_inner(stream)).await {
        Ok(r) => r,
        Err(_) => Err(ProxyError::Timeout(budget)),
    }
}

async fn read_header_inner<R>(stream: &mut R) -> Result<ProxyHeader, ProxyError>
where
    R: AsyncRead + Unpin,
{
    let io = |e: std::io::Error| ProxyError::Io(e.to_string());
    let mut buf = [0u8; 16 + V2_MAX_PAYLOAD];
    let mut have = 15;
    stream.read_exact(&mut buf[..have]).await.map_err(io)?;
    loop {
        match parse(&buf[..have]) {
            Ok((header, used)) => {
                debug_assert_eq!(used, have, "the reader never reads past the header");
                return Ok(header);
            }
            Err(ProxyError::Incomplete) => {}
            Err(e) => return Err(e),
        }
        // How many more bytes the header needs, at least: one for a v1 line,
        // the rest of the fixed part or the payload for v2.
        let want = if buf[0] == V2_SIGNATURE[0] {
            if have < 16 {
                16 - have
            } else {
                16 + usize::from(u16::from_be_bytes([buf[14], buf[15]])) - have
            }
        } else {
            1
        };
        if have + want > buf.len() {
            return Err(ProxyError::Malformed("header longer than satd accepts"));
        }
        stream
            .read_exact(&mut buf[have..have + want])
            .await
            .map_err(io)?;
        have += want;
    }
}

/// Who a connection is, for per-client limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientAddr {
    /// The client's address: the PROXY header's source when there was one,
    /// otherwise the TCP peer's.
    pub ip: IpAddr,
    /// Whether the connection came through a listener with PROXY protocol
    /// on. A client that did is never exempt as local, even when the header
    /// named no address and `ip` is the proxy's loopback.
    pub via_proxy: bool,
}

impl ClientAddr {
    /// A client connected straight to the listener.
    pub fn direct(peer: IpAddr) -> Self {
        Self {
            ip: peer,
            via_proxy: false,
        }
    }

    /// A client named by a PROXY header read from `peer`.
    pub fn proxied(header: &ProxyHeader, peer: IpAddr) -> Self {
        Self {
            ip: header.source.map(|s| s.ip()).unwrap_or(peer),
            via_proxy: true,
        }
    }

    /// A loopback client that did not come through a PROXY listener: the
    /// node's own user. Per-client limits do not apply to it, as
    /// `-electrummaxconnsperip` never has.
    pub fn is_local(&self) -> bool {
        !self.via_proxy && self.ip.to_canonical().is_loopback()
    }

    /// The key per-client limits count this client under; see [`client_key`].
    pub fn key(&self) -> IpAddr {
        client_key(self.ip, self.via_proxy)
    }
}

/// The address range Tor's `HiddenServiceExportCircuitID haproxy` puts its
/// circuit ids in: `fc00:dead:beef:4dad::/64`, the id in the low 32 bits.
pub const TOR_CIRCUIT_PREFIX: u128 = 0xfc00_dead_beef_4dad_u128 << 64;

/// The key `ip` is counted under: an IPv4 address (an IPv4-mapped IPv6
/// address counting as the IPv4 address it maps) as itself, an IPv6 address
/// as its /64, since a host is usually given a whole /64 and could otherwise
/// rotate through it. Tor's circuit-id range is the exception, but only for
/// an address a PROXY header named (`via_proxy`): each such address is a
/// different onion circuit, so each is its own key. A client that connects
/// directly from an address in that range is an ordinary IPv6 host and is
/// keyed by its /64, so it cannot rotate through the range for more budget.
pub fn client_key(ip: IpAddr, via_proxy: bool) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = !((1u128 << 64) - 1);
            if via_proxy && bits & mask == TOR_CIRCUIT_PREFIX {
                IpAddr::V6(v6)
            } else {
                IpAddr::V6(Ipv6Addr::from(bits & mask))
            }
        }
        v4 => v4,
    }
}

/// Whether a PROXY header may be read from `peer`: only from loopback.
pub fn trusted_peer(peer: IpAddr) -> bool {
    peer.to_canonical().is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v1(s: &str) -> Result<(ProxyHeader, usize), ProxyError> {
        parse(s.as_bytes())
    }

    #[test]
    fn a_v1_tcp4_header_names_the_source() {
        let line = "PROXY TCP4 192.0.2.1 198.51.100.2 56324 50001\r\n";
        let (h, used) = v1(line).unwrap();
        assert_eq!(used, line.len());
        assert_eq!(h.source, Some("192.0.2.1:56324".parse().unwrap()));
    }

    #[test]
    fn a_v1_tcp6_header_from_tor_names_the_circuit() {
        let line = "PROXY TCP6 fc00:dead:beef:4dad::0:1b2c ::1 65535 50001\r\n";
        let (h, _) = v1(line).unwrap();
        let src = h.source.unwrap();
        assert_eq!(
            src.ip(),
            "fc00:dead:beef:4dad::1b2c".parse::<IpAddr>().unwrap()
        );
        // Each circuit is its own key; an ordinary IPv6 client is its /64.
        assert_eq!(client_key(src.ip(), true), src.ip());
        assert_ne!(
            client_key("fc00:dead:beef:4dad::1".parse().unwrap(), true),
            client_key("fc00:dead:beef:4dad::2".parse().unwrap(), true)
        );
        assert_eq!(
            client_key("2001:db8:1:2::1".parse().unwrap(), true),
            client_key("2001:db8:1:2::ffff".parse().unwrap(), true)
        );
    }

    /// Only a PROXY header's address in the Tor range is keyed on its own: a
    /// client connecting directly from that range is keyed by its /64, so it
    /// cannot rotate addresses for more budget.
    #[test]
    fn a_direct_client_in_the_tor_range_is_keyed_by_its_64() {
        let a: IpAddr = "fc00:dead:beef:4dad::1".parse().unwrap();
        let b: IpAddr = "fc00:dead:beef:4dad::2".parse().unwrap();
        assert_eq!(ClientAddr::direct(a).key(), ClientAddr::direct(b).key());
        let header = |ip| ProxyHeader {
            source: Some(SocketAddr::new(ip, 1)),
        };
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert_ne!(
            ClientAddr::proxied(&header(a), lo).key(),
            ClientAddr::proxied(&header(b), lo).key()
        );
    }

    #[test]
    fn a_v1_unknown_header_carries_no_source() {
        assert_eq!(
            v1("PROXY UNKNOWN\r\n").unwrap(),
            (ProxyHeader { source: None }, 15)
        );
        let line = "PROXY UNKNOWN ffff:f...f:ffff 1.2.3.4 1 2\r\n";
        assert_eq!(v1(line).unwrap().1, line.len());
    }

    #[test]
    fn bytes_after_the_header_are_left_alone() {
        let wire = b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n{\"id\":1}\n";
        let (_, used) = parse(wire).unwrap();
        assert_eq!(&wire[used..], b"{\"id\":1}\n");
    }

    #[test]
    fn malformed_v1_headers_are_refused() {
        for bad in [
            "PROXY TCP4 192.0.2.1 192.0.2.2 1\r\n",
            "PROXY TCP4 192.0.2.1  192.0.2.2 1 2\r\n",
            "PROXY TCP4 ::1 ::1 1 2\r\n",
            "PROXY TCP6 192.0.2.1 192.0.2.2 1 2\r\n",
            "PROXY TCP4 192.0.2.1 192.0.2.2 1 65536\r\n",
            "PROXY TCP4 192.0.2.1 192.0.2.2 -1 2\r\n",
            "PROXY TCP4 192.0.2.1 192.0.2.2 +1 2\r\n",
            "PROXY TCP4 192.0.2.1 192.0.2.2 1 2 3\r\n",
            "PROXY UDP4 192.0.2.1 192.0.2.2 1 2\r\n",
            "PROXY TCP4 192.0.2.1 192.0.2.2 1 2\n",
            "PROXY TCP4 192.0.2.1\r192.0.2.2 1 2\r\n",
        ] {
            assert!(
                matches!(v1(bad), Err(ProxyError::Malformed(_))),
                "{bad:?} gave {:?}",
                v1(bad)
            );
        }
        let long = format!("PROXY UNKNOWN {}\r\n", "x".repeat(100));
        assert!(matches!(v1(&long), Err(ProxyError::Malformed(_))));
    }

    #[test]
    fn something_else_is_not_a_header() {
        for other in [
            "{\"id\":1,\"method\":\"server.version\"}\n",
            "GET / HTTP/1.1\r\n",
            "PROXX TCP4",
            "\u{16}\u{3}\u{1}",
        ] {
            assert_eq!(v1(other), Err(ProxyError::NotProxy), "{other:?}");
        }
    }

    #[test]
    fn a_prefix_is_incomplete() {
        let line = "PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n";
        for i in 1..line.len() {
            assert_eq!(v1(&line[..i]), Err(ProxyError::Incomplete), "{i}");
        }
    }

    fn v2_header(cmd: u8, fam: u8, addrs: &[u8], tlvs: &[u8]) -> Vec<u8> {
        let mut out = V2_SIGNATURE.to_vec();
        out.push(0x20 | cmd);
        out.push(fam);
        let len = (addrs.len() + tlvs.len()) as u16;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(addrs);
        out.extend_from_slice(tlvs);
        out
    }

    #[test]
    fn v2_headers_parse() {
        let mut a4 = vec![192, 0, 2, 9, 127, 0, 0, 1];
        a4.extend_from_slice(&4242u16.to_be_bytes());
        a4.extend_from_slice(&80u16.to_be_bytes());
        let h = v2_header(1, 0x11, &a4, &[0x04, 0x00, 0x01, 0xAA]);
        let (p, used) = parse(&h).unwrap();
        assert_eq!(used, h.len());
        assert_eq!(p.source, Some("192.0.2.9:4242".parse().unwrap()));

        let mut a6 = Vec::new();
        a6.extend_from_slice(
            &"fc00:dead:beef:4dad::7"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        a6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        a6.extend_from_slice(&1u16.to_be_bytes());
        a6.extend_from_slice(&2u16.to_be_bytes());
        let (p, _) = parse(&v2_header(1, 0x21, &a6, &[])).unwrap();
        assert_eq!(p.source.unwrap().port(), 1);

        // LOCAL carries no client, whatever its addresses say.
        assert_eq!(parse(&v2_header(0, 0x11, &a4, &[])).unwrap().0.source, None);
        // UNSPEC and AF_UNIX carry none either.
        assert_eq!(parse(&v2_header(1, 0x00, &[], &[])).unwrap().0.source, None);
        // Too short for its family, a bad version, a bad command.
        assert!(matches!(
            parse(&v2_header(1, 0x21, &a4, &[])),
            Err(ProxyError::Malformed(_))
        ));
        let mut bad = v2_header(1, 0x11, &a4, &[]);
        bad[12] = 0x11;
        assert!(matches!(parse(&bad), Err(ProxyError::Malformed(_))));
        bad[12] = 0x22;
        assert!(matches!(parse(&bad), Err(ProxyError::Malformed(_))));
        let big = v2_header(1, 0x11, &a4, &vec![0u8; V2_MAX_PAYLOAD]);
        assert!(matches!(parse(&big), Err(ProxyError::Malformed(_))));
        for i in 1..16 {
            assert_eq!(parse(&h[..i]), Err(ProxyError::Incomplete), "{i}");
        }
    }

    /// A LOCAL header's address block is ignored, so one shorter than its
    /// family's addresses (or empty) is still the proxy's own connection.
    #[test]
    fn a_v2_local_header_with_a_short_body_is_accepted() {
        let h = v2_header(0, 0x21, &[1, 2, 3, 4], &[]);
        assert_eq!(parse(&h), Ok((ProxyHeader { source: None }, h.len())));
        let h = v2_header(0, 0x11, &[], &[]);
        assert_eq!(parse(&h), Ok((ProxyHeader { source: None }, 16)));
        // The same short body on a PROXY header is still refused.
        assert!(matches!(
            parse(&v2_header(1, 0x21, &[1, 2, 3, 4], &[])),
            Err(ProxyError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn read_header_consumes_only_the_header() {
        let wire = b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\nrest".to_vec();
        let mut r = std::io::Cursor::new(wire);
        let h = read_header(&mut r).await.unwrap();
        assert_eq!(
            h.source.unwrap().ip(),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
        let mut rest = String::new();
        r.read_to_string(&mut rest).await.unwrap();
        assert_eq!(rest, "rest");

        let mut a4 = vec![192, 0, 2, 9, 127, 0, 0, 1, 0, 1, 0, 2];
        a4.extend_from_slice(&[0x04, 0x00, 0x00]);
        let mut wire = v2_header(1, 0x11, &a4, &[]);
        wire.extend_from_slice(b"GET");
        let mut r = std::io::Cursor::new(wire);
        assert!(read_header(&mut r).await.unwrap().source.is_some());
        let mut rest = String::new();
        r.read_to_string(&mut rest).await.unwrap();
        assert_eq!(rest, "GET");

        let mut r = std::io::Cursor::new(b"PROXY UNKNOWN\r\nX".to_vec());
        assert_eq!(read_header(&mut r).await.unwrap().source, None);
    }

    #[tokio::test]
    async fn a_missing_header_is_refused() {
        let mut r = std::io::Cursor::new(b"{\"id\":1,\"method\":\"x\"}\n".to_vec());
        assert_eq!(read_header(&mut r).await, Err(ProxyError::NotProxy));
        // Too short to be a header: the stream ends first.
        let mut r = std::io::Cursor::new(b"PROXY".to_vec());
        assert!(matches!(read_header(&mut r).await, Err(ProxyError::Io(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_times_out() {
        // The client end stays open and sends nothing.
        let (_client, mut server) = tokio::io::duplex(64);
        let r = read_header_within(&mut server, Duration::from_secs(5)).await;
        assert_eq!(r, Err(ProxyError::Timeout(Duration::from_secs(5))));
    }

    #[test]
    fn only_loopback_is_trusted_and_proxied_clients_are_never_local() {
        assert!(trusted_peer("127.0.0.1".parse().unwrap()));
        assert!(trusted_peer("::1".parse().unwrap()));
        assert!(trusted_peer("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!trusted_peer("192.0.2.1".parse().unwrap()));
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(ClientAddr::direct(lo).is_local());
        assert!(!ClientAddr::proxied(&ProxyHeader { source: None }, lo).is_local());
        assert!(!ClientAddr::direct("192.0.2.1".parse().unwrap()).is_local());
    }
}
