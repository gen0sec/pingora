// Copyright 2025 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Utilities for consuming the HAProxy PROXY protocol preface from transport streams.

use bytes::Bytes;
use log::{debug, trace};
use pingora_error::{Error, ErrorType, OrErr, Result};
use std::net::{IpAddr, SocketAddr as StdSocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

use crate::protocols::l4::socket::SocketAddr;
use crate::protocols::l4::stream::Stream;

/// Re-export the parsed header type from the underlying `proxy_protocol` crate for convenience.
pub use proxy_protocol::ProxyHeader;

/// Re-export the v2 extension TLV enum so callers of
/// `set_proxy_v2_tlv_callback` (registered in `listeners::mod`) can
/// pattern-match on `ExtensionTlv::Custom { type_id, value }` for
/// application-defined TLVs in the `0xE0..=0xEF` range.
pub use proxy_protocol::version2::ExtensionTlv;

/// Maximum number of bytes a PROXY protocol v1 header can occupy, including CRLF.
pub const MAX_PROXY_V1_HEADER_LEN: usize = 108;
/// Maximum number of bytes a PROXY protocol v2 header can occupy (16 bytes header + 64k body).
pub const MAX_PROXY_HEADER_LEN: usize = 16 + 65_535;

const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

static PROXY_PROTOCOL_ENABLED: AtomicBool = AtomicBool::new(false);

/// Enable or disable global PROXY protocol parsing.
pub fn set_proxy_protocol_enabled(enable: bool) {
    PROXY_PROTOCOL_ENABLED.store(enable, Ordering::Relaxed);
}

/// Check whether global PROXY protocol parsing is enabled.
pub fn proxy_protocol_enabled() -> bool {
    PROXY_PROTOCOL_ENABLED.load(Ordering::Relaxed)
}

static PROXY_PROTOCOL_HEADER_TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);

/// Bound the wait for a PROXY protocol header on every downstream connection.
///
/// `None` (the default) and `Some(Duration::ZERO)` leave the wait unbounded. A non-zero bound
/// shorter than 1 ms is rounded up to 1 ms.
pub fn set_proxy_protocol_header_timeout(t: Option<Duration>) {
    let ms = match t {
        Some(d) if !d.is_zero() => u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1),
        _ => 0,
    };
    PROXY_PROTOCOL_HEADER_TIMEOUT_MS.store(ms, Ordering::Relaxed);
}

/// The bound set by [`set_proxy_protocol_header_timeout`], or `None` when unbounded.
pub fn proxy_protocol_header_timeout() -> Option<Duration> {
    match PROXY_PROTOCOL_HEADER_TIMEOUT_MS.load(Ordering::Relaxed) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    }
}

/// A source range allowed to send PROXY protocol headers: a network address and a prefix length.
pub type TrustedSource = (IpAddr, u8);

static TRUSTED_SOURCES: RwLock<Option<Arc<[TrustedSource]>>> = RwLock::new(None);

/// Replace the list of peers whose PROXY protocol headers are honoured.
///
/// The list starts empty, which trusts nobody. A connection that already read the previous list
/// keeps it.
pub fn set_proxy_protocol_trusted_sources(sources: Vec<TrustedSource>) {
    let list: Arc<[TrustedSource]> = Arc::from(sources);
    *TRUSTED_SOURCES.write().unwrap_or_else(|e| e.into_inner()) = Some(list);
}

/// The list set by [`set_proxy_protocol_trusted_sources`].
pub fn proxy_protocol_trusted_sources() -> Arc<[TrustedSource]> {
    TRUSTED_SOURCES
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| Arc::from(Vec::new()))
}

fn prefix_matches(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip.to_canonical(), net.to_canonical()) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let len = len.min(32);
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let len = len.min(128);
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

/// Whether a PROXY protocol header from `peer` is honoured. Non-IP peers are never trusted.
pub fn proxy_protocol_peer_trusted(peer: &SocketAddr) -> bool {
    let SocketAddr::Inet(addr) = peer else {
        return false;
    };
    let ip = addr.ip();
    proxy_protocol_trusted_sources()
        .iter()
        .any(|(net, len)| prefix_matches(ip, *net, *len))
}

/// Whether `data` starts like a PROXY protocol v1 or v2 header.
///
/// A v1 header needs the full `PROXY ` prefix. A v2 header needs at least 4 bytes of its
/// 12-byte signature.
pub fn looks_like_proxy_header(data: &[u8]) -> bool {
    if data.starts_with(b"PROXY ") {
        return true;
    }
    let n = data.len().min(PROXY_V2_SIGNATURE.len());
    n >= 4 && data[..n] == PROXY_V2_SIGNATURE[..n]
}

/// Number of PROXY protocol headers per outcome since the process started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyProtocolStats {
    /// Headers from a trusted peer that were applied.
    pub accepted: u64,
    /// Headers from an untrusted peer that were left unread.
    pub untrusted_ignored: u64,
    /// Malformed headers from a trusted peer; the connection was closed.
    pub malformed_closed: u64,
    /// Headers from a trusted peer that did not arrive in time; the connection was closed.
    pub timeout_closed: u64,
}

/// Count of trusted headers applied.
pub static PROXY_PROTOCOL_ACCEPTED: AtomicU64 = AtomicU64::new(0);
/// Count of untrusted headers left unread.
pub static PROXY_PROTOCOL_UNTRUSTED_IGNORED: AtomicU64 = AtomicU64::new(0);
/// Count of malformed trusted headers.
pub static PROXY_PROTOCOL_MALFORMED_CLOSED: AtomicU64 = AtomicU64::new(0);
/// Count of trusted headers that timed out.
pub static PROXY_PROTOCOL_TIMEOUT_CLOSED: AtomicU64 = AtomicU64::new(0);

/// A snapshot of the PROXY protocol counters.
pub fn proxy_protocol_stats() -> ProxyProtocolStats {
    ProxyProtocolStats {
        accepted: PROXY_PROTOCOL_ACCEPTED.load(Ordering::Relaxed),
        untrusted_ignored: PROXY_PROTOCOL_UNTRUSTED_IGNORED.load(Ordering::Relaxed),
        malformed_closed: PROXY_PROTOCOL_MALFORMED_CLOSED.load(Ordering::Relaxed),
        timeout_closed: PROXY_PROTOCOL_TIMEOUT_CLOSED.load(Ordering::Relaxed),
    }
}

/// Read what an untrusted peer sent first, without consuming it, and report whether it looks like
/// a PROXY protocol header.
///
/// One read of up to 16 bytes, bounded by `bound`. A timeout, a read error or EOF yields `false`.
pub(crate) async fn untrusted_peer_sends_header(
    stream: &mut Stream,
    bound: Option<Duration>,
) -> bool {
    let mut buf = [0u8; 16];
    let read = async { stream.read(&mut buf).await };
    let n = match bound {
        None => read.await,
        Some(bound) => match tokio::time::timeout(bound, read).await {
            Ok(r) => r,
            Err(_) => return false,
        },
    };
    match n {
        Ok(n) if n > 0 => {
            stream.rewind(&buf[..n]);
            looks_like_proxy_header(&buf[..n])
        }
        _ => false,
    }
}

const UNTRUSTED_WARN_INTERVAL: Duration = Duration::from_secs(10);

/// Time of the last untrusted-header warning and the number suppressed since.
static UNTRUSTED_WARN: Mutex<(Option<Instant>, u64)> = Mutex::new((None, 0));

/// Returns the number of warnings suppressed since the last one when a warning is due now.
pub(crate) fn untrusted_warn_due() -> Option<u64> {
    let mut state = UNTRUSTED_WARN.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    match state.0 {
        Some(last) if now.duration_since(last) < UNTRUSTED_WARN_INTERVAL => {
            state.1 += 1;
            None
        }
        _ => {
            let suppressed = std::mem::take(&mut state.1);
            state.0 = Some(now);
            Some(suppressed)
        }
    }
}

#[cfg(test)]
fn reset_untrusted_warn_clock(last: Option<Instant>) {
    let mut state = UNTRUSTED_WARN.lock().unwrap_or_else(|e| e.into_inner());
    state.0 = last;
    if last.is_none() {
        state.1 = 0;
    }
}

/// Serialises tests that change the PROXY protocol process globals.
#[cfg(test)]
pub(crate) static GLOBALS_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Extract the real client address from a parsed PROXY protocol header when available.
pub fn source_addr_from_header(header: &ProxyHeader) -> Option<StdSocketAddr> {
    match header {
        ProxyHeader::Version1 { addresses } => match addresses {
            proxy_protocol::version1::ProxyAddresses::Ipv4 { source, .. } => {
                Some(StdSocketAddr::V4(*source))
            }
            proxy_protocol::version1::ProxyAddresses::Ipv6 { source, .. } => {
                Some(StdSocketAddr::V6(*source))
            }
            _ => None,
        },
        ProxyHeader::Version2 {
            command, addresses, ..
        } => {
            if matches!(command, proxy_protocol::version2::ProxyCommand::Local) {
                return None;
            }
            match addresses {
                proxy_protocol::version2::ProxyAddresses::Ipv4 { source, .. } => {
                    Some(StdSocketAddr::V4(*source))
                }
                proxy_protocol::version2::ProxyAddresses::Ipv6 { source, .. } => {
                    Some(StdSocketAddr::V6(*source))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Return true if the PROXY header carries an explicit client source address.
pub fn header_has_source_addr(header: &ProxyHeader) -> bool {
    match header {
        ProxyHeader::Version1 { addresses } => matches!(
            addresses,
            proxy_protocol::version1::ProxyAddresses::Ipv4 { .. }
                | proxy_protocol::version1::ProxyAddresses::Ipv6 { .. }
        ),
        ProxyHeader::Version2 {
            command, addresses, ..
        } => {
            if matches!(command, proxy_protocol::version2::ProxyCommand::Local) {
                return false;
            }
            matches!(
                addresses,
                proxy_protocol::version2::ProxyAddresses::Ipv4 { .. }
                    | proxy_protocol::version2::ProxyAddresses::Ipv6 { .. }
            )
        }
        _ => false,
    }
}

/// Error type used when a PROXY protocol header is malformed or exceeds limits.
const PROXY_PROTOCOL_ERROR: ErrorType = ErrorType::Custom("ProxyProtocolError");

/// Detection result when examining a byte buffer for a PROXY protocol prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyDetection {
    /// Buffer does not start with a PROXY protocol preface.
    NotProxy,
    /// More bytes are needed to determine if this is a PROXY header.
    NeedsMore,
    /// Buffer matches a PROXY preface but is malformed.
    Invalid,
    /// Buffer contains an entire PROXY header of the specified length.
    HeaderLength(usize),
}

/// Inspect the provided data slice to determine whether it starts with a PROXY protocol header.
pub fn detect_proxy_header(data: &[u8]) -> ProxyDetection {
    if data.is_empty() {
        return ProxyDetection::NeedsMore;
    }

    match data[0] {
        b'P' => detect_v1(data),
        sig if sig == PROXY_V2_SIGNATURE[0] => detect_v2(data),
        _ => ProxyDetection::NotProxy,
    }
}

fn detect_v1(data: &[u8]) -> ProxyDetection {
    const PREFIX: &[u8] = b"PROXY";

    if data.len() < PREFIX.len() {
        return ProxyDetection::NeedsMore;
    }
    if !data.starts_with(PREFIX) {
        return ProxyDetection::NotProxy;
    }

    // Search for CRLF terminator.
    if let Some(pos) = data.windows(2).position(|window| window == b"\r\n") {
        let header_len = pos + 2;
        if header_len > MAX_PROXY_V1_HEADER_LEN {
            return ProxyDetection::Invalid;
        }
        return ProxyDetection::HeaderLength(header_len);
    }

    if data.len() >= MAX_PROXY_V1_HEADER_LEN {
        return ProxyDetection::Invalid;
    }

    ProxyDetection::NeedsMore
}

fn detect_v2(data: &[u8]) -> ProxyDetection {
    if data.len() < PROXY_V2_SIGNATURE.len() {
        return ProxyDetection::NeedsMore;
    }

    if data[..PROXY_V2_SIGNATURE.len()] != PROXY_V2_SIGNATURE {
        return ProxyDetection::NotProxy;
    }

    if data.len() < 16 {
        return ProxyDetection::NeedsMore;
    }

    let len = u16::from_be_bytes([data[14], data[15]]) as usize;
    let total_len = 16 + len;

    if total_len > MAX_PROXY_HEADER_LEN {
        return ProxyDetection::Invalid;
    }

    if data.len() < total_len {
        return ProxyDetection::NeedsMore;
    }

    ProxyDetection::HeaderLength(total_len)
}

/// Like [`consume_proxy_header`], but gives up after `bound` when it is `Some`.
///
/// # Errors
/// Returns a `ReadTimedout` error when the header is not complete within `bound`, plus
/// every error [`consume_proxy_header`] returns.
pub async fn consume_proxy_header_within(
    stream: &mut Stream,
    bound: Option<Duration>,
) -> Result<Option<ProxyHeader>> {
    match bound {
        None => consume_proxy_header(stream).await,
        Some(bound) => tokio::time::timeout(bound, consume_proxy_header(stream))
            .await
            .unwrap_or_else(|_| {
                Error::e_explain(
                    ErrorType::ReadTimedout,
                    "while waiting for the PROXY protocol header",
                )
            }),
    }
}

/// Consume and parse a PROXY protocol header from the provided transport stream if present.
///
/// If the stream does not start with a PROXY header, the bytes that were read for detection are
/// rewound so subsequent consumers observe the original payload.
///
/// # Errors
/// Returns an error if a malformed PROXY header is encountered or IO errors occur.
pub async fn consume_proxy_header(stream: &mut Stream) -> Result<Option<ProxyHeader>> {
    let mut buffer = Vec::with_capacity(128);
    let mut chunk = [0u8; 512];

    loop {
        if buffer.len() > MAX_PROXY_HEADER_LEN {
            debug!(
                "PROXY header exceeded limit ({} bytes)",
                MAX_PROXY_HEADER_LEN
            );
            return Error::e_explain(
                PROXY_PROTOCOL_ERROR,
                format!("PROXY header exceeds {MAX_PROXY_HEADER_LEN} bytes"),
            );
        }

        let read = stream
            .read(&mut chunk)
            .await
            .or_err(ErrorType::ReadError, "while reading PROXY header probe")?;

        if read == 0 {
            if buffer.is_empty() {
                trace!("Stream EOF with no PROXY preface detected");
                return Ok(None);
            } else {
                // Connection closed while reading. Check if buffer looks like a PROXY header.
                // If it doesn't match PROXY signature, treat as no PROXY header (rewind and continue).
                match detect_proxy_header(&buffer) {
                    ProxyDetection::NotProxy => {
                        // Buffer doesn't look like PROXY header - rewind and treat as no PROXY header
                        trace!("Stream EOF with data that doesn't match PROXY protocol - treating as no PROXY header");
                        stream.rewind(&buffer);
                        return Ok(None);
                    }
                    ProxyDetection::NeedsMore
                    | ProxyDetection::Invalid
                    | ProxyDetection::HeaderLength(_) => {
                        // Buffer looks like it could be a PROXY header but connection closed
                        debug!("Stream closed while reading PROXY header (buffer looks like PROXY header)");
                        return Error::e_explain(
                            PROXY_PROTOCOL_ERROR,
                            "Incomplete PROXY protocol header",
                        );
                    }
                }
            }
        }

        buffer.extend_from_slice(&chunk[..read]);
        match detect_proxy_header(&buffer) {
            ProxyDetection::NotProxy => {
                trace!("Stream does not use PROXY protocol");
                stream.rewind(&buffer);
                return Ok(None);
            }
            ProxyDetection::NeedsMore => {
                continue;
            }
            ProxyDetection::Invalid => {
                debug!("Malformed PROXY protocol header detected");
                return Error::e_explain(PROXY_PROTOCOL_ERROR, "Malformed PROXY protocol header");
            }
            ProxyDetection::HeaderLength(header_len) => {
                debug!("Detected PROXY header of length {header_len}");

                let mut header_bytes = buffer;
                let leftover = header_bytes.split_off(header_len);
                if !leftover.is_empty() {
                    stream.rewind(&leftover);
                }

                let mut bytes = Bytes::from(header_bytes);
                let header = proxy_protocol::parse(&mut bytes).map_err(|err| {
                    Error::because(
                        PROXY_PROTOCOL_ERROR,
                        "Failed to parse PROXY protocol header",
                        err,
                    )
                })?;

                return Ok(Some(header));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::l4::socket::SocketAddr;
    use crate::protocols::l4::stream::Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn detect_v1_header_len() {
        let header = b"PROXY TCP4 203.0.113.10 198.51.100.5 54321 443\r\n";
        assert_eq!(
            detect_proxy_header(header),
            ProxyDetection::HeaderLength(header.len())
        );
    }

    #[test]
    fn detect_v2_header_len() {
        let mut header = Vec::from(PROXY_V2_SIGNATURE);
        // version 2 header: ver/cmd, fam, len, address (ipv4) + ports
        header.extend_from_slice(&[0x21, 0x11]);
        header.extend_from_slice(&[0x00, 0x0c]);
        header.extend_from_slice(&[203, 0, 113, 10, 198, 51, 100, 5, 0xD4, 0x31, 0x01, 0xBB]);
        assert_eq!(
            detect_proxy_header(&header),
            ProxyDetection::HeaderLength(header.len())
        );
    }

    #[tokio::test]
    async fn a_half_header_times_out_within_the_bound() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let writer = tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"PROXY TCP4 203.0.113.62 10.0.")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let (socket, _) = listener.accept().await.unwrap();
        let mut stream: Stream = socket.into();

        let started = std::time::Instant::now();
        let err = consume_proxy_header_within(&mut stream, Some(Duration::from_millis(200)))
            .await
            .expect_err("a half header must not parse");
        assert_eq!(err.etype(), &ErrorType::ReadTimedout, "{err}");
        assert!(started.elapsed() < Duration::from_secs(1));
        writer.abort();
    }

    #[tokio::test]
    async fn a_header_that_arrives_within_the_bound_is_parsed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let writer = tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            client
                .write_all(b"PROXY TCP4 203.0.113.10 198.51.100.5 54321 443\r\nHELLO")
                .await
                .unwrap();
        });

        let (socket, _) = listener.accept().await.unwrap();
        let mut stream: Stream = socket.into();

        let header = consume_proxy_header_within(&mut stream, Some(Duration::from_secs(1)))
            .await
            .expect("header within the bound should parse");
        assert!(header.is_some());

        let mut rest = [0u8; 5];
        stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"HELLO");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn no_bound_means_the_old_behaviour() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let writer = tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            client
                .write_all(b"PROXY TCP4 203.0.113.10 198.51.100.5 54321 443\r\nHELLO")
                .await
                .unwrap();
        });

        let (socket, _) = listener.accept().await.unwrap();
        let mut stream: Stream = socket.into();

        let header = consume_proxy_header_within(&mut stream, None)
            .await
            .expect("unbounded read should parse");
        assert!(header.is_some());
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn a_trickled_header_times_out_on_the_total_not_per_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let writer = tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let line = b"PROXY TCP4 203.0.113.10 198.51.100.5 54321 443\r\n";
            for chunk in line.chunks(5) {
                if client.write_all(chunk).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
        });

        let (socket, _) = listener.accept().await.unwrap();
        let mut stream: Stream = socket.into();

        let started = std::time::Instant::now();
        let err = consume_proxy_header_within(&mut stream, Some(Duration::from_millis(300)))
            .await
            .expect_err("a trickled header must hit the total bound");
        assert_eq!(err.etype(), &ErrorType::ReadTimedout, "{err}");
        assert!(started.elapsed() < Duration::from_millis(800));
        writer.abort();
    }

    #[tokio::test]
    async fn the_header_timeout_defaults_to_none_and_round_trips() {
        let _guard = GLOBALS_TEST_LOCK.lock().await;
        let previous = proxy_protocol_header_timeout();
        assert_eq!(previous, None, "nothing sets a bound by default");

        set_proxy_protocol_header_timeout(None);
        assert_eq!(proxy_protocol_header_timeout(), None);
        set_proxy_protocol_header_timeout(Some(Duration::from_millis(250)));
        assert_eq!(
            proxy_protocol_header_timeout(),
            Some(Duration::from_millis(250))
        );
        set_proxy_protocol_header_timeout(Some(Duration::from_micros(500)));
        assert_eq!(
            proxy_protocol_header_timeout(),
            Some(Duration::from_millis(1))
        );
        set_proxy_protocol_header_timeout(Some(Duration::ZERO));
        assert_eq!(proxy_protocol_header_timeout(), None);

        set_proxy_protocol_header_timeout(previous);
    }

    fn inet(s: &str) -> SocketAddr {
        SocketAddr::Inet(s.parse().unwrap())
    }

    #[tokio::test]
    async fn an_empty_list_trusts_nobody() {
        let _guard = GLOBALS_TEST_LOCK.lock().await;
        let previous = proxy_protocol_trusted_sources();
        set_proxy_protocol_trusted_sources(vec![]);
        assert!(!proxy_protocol_peer_trusted(&inet("127.0.0.1:1")));
        assert!(!proxy_protocol_peer_trusted(&inet("[::1]:1")));
        set_proxy_protocol_trusted_sources(previous.to_vec());
    }

    #[tokio::test]
    async fn peers_match_by_cidr_and_family() {
        let _guard = GLOBALS_TEST_LOCK.lock().await;
        let previous = proxy_protocol_trusted_sources();
        set_proxy_protocol_trusted_sources(vec![
            ("10.1.0.0".parse().unwrap(), 16),
            ("192.0.2.7".parse().unwrap(), 32),
            ("2001:db8::".parse().unwrap(), 32),
        ]);
        assert!(proxy_protocol_peer_trusted(&inet("10.1.200.3:80")));
        assert!(!proxy_protocol_peer_trusted(&inet("10.2.0.1:80")));
        assert!(proxy_protocol_peer_trusted(&inet("192.0.2.7:80")));
        assert!(!proxy_protocol_peer_trusted(&inet("192.0.2.8:80")));
        assert!(proxy_protocol_peer_trusted(&inet("[2001:db8:1::5]:80")));
        assert!(!proxy_protocol_peer_trusted(&inet("[2001:db9::5]:80")));
        set_proxy_protocol_trusted_sources(previous.to_vec());
    }

    #[tokio::test]
    async fn an_ipv4_mapped_peer_matches_an_ipv4_range() {
        let _guard = GLOBALS_TEST_LOCK.lock().await;
        let previous = proxy_protocol_trusted_sources();
        set_proxy_protocol_trusted_sources(vec![("127.0.0.0".parse().unwrap(), 8)]);
        assert!(proxy_protocol_peer_trusted(&inet("[::ffff:127.0.0.1]:1")));
        assert!(!proxy_protocol_peer_trusted(&inet("[::ffff:128.0.0.1]:1")));
        set_proxy_protocol_trusted_sources(previous.to_vec());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_unix_peer_is_never_trusted() {
        let _guard = GLOBALS_TEST_LOCK.lock().await;
        let previous = proxy_protocol_trusted_sources();
        set_proxy_protocol_trusted_sources(vec![("0.0.0.0".parse().unwrap(), 0)]);
        let uds: SocketAddr = std::os::unix::net::SocketAddr::from_pathname("/tmp/pp-trust.sock")
            .unwrap()
            .into();
        assert!(!proxy_protocol_peer_trusted(&uds));
        set_proxy_protocol_trusted_sources(previous.to_vec());
    }

    #[tokio::test]
    async fn a_swapped_list_leaves_a_snapshot_already_read_alone() {
        let _guard = GLOBALS_TEST_LOCK.lock().await;
        let previous = proxy_protocol_trusted_sources();
        set_proxy_protocol_trusted_sources(vec![("10.0.0.0".parse().unwrap(), 8)]);
        let snapshot = proxy_protocol_trusted_sources();
        set_proxy_protocol_trusted_sources(vec![("172.16.0.0".parse().unwrap(), 12)]);
        assert_eq!(&*snapshot, &[("10.0.0.0".parse().unwrap(), 8)]);
        assert!(!proxy_protocol_peer_trusted(&inet("10.0.0.1:1")));
        assert!(proxy_protocol_peer_trusted(&inet("172.16.0.1:1")));
        set_proxy_protocol_trusted_sources(previous.to_vec());
    }

    #[test]
    fn looks_like_proxy_header_accepts_v1_and_v2_prefixes() {
        assert!(looks_like_proxy_header(
            b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"
        ));
        assert!(looks_like_proxy_header(b"PROXY "));
        assert!(looks_like_proxy_header(&PROXY_V2_SIGNATURE));
        assert!(looks_like_proxy_header(&PROXY_V2_SIGNATURE[..4]));
        assert!(!looks_like_proxy_header(&PROXY_V2_SIGNATURE[..3]));
        assert!(!looks_like_proxy_header(b"PROXY"));
        assert!(!looks_like_proxy_header(b"PROXYX TCP4"));
        assert!(!looks_like_proxy_header(b"GET / HTTP/1.1\r\n"));
        assert!(!looks_like_proxy_header(&[0x16, 0x03, 0x01, 0x02]));
        assert!(!looks_like_proxy_header(&[]));
    }

    #[tokio::test]
    async fn the_untrusted_warning_is_limited_to_one_per_interval_and_counts_the_rest() {
        let _guard = GLOBALS_TEST_LOCK.lock().await;
        reset_untrusted_warn_clock(None);
        assert_eq!(untrusted_warn_due(), Some(0));
        assert_eq!(untrusted_warn_due(), None);
        assert_eq!(untrusted_warn_due(), None);
        reset_untrusted_warn_clock(Some(Instant::now() - Duration::from_secs(11)));
        assert_eq!(untrusted_warn_due(), Some(2));
        reset_untrusted_warn_clock(None);
    }

    #[tokio::test]
    async fn the_untrusted_probe_reads_without_consuming() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"PROXY TCP4 203.0.113.10 198.51.100.5 54321 443\r\nHELLO")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream: Stream = socket.into();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(untrusted_peer_sends_header(&mut stream, Some(Duration::from_secs(1))).await);
        let mut all = vec![0u8; 53];
        stream.read_exact(&mut all).await.unwrap();
        assert!(all.starts_with(b"PROXY TCP4 203.0.113.10"));
        assert!(all.ends_with(b"HELLO"));
        writer.abort();
    }

    #[tokio::test]
    async fn the_untrusted_probe_times_out_quietly_on_a_silent_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = tokio::spawn(async move {
            let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream: Stream = socket.into();
        let started = Instant::now();
        assert!(!untrusted_peer_sends_header(&mut stream, Some(Duration::from_millis(150))).await);
        assert!(started.elapsed() < Duration::from_secs(1));
        writer.abort();
    }

    #[tokio::test]
    async fn consume_proxy_header_v1() {
        use proxy_protocol::version1::ProxyAddresses;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let writer = tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"PROXY TCP4 203.0.113.10 198.51.100.5 54321 443\r\nHELLO")
                .await
                .unwrap();
        });

        let (socket, _) = listener.accept().await.unwrap();
        let mut stream: Stream = socket.into();

        let header = consume_proxy_header(&mut stream)
            .await
            .expect("proxy header parse should succeed")
            .expect("header should exist");

        if let ProxyHeader::Version1 { addresses } = header {
            if let ProxyAddresses::Ipv4 {
                source,
                destination,
            } = addresses
            {
                assert_eq!(source.ip().octets(), [203, 0, 113, 10]);
                assert_eq!(destination.ip().octets(), [198, 51, 100, 5]);
                assert_eq!(source.port(), 54321);
                assert_eq!(destination.port(), 443);
            } else {
                panic!("expected IPv4 addresses");
            }
        } else {
            panic!("expected v1 header");
        }

        let mut remaining = String::new();
        stream.read_to_string(&mut remaining).await.unwrap();
        assert_eq!(remaining, "HELLO");

        writer.await.unwrap();
    }
}
