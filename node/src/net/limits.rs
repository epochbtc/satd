//! Bitcoin Core's limits on what one P2P message may carry, and its
//! sanitizing of peer-supplied text.
//!
//! rust-bitcoin decodes a vector of any length the frame can hold
//! (`MAX_INV_SIZE` is documented as "not currently enforced"), so these are
//! applied to the decoded message, with Core's reaction to each.

/// Core's `MAX_HEADERS_RESULTS` (`net_processing.h`): the most headers a
/// `headers` message may carry. More is `Misbehaving` ("headers message
/// size = N").
pub const MAX_HEADERS_RESULTS: usize = 2000;

/// Core's `MAX_ADDR_TO_SEND` (`net_processing.cpp`): the most entries an
/// `addr` or `addrv2` message may carry. More is `Misbehaving` ("addr
/// message size = N", `ProcessAddrs`).
pub const MAX_ADDR_TO_SEND: usize = 1000;

/// The most entries of a `notfound` Core looks at: `MAX_PEER_TX_ANNOUNCEMENTS
/// + MAX_BLOCKS_IN_TRANSIT_PER_PEER` (5000 + 16, `net_processing.cpp`
/// `NOTFOUND`). A longer one is ignored whole, with no penalty.
pub const MAX_NOTFOUND_SZ: usize = 5000 + 16;

/// Characters Core's `SanitizeString` keeps under `SAFE_CHARS_DEFAULT`
/// (`util/strencodings.cpp`): alphanumerics plus ` .,;-_/:?@()`.
fn is_safe_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || " .,;-_/:?@()".contains(c)
}

/// Core's `SanitizeString(str)`: drop every character outside
/// `SAFE_CHARS_DEFAULT`. Core applies it to a peer's user agent before it
/// stores or logs it (`cleanSubVer`), and to message types in log lines, so
/// nothing a peer sends can put a line break, a control character or an
/// escape sequence into the log or into `getpeerinfo`.
pub fn sanitize_string(s: &str) -> String {
    s.chars().filter(|c| is_safe_char(*c)).collect()
}

/// A peer's `version` as the node takes it, the one entry point for a
/// remote user agent. Core reads the user agent as
/// `LIMITED_STRING(strSubVer, MAX_SUBVERSION_LENGTH)`, measured on the raw
/// bytes: a longer one throws in deserialization and the message is dropped
/// (`Err` with the raw length). The one kept is `SanitizeString`ed, as
/// Core's `cleanSubVer`, before anything else sees it.
///
/// Both handshakes, the node's (`perform_handshake`, which the survey uses
/// too) and the crawl's, take a peer's `version` only through this, so no
/// peer record, behaviour record, survey or crawl record, log line or RPC
/// ever holds the raw string. The survey and crawl files sanitize again on
/// load, for files written before this.
pub fn accept_version(
    mut version: bitcoin::p2p::message_network::VersionMessage,
) -> Result<bitcoin::p2p::message_network::VersionMessage, usize> {
    if version.user_agent.len() > crate::MAX_SUBVERSION_LENGTH {
        return Err(version.user_agent.len());
    }
    version.user_agent = sanitize_string(&version.user_agent);
    Ok(version)
}

/// A user agent a hostile peer might send: a line break and a forged log
/// line, a terminal escape (clear screen), and a right-to-left override.
/// Names no family, so a peer sending it is unknown.
#[cfg(test)]
pub(crate) const HOSTILE_USER_AGENT: &str =
    "/Mystery:0.1/\n2026-01-01T00:00:00Z INFO fake\x1b[2J\u{202e}<b>";

/// [`HOSTILE_USER_AGENT`] after Core's `SanitizeString`.
#[cfg(test)]
pub(crate) const HOSTILE_USER_AGENT_CLEAN: &str = "/Mystery:0.1/2026-01-01T00:00:00Z INFO fake2Jb";

#[cfg(test)]
mod tests {
    use super::*;

    /// The handshake's entry point: an over-long user agent is refused on
    /// its raw length, before sanitizing could shorten it, and one within
    /// the limit is kept sanitized.
    #[test]
    fn accept_version_refuses_on_the_raw_length_and_sanitizes_the_rest() {
        use bitcoin::p2p::message_network::VersionMessage;
        use bitcoin::p2p::{Address, ServiceFlags};
        let zero: std::net::SocketAddr = "0.0.0.0:0".parse().unwrap();
        let version = |user_agent: String| VersionMessage {
            version: 70016,
            services: ServiceFlags::NETWORK,
            timestamp: 0,
            receiver: Address::new(&zero, ServiceFlags::NONE),
            sender: Address::new(&zero, ServiceFlags::NONE),
            nonce: 1,
            user_agent,
            start_height: 0,
            relay: true,
        };
        let kept = accept_version(version(HOSTILE_USER_AGENT.into())).unwrap();
        assert_eq!(kept.user_agent, HOSTILE_USER_AGENT_CLEAN);
        // Mostly dropped characters: sanitized it would fit, raw it does not.
        let long = "\x1b".repeat(crate::MAX_SUBVERSION_LENGTH + 1);
        assert_eq!(
            accept_version(version(long)).unwrap_err(),
            crate::MAX_SUBVERSION_LENGTH + 1
        );
        let limit = "\x1b".repeat(crate::MAX_SUBVERSION_LENGTH);
        assert_eq!(accept_version(version(limit)).unwrap().user_agent, "");
    }

    /// Core's `SAFE_CHARS_DEFAULT`, character for character: everything it
    /// lists survives, and nothing else in the byte range does.
    #[test]
    fn sanitize_string_keeps_exactly_cores_safe_chars() {
        let core_safe: String = ('a'..='z')
            .chain('A'..='Z')
            .chain('0'..='9')
            .chain(" .,;-_/:?@()".chars())
            .collect();
        assert_eq!(sanitize_string(&core_safe), core_safe);
        for b in 0u8..=255 {
            let c = char::from(b);
            let kept = sanitize_string(&c.to_string());
            assert_eq!(kept.is_empty(), !core_safe.contains(c), "byte {b:#04x}");
        }
        assert_eq!(
            sanitize_string("/Satoshi:27.0.0/\nfake log line\x1b[31m"),
            "/Satoshi:27.0.0/fake log line31m"
        );
        assert_eq!(sanitize_string("caf\u{e9}"), "caf");
    }
}
