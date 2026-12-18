//! Fuzz the PROXY protocol header parser the Electrum and Esplora listeners
//! run on the first bytes of a connection with `-electrumproxyprotocol` /
//! `-esploraproxyprotocol` on. Asserts it never panics, never claims more
//! bytes than it was given, and that a header it accepts is accepted again,
//! the same, with trailing bytes after it (the parser must not look past
//! its own end).
//!
//! Run: `cargo +nightly fuzz run proxy_header` (needs a nightly + sanitizer
//! toolchain; this crate is a standalone workspace excluded from the main
//! build).

#![no_main]

use libfuzzer_sys::fuzz_target;
use node::proxy_protocol::{ProxyError, parse};

fuzz_target!(|data: &[u8]| {
    match parse(data) {
        Ok((header, used)) => {
            assert!(used > 0 && used <= data.len());
            let mut longer = data[..used].to_vec();
            longer.extend_from_slice(b"\r\nGET / HTTP/1.1\r\n");
            assert_eq!(parse(&longer), Ok((header, used)));
        }
        Err(ProxyError::Incomplete) => {
            // Every prefix of an incomplete input is incomplete too.
            if !data.is_empty() {
                assert_eq!(parse(&data[..data.len() - 1]), Err(ProxyError::Incomplete));
            }
        }
        Err(_) => {}
    }
});
