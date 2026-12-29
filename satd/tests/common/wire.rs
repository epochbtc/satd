//! Reading P2P messages off a raw test connection with a timeout.
//!
//! `read_exact` on a socket with a read timeout loses data when the timeout
//! fires part way through a message: the bytes it already took are gone, the
//! next read starts inside the message, and the stream never lines up again.
//! A test peer that polls in short slices (200 ms, to answer pings and check a
//! stop flag) hits that whenever the node's message arrives in more than one
//! piece, which a loaded machine makes common, and then fails as a decode
//! error or a closed connection. [`MsgReader`] keeps what it has read until a
//! whole message is there, so a timeout costs nothing.

use bitcoin::consensus::deserialize;
use bitcoin::p2p::message::{NetworkMessage, RawNetworkMessage};
use std::io::{self, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const HEADER_LEN: usize = 24;

/// The bytes read from one connection and not yet returned as a message.
#[derive(Default)]
pub struct MsgReader {
    buf: Vec<u8>,
}

impl MsgReader {
    /// The next message from `stream`, waiting up to `timeout` for it. A
    /// timeout is `WouldBlock` or `TimedOut`, as the socket reports it, and
    /// keeps any part of a message already read for the next call.
    pub fn recv(
        &mut self,
        stream: &mut TcpStream,
        timeout: Duration,
    ) -> io::Result<NetworkMessage> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(len) = self.complete_len() {
                let frame: Vec<u8> = self.buf.drain(..len).collect();
                let raw: RawNetworkMessage = deserialize(&frame)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                return Ok(raw.into_payload());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            stream.set_read_timeout(Some(left))?;
            let mut chunk = [0u8; 64 * 1024];
            match stream.read(&mut chunk) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// The length of the first message, header included, once all of it has
    /// been read.
    fn complete_len(&self) -> Option<usize> {
        if self.buf.len() < HEADER_LEN {
            return None;
        }
        let payload = u32::from_le_bytes(self.buf[16..20].try_into().unwrap()) as usize;
        let len = HEADER_LEN + payload;
        (self.buf.len() >= len).then_some(len)
    }
}
