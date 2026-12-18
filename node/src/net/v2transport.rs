//! BIP 324 v2 encrypted P2P transport.
//!
//! This module holds the v2 side of the transport seam introduced in
//! `connection.rs`. The types here are the encrypted counterparts of
//! `V1Connection` / `V1Reader` / `V1Writer`: once the v2 handshake
//! (ElligatorSwift ECDH + key derivation) has run on the raw socket, the
//! resulting [`bip324::CipherSession`] is wrapped so the rest of the peer
//! pipeline continues to speak `NetworkMessage` without knowing the link
//! is encrypted.
//!
//! The v2 handshake and cryptography are provided by the rust-bitcoin
//! [`bip324`] crate (the same `secp256k1 0.29` the rest of satd uses).
//! This module wraps that crate rather than reimplementing the
//! ElligatorSwift handshake, the garbage/decoy dance, or the
//! ChaCha20-Poly1305 packet cipher. The message encoding inside a packet
//! (short IDs) is satd's own, as Core's `V2Transport` does it.
//!
//! The handshake takes the chain's message start as bytes, not a
//! rust-bitcoin network: it salts the session keys, so a chain rust-bitcoin
//! does not know (testnet5) or a custom signet needs its own.
//!
//! The handshake driver ([`responder_handshake`] / [`initiator_handshake`])
//! is a tokio port of the crate's synchronous `bip324::io` reference
//! driver. As of this PR only the responder (inbound) path is wired into
//! the peer manager; the initiator (outbound) path and the operator
//! toggles follow in later PRs of the v2 stack.

use bitcoin::p2p::Magic;
use bitcoin::p2p::message::NetworkMessage;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use crate::net::stats::PeerStats;

use bip324::{
    CipherSession, GarbageResult, Handshake, InboundCipher, Initialized, OutboundCipher,
    PacketType, ReceivedKey, Role, VersionResult,
};

/// Length of an ElligatorSwift public key in bytes.
const ELLSWIFT_KEY_LEN: usize = 64;
/// Length of the BIP 324 garbage terminator in bytes.
const GARBAGE_TERMINATOR_LEN: usize = 16;
/// Most garbage BIP 324 lets a side send before its terminator (Core's
/// `MAX_GARBAGE_LEN`).
const MAX_GARBAGE_LEN: usize = 4095;
/// Length of the encrypted packet-length prefix in bytes.
const LENGTH_FIELD_LEN: usize = 3;
/// Minimum decryptable packet: 1 header byte + 16-byte Poly1305 tag.
const MIN_PACKET_LEN: usize = 1 + 16;
/// Upper bound on a v2 packet we will allocate for. Core's
/// `MAX_CONTENTS_LEN` is a long-encoding byte, a 12-byte message type and a
/// `MAX_PROTOCOL_MESSAGE_LENGTH` (4 MB) payload; `decrypt_packet_len` also
/// counts the header byte and the 16-byte tag.
const MAX_V2_PACKET_LEN: usize = 1 + 12 + 4_000_000 + 1 + 16;
/// How far a packet buffer is grown ahead of the bytes received: Core's
/// `MAX_RESERVE_AHEAD` (`V2Transport::ReceivedBytes`).
const MAX_RESERVE_AHEAD: usize = 256 * 1024;

/// Errors from the v2 message codec.
#[derive(Debug, thiserror::Error)]
pub enum V2CodecError {
    /// The decrypted packet contents were too short to hold a v2 message.
    #[error("v2 message buffer truncated")]
    Truncated,
    /// The contents could not be decoded (unknown short ID or malformed
    /// payload).
    #[error("v2 message deserialization failed: {0}")]
    Deserialize(String),
}

/// Encode a [`NetworkMessage`] into BIP 324 v2 packet "contents".
///
/// The result is the plaintext that gets sealed by the packet cipher — a
/// 1-byte short message-type ID (or a zero byte followed by the 12-byte
/// ASCII command for the unoptimized message types) followed by the
/// consensus-encoded payload. This is *not* yet a wire packet; the cipher
/// adds the length prefix, header byte, and authentication tag.
pub fn encode_message(msg: NetworkMessage) -> Vec<u8> {
    use bitcoin::consensus::Encodable;
    // Core's `V2Transport::SetMessageToSend`: a type with a short ID is sent
    // by it, any other in long form.
    let command = msg.command();
    let mut buffer = Vec::new();
    match V2_MESSAGE_IDS
        .iter()
        .position(|name| !name.is_empty() && *name == command.as_ref())
    {
        Some(id) => buffer.push(u8::try_from(id).expect("29 short IDs fit a byte")),
        None => {
            buffer.push(0);
            command
                .consensus_encode(&mut buffer)
                .expect("encoding to a Vec never fails");
        }
    }
    msg.consensus_encode(&mut buffer)
        .expect("encoding to a Vec never fails");
    buffer
}

/// Decode BIP 324 v2 packet "contents" back into a [`NetworkMessage`].
///
/// `contents` is the decrypted packet payload with the leading protocol
/// header byte already stripped (i.e. what the peer passed to
/// [`encode_message`]).
pub fn decode_message(contents: &[u8]) -> Result<NetworkMessage, V2CodecError> {
    // Guard the two indexing paths below that assume a minimum length
    // (`contents[0]`, and for the zero-byte command form `contents[1..13]`).
    // Decrypted-and-authenticated bytes can still be truncated/garbage, so
    // fail closed rather than panic.
    if contents.is_empty() || (contents[0] == 0 && contents.len() < 13) {
        return Err(V2CodecError::Truncated);
    }
    // `addrv2`, by short ID or long form, is read as Core reads it
    // (`net::addrv2`): rust-bitcoin's decoder refuses entries Core reads.
    let addrv2_payload = match contents[0] {
        ADDRV2_SHORT_ID => Some(&contents[1..]),
        0 if contents[1..13] == crate::net::addrv2::ADDRV2_COMMAND => Some(&contents[13..]),
        _ => None,
    };
    if let Some(payload) = addrv2_payload {
        return crate::net::addrv2::decode_payload(payload)
            .map(NetworkMessage::AddrV2)
            .map_err(|e| V2CodecError::Deserialize(e.to_string()));
    }
    // Every other message is read as Core reads it (`net::payload`), by
    // short ID or in long form. The `bip324` decoder reads a long-form
    // `tx`, `inv` and the rest as unknown, where Core takes the type by
    // name, and refuses fields Core accepts.
    use bitcoin::p2p::message::CommandString;
    let (command, payload) = match contents[0] {
        0 => (
            <CommandString as bitcoin::consensus::Decodable>::consensus_decode(
                &mut &contents[1..13],
            )
            .map_err(|e| V2CodecError::Deserialize(e.to_string()))?,
            &contents[13..],
        ),
        id => match V2_MESSAGE_IDS.get(usize::from(id)) {
            Some(name) if !name.is_empty() => (
                CommandString::try_from_static(name).expect("short ID names fit a command"),
                &contents[1..],
            ),
            _ => {
                return Err(V2CodecError::Deserialize(format!(
                    "unknown short message id {id}"
                )));
            }
        },
    };
    crate::net::payload::decode_payload(command, payload)
        .map_err(|e| V2CodecError::Deserialize(e.to_string()))
}

/// BIP 324's short message-type ID for `addrv2`.
const ADDRV2_SHORT_ID: u8 = 28;

/// Core's `V2_MESSAGE_IDS` (`src/net.cpp:917`): the message type each BIP 324
/// short ID stands for, indexed by ID. IDs 29-32 are assigned but unused.
const V2_MESSAGE_IDS: [&str; 29] = [
    "",
    "addr",
    "block",
    "blocktxn",
    "cmpctblock",
    "feefilter",
    "filteradd",
    "filterclear",
    "filterload",
    "getblocks",
    "getblocktxn",
    "getdata",
    "getheaders",
    "headers",
    "inv",
    "mempool",
    "merkleblock",
    "notfound",
    "ping",
    "pong",
    "sendcmpct",
    "tx",
    "getcfilters",
    "cfilter",
    "getcfheaders",
    "cfheaders",
    "getcfcheckpt",
    "cfcheckpt",
    "addrv2",
];

/// The message type of v2 packet contents, for a log line: the short ID's
/// name, or the long-form type sanitized as Core's `SanitizeString`.
fn v2_message_type_label(contents: &[u8]) -> String {
    match contents.first() {
        None => String::new(),
        Some(0) => {
            let end = contents.len().min(13);
            let raw = String::from_utf8_lossy(&contents[1..end]);
            crate::net::limits::sanitize_string(raw.trim_end_matches('\0'))
        }
        Some(&id) => match V2_MESSAGE_IDS.get(usize::from(id)) {
            Some(name) => (*name).to_string(),
            None => format!("short id {id}"),
        },
    }
}

/// Counts raw handshake bytes into the peer's totals as they cross the
/// socket. Core's `bytesrecv` moves with every byte of the key, the garbage
/// and the version packet, so a peer stalled mid-handshake shows its
/// progress in `getpeerinfo`.
struct CountingStream<'a, S> {
    inner: &'a mut S,
    counters: Option<&'a Arc<PeerStats>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        if n > 0
            && let Some(c) = self.counters
        {
            c.record_recv(n);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &res
            && let Some(c) = self.counters
        {
            c.record_sent(*n);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Random garbage to send after our ElligatorSwift key, as Core's
/// `GenerateRandomGarbage` does: a uniform length in `0..=MAX_GARBAGE_LEN`
/// filled with random bytes. Without it every v2 handshake opens with exactly
/// 64 bytes, a fixed length a passive observer can match on.
fn handshake_garbage() -> Vec<u8> {
    use rand::{Rng, RngCore};
    let mut rng = rand::thread_rng();
    let mut garbage = vec![0u8; rng.gen_range(0..=MAX_GARBAGE_LEN)];
    rng.fill_bytes(&mut garbage);
    garbage
}

fn handshake_io_err(e: bip324::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("v2 handshake: {e}"))
}

/// Read exactly `n` bytes, draining `leftover` first and only then the
/// socket. Carries the post-handshake spill (bytes read past the version
/// packet) into the steady-state read path.
async fn read_exact_buffered<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
    n: usize,
) -> io::Result<Vec<u8>> {
    let from_leftover = leftover.len().min(n);
    let mut out = Vec::with_capacity(n.min(from_leftover + MAX_RESERVE_AHEAD));
    out.extend_from_slice(&leftover[..from_leftover]);
    leftover.drain(..from_leftover);
    // Grown as the bytes arrive and never more than MAX_RESERVE_AHEAD past
    // them, as Core's `V2Transport` does: sizing it from the length alone let
    // a peer that announced a large packet and sent nothing hold that much
    // memory per connection.
    while out.len() < n {
        let start = out.len();
        let end = n.min(start + MAX_RESERVE_AHEAD);
        out.resize(end, 0);
        stream.read_exact(&mut out[start..end]).await?;
    }
    Ok(out)
}

/// Receive the next genuine `NetworkMessage` from an encrypted stream,
/// transparently skipping decoy packets.
///
/// Not cancel-safe — performs multiple awaited reads per message and must
/// run in a dedicated task, exactly like the v1 read path.
async fn recv_v2<S: AsyncRead + Unpin>(
    stream: &mut S,
    cipher: &mut InboundCipher,
    leftover: &mut Vec<u8>,
    counters: Option<&Arc<PeerStats>>,
) -> io::Result<NetworkMessage> {
    loop {
        let len_bytes = read_exact_buffered(stream, leftover, LENGTH_FIELD_LEN).await?;
        let packet_len = cipher.decrypt_packet_len([len_bytes[0], len_bytes[1], len_bytes[2]]);
        if packet_len > MAX_V2_PACKET_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("v2 packet too large: {packet_len} bytes"),
            ));
        }
        if packet_len < MIN_PACKET_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "v2 packet too small",
            ));
        }
        let ciphertext = read_exact_buffered(stream, leftover, packet_len).await?;
        // On-wire bytes for this packet: the 3-byte length prefix + the
        // encrypted body. Counted per packet, including decoys (which loop).
        let wire_len = LENGTH_FIELD_LEN + packet_len;
        if let Some(c) = counters {
            c.record_recv(wire_len);
        }
        let (packet_type, plaintext) = cipher
            .decrypt_to_vec(&ciphertext, None)
            .map_err(handshake_io_err)?;
        // Decoys carry no message; the cipher state has already advanced.
        // Their bytes are real and already counted, so they are attributed to
        // `*other*` rather than dropped -- otherwise the per-type tallies
        // would not sum to `bytesrecv` on a peer that sends decoys.
        if packet_type == PacketType::Decoy {
            if let Some(c) = counters {
                c.attribute_recv(crate::net::stats::MSG_TYPE_OTHER, wire_len);
            }
            continue;
        }
        // plaintext[0] is the protocol header byte; the message contents
        // follow. An empty-contents genuine packet is not a valid message.
        if plaintext.len() <= 1 {
            if let Some(c) = counters {
                c.attribute_recv(crate::net::stats::MSG_TYPE_OTHER, wire_len);
            }
            continue;
        }
        // A genuine packet that decrypted but does not decode is skipped and
        // the connection kept, as on v1. Core does the same: an unknown
        // message type is dropped (`V2Transport::GetReceivedMessage`,
        // `src/net.cpp:1472`), and a payload that fails to deserialize is
        // caught and logged (`PeerManagerImpl::ProcessMessages`,
        // `src/net_processing.cpp:5195`). Only framing and cipher failures
        // above, which desynchronize the stream, end the connection.
        let msg = match decode_message(&plaintext[1..]) {
            Ok(msg) => msg,
            Err(e) => {
                if let Some(c) = counters {
                    c.attribute_recv(crate::net::stats::MSG_TYPE_OTHER, wire_len);
                }
                let cmd = v2_message_type_label(&plaintext[1..]);
                tracing::debug!(cmd = %cmd, error = %e, "Skipping unparseable message");
                continue;
            }
        };
        if let Some(c) = counters {
            c.attribute_recv(msg.cmd(), wire_len);
        }
        return Ok(msg);
    }
}

/// Encode, encrypt, and write a single `NetworkMessage` as a genuine v2
/// packet, counting the bytes as the socket takes them (see
/// [`crate::net::connection::write_counted`]). Returns the number of on-wire
/// (ciphertext-framed) bytes written.
async fn send_v2<S: AsyncWrite + Unpin>(
    stream: &mut S,
    cipher: &mut OutboundCipher,
    msg: NetworkMessage,
    counters: Option<&Arc<PeerStats>>,
) -> io::Result<usize> {
    let contents = encode_message(msg);
    let packet = cipher.encrypt_to_vec(&contents, PacketType::Genuine, None);
    crate::net::connection::write_counted(stream, &packet, counters).await?;
    Ok(packet.len())
}

/// What the remote sent inside the v2 handshake before its first message:
/// how a crawl session tells implementations' transports apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct V2Greeting {
    /// Garbage bytes before its terminator (BIP 324 allows 0 to 4095).
    pub garbage_len: u16,
    /// Decoy packets before its version packet.
    pub decoys: u32,
    /// The length of its version packet's contents (empty under BIP 324
    /// as written).
    pub version_len: u32,
}

/// Drive a full BIP 324 v2 handshake to completion on `stream`, returning
/// the established cipher session, any bytes read past the remote's
/// version packet (carried into the steady-state read path), and what the
/// remote sent before it.
///
/// `prefetch` is bytes already consumed off the socket that belong to the
/// front of the remote's ElligatorSwift key — used by the responder, which
/// must read the first bytes to distinguish v1 from v2 before the
/// handshake begins. Pass an empty slice for the initiator.
///
/// Mirrors the reference driver in `bip324::io::handshake_with_initialized`
/// with random local garbage and no decoy packets.
async fn drive_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    magic: Magic,
    role: Role,
    prefetch: &[u8],
    peer: u64,
) -> io::Result<(CipherSession, Vec<u8>, V2Greeting)> {
    drive_handshake_with(stream, magic, role, prefetch, peer, None).await
}

/// [`drive_handshake`], sending `decoys` before our version packet: for
/// tests, since satd sends none.
async fn drive_handshake_with<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    magic: Magic,
    role: Role,
    prefetch: &[u8],
    peer: u64,
    decoys: Option<&[&[u8]]>,
) -> io::Result<(CipherSession, Vec<u8>, V2Greeting)> {
    let handshake = Handshake::new(magic.to_bytes(), role).map_err(handshake_io_err)?;

    // Send our ElligatorSwift public key and garbage. The garbage is
    // authenticated as the version packet's AAD, so it lives until then.
    let garbage = handshake_garbage();
    let mut key_buf = vec![0u8; Handshake::<Initialized>::send_key_len(Some(&garbage))];
    let handshake = handshake
        .send_key(Some(&garbage), &mut key_buf)
        .map_err(handshake_io_err)?;
    tracing::debug!("start sending v2 handshake to peer={peer}");
    stream.write_all(&key_buf).await?;
    stream.flush().await?;

    // Receive the remote's key (the first `prefetch.len()` bytes were
    // already read during transport detection).
    let mut their_key = [0u8; ELLSWIFT_KEY_LEN];
    their_key[..prefetch.len()].copy_from_slice(prefetch);
    stream.read_exact(&mut their_key[prefetch.len()..]).await?;
    let handshake = handshake.receive_key(their_key).map_err(handshake_io_err)?;

    // Send our garbage terminator + version packet (no decoys outside tests).
    let mut version_buf = vec![0u8; Handshake::<ReceivedKey>::send_version_len(decoys)];
    let handshake = handshake
        .send_version(&mut version_buf, decoys)
        .map_err(handshake_io_err)?;
    stream.write_all(&version_buf).await?;
    stream.flush().await?;

    // Find the remote's garbage terminator, extending the buffer until it
    // appears.
    let mut garbage_buf = vec![0u8; GARBAGE_TERMINATOR_LEN];
    stream.read_exact(&mut garbage_buf).await?;
    let mut sent_version = handshake;
    let (mut received_garbage, consumed) = loop {
        let received = sent_version.receive_garbage(&garbage_buf);
        if let Err(bip324::Error::NoGarbageTerminator) = &received {
            tracing::debug!("V2 transport error: missing garbage terminator, peer={peer}");
        }
        match received.map_err(handshake_io_err)? {
            GarbageResult::FoundGarbage {
                handshake,
                consumed_bytes,
            } => break (handshake, consumed_bytes),
            GarbageResult::NeedMoreData(h) => {
                sent_version = h;
                let mut tmp = [0u8; 256];
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "eof during v2 garbage exchange",
                    ));
                }
                garbage_buf.extend_from_slice(&tmp[..n]);
            }
        }
    };

    // Process packets after the garbage terminator until the version
    // packet completes the handshake; decoys advance the cipher and loop.
    let mut leftover: Vec<u8> = garbage_buf[consumed..].to_vec();
    let mut greeting = V2Greeting {
        garbage_len: u16::try_from(consumed.saturating_sub(GARBAGE_TERMINATOR_LEN))
            .unwrap_or(u16::MAX),
        ..V2Greeting::default()
    };
    loop {
        let len_bytes = read_exact_buffered(stream, &mut leftover, LENGTH_FIELD_LEN).await?;
        let packet_len = received_garbage
            .decrypt_packet_len([len_bytes[0], len_bytes[1], len_bytes[2]])
            .map_err(handshake_io_err)?;
        if packet_len > MAX_V2_PACKET_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "v2 version packet too large",
            ));
        }
        let mut packet = read_exact_buffered(stream, &mut leftover, packet_len).await?;
        match received_garbage
            .receive_version(&mut packet)
            .map_err(handshake_io_err)?
        {
            VersionResult::Complete { cipher } => {
                greeting.version_len =
                    u32::try_from(packet_len.saturating_sub(MIN_PACKET_LEN)).unwrap_or(u32::MAX);
                return Ok((cipher, leftover, greeting));
            }
            VersionResult::Decoy(h) => {
                greeting.decoys = greeting.decoys.saturating_add(1);
                received_garbage = h;
            }
        }
    }
}

/// Run the responder (inbound) side of a v2 handshake. `prefetch` is the
/// bytes already read off the socket during v1/v2 detection; the caller
/// has counted them. Handshake bytes are counted into `counters`.
pub async fn responder_handshake(
    stream: &mut TcpStream,
    magic: Magic,
    prefetch: &[u8],
    peer: u64,
    counters: Option<&Arc<PeerStats>>,
) -> io::Result<(CipherSession, Vec<u8>)> {
    let (cipher, leftover, _) =
        counted_handshake(stream, magic, Role::Responder, prefetch, peer, counters).await?;
    Ok((cipher, leftover))
}

/// Run the initiator (outbound) side of a v2 handshake.
pub async fn initiator_handshake(
    stream: &mut TcpStream,
    magic: Magic,
    peer: u64,
    counters: Option<&Arc<PeerStats>>,
) -> io::Result<(CipherSession, Vec<u8>)> {
    let (cipher, leftover, _) = initiator_handshake_observed(stream, magic, peer, counters).await?;
    Ok((cipher, leftover))
}

/// [`initiator_handshake`], with what the remote sent before its first
/// message.
pub async fn initiator_handshake_observed(
    stream: &mut TcpStream,
    magic: Magic,
    peer: u64,
    counters: Option<&Arc<PeerStats>>,
) -> io::Result<(CipherSession, Vec<u8>, V2Greeting)> {
    counted_handshake(stream, magic, Role::Initiator, &[], peer, counters).await
}

async fn counted_handshake(
    stream: &mut TcpStream,
    magic: Magic,
    role: Role,
    prefetch: &[u8],
    peer: u64,
    counters: Option<&Arc<PeerStats>>,
) -> io::Result<(CipherSession, Vec<u8>, V2Greeting)> {
    let mut counted = CountingStream {
        inner: stream,
        counters,
    };
    let (cipher, leftover, greeting) =
        drive_handshake(&mut counted, magic, role, prefetch, peer).await?;
    // Bytes read past the version packet belong to the next packet, which
    // the steady-state reader counts whole when it frames it.
    if let Some(c) = counters {
        c.discount_recv(leftover.len());
    }
    Ok((cipher, leftover, greeting))
}

/// Encrypted v2 P2P connection (pre-split).
pub struct V2Connection {
    stream: TcpStream,
    cipher: CipherSession,
    leftover: Vec<u8>,
    counters: Option<Arc<PeerStats>>,
}

/// Read half of a split [`V2Connection`].
pub struct V2Reader {
    stream: ReadHalf<TcpStream>,
    cipher: InboundCipher,
    leftover: Vec<u8>,
    counters: Option<Arc<PeerStats>>,
}

/// Write half of a split [`V2Connection`].
pub struct V2Writer {
    stream: WriteHalf<TcpStream>,
    cipher: OutboundCipher,
    counters: Option<Arc<PeerStats>>,
}

impl V2Connection {
    /// The BIP 324 session ID for this connection.
    ///
    /// Reported by `getpeerinfo.session_id`, whose entire purpose is
    /// out-of-band MITM detection: both ends compare the value, and a
    /// mismatch means someone is between them. satd reported `""` for every
    /// peer, v2 included, which is indistinguishable from "no session" — so
    /// the check the field exists for silently could not be made.
    pub fn session_id(&self) -> [u8; 32] {
        *self.cipher.id().as_bytes()
    }

    /// Wrap a socket and an established cipher session. `leftover` is any
    /// bytes read past the handshake's version packet.
    pub fn new(stream: TcpStream, cipher: CipherSession, leftover: Vec<u8>) -> Self {
        Self {
            stream,
            cipher,
            leftover,
            counters: None,
        }
    }

    /// Attach the per-peer counters, so the version handshake's messages
    /// are counted and attributed as the steady-state ones are.
    pub fn set_counters(&mut self, counters: Arc<PeerStats>) {
        self.counters = Some(counters);
    }

    /// Split into separate read and write halves.
    pub fn split(self) -> (V2Reader, V2Writer) {
        let (read_half, write_half) = tokio::io::split(self.stream);
        let (inbound, outbound) = self.cipher.into_split();
        (
            V2Reader {
                stream: read_half,
                cipher: inbound,
                leftover: self.leftover,
                counters: self.counters.clone(),
            },
            V2Writer {
                stream: write_half,
                cipher: outbound,
                counters: self.counters,
            },
        )
    }

    /// Send a network message over the encrypted channel. Pre-split
    /// (handshake) path, counted once counters are attached.
    pub async fn send(&mut self, msg: NetworkMessage) -> io::Result<()> {
        let cmd = msg.cmd();
        let n = send_v2(
            &mut self.stream,
            self.cipher.outbound(),
            msg,
            self.counters.as_ref(),
        )
        .await?;
        if let Some(c) = &self.counters {
            c.attribute_sent(cmd, n);
        }
        Ok(())
    }

    /// Receive the next network message from the encrypted channel. Pre-split
    /// (handshake) path, counted once counters are attached.
    pub async fn recv(&mut self) -> io::Result<NetworkMessage> {
        recv_v2(
            &mut self.stream,
            self.cipher.inbound(),
            &mut self.leftover,
            self.counters.as_ref(),
        )
        .await
    }

    /// Get the peer's remote address.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    /// Get the local address this connection is bound to (`getsockname()`).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }
}

impl V2Writer {
    /// Send a network message over the encrypted channel, recording on-wire
    /// (ciphertext-framed) bytes if counters are set.
    pub async fn send(&mut self, msg: NetworkMessage) -> io::Result<()> {
        let cmd = msg.cmd();
        let n = send_v2(
            &mut self.stream,
            &mut self.cipher,
            msg,
            self.counters.as_ref(),
        )
        .await?;
        if let Some(c) = &self.counters {
            c.attribute_sent(cmd, n);
        }
        Ok(())
    }

    /// Attach the per-peer byte/activity counters.
    pub fn set_counters(&mut self, counters: Arc<PeerStats>) {
        self.counters = Some(counters);
    }

    /// Close our side of the connection (a TCP FIN).
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.stream.shutdown().await
    }
}

impl V2Reader {
    /// Receive the next network message from the encrypted channel.
    ///
    /// As with [`V1Reader`](crate::net::connection), this must NOT be used
    /// inside `tokio::select!` — it is not cancel-safe.
    pub async fn recv(&mut self) -> io::Result<NetworkMessage> {
        recv_v2(
            &mut self.stream,
            &mut self.cipher,
            &mut self.leftover,
            self.counters.as_ref(),
        )
        .await
    }

    /// Attach the per-peer byte/activity counters.
    pub fn set_counters(&mut self, counters: Arc<PeerStats>) {
        self.counters = Some(counters);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::p2p::Magic;
    use bitcoin::p2p::message::NetworkMessage;
    use tokio::net::TcpListener;

    /// The 1-byte short IDs are defined by BIP 324. Pin a representative
    /// set so a change to the table fails here rather than silently
    /// breaking wire compatibility.
    #[test]
    fn short_ids_match_bip324() {
        assert_eq!(encode_message(NetworkMessage::Ping(0))[0], 18);
        assert_eq!(encode_message(NetworkMessage::Pong(0))[0], 19);
        assert_eq!(encode_message(NetworkMessage::FeeFilter(0))[0], 5);
        assert_eq!(encode_message(NetworkMessage::MemPool)[0], 15);
        assert_eq!(encode_message(NetworkMessage::FilterClear)[0], 7);
        // Unoptimized types use the zero-byte + 12-ASCII-command form.
        assert_eq!(encode_message(NetworkMessage::Verack)[0], 0);
        assert_eq!(encode_message(NetworkMessage::SendHeaders)[0], 0);
        // Every short ID round-trips through the table.
        assert_eq!(encode_message(NetworkMessage::Inv(Vec::new()))[0], 14);
        assert_eq!(
            encode_message(NetworkMessage::AddrV2(Vec::new()))[0],
            ADDRV2_SHORT_ID
        );
        assert_eq!(encode_message(NetworkMessage::Headers(Vec::new())), [13, 0]);
        let mut long = vec![0u8];
        long.extend_from_slice(b"version\0\0\0\0\0");
        assert!(
            encode_message(NetworkMessage::Version(
                bitcoin::p2p::message_network::VersionMessage::new(
                    bitcoin::p2p::ServiceFlags::NONE,
                    0,
                    bitcoin::p2p::Address::new(
                        &"127.0.0.1:1".parse().unwrap(),
                        bitcoin::p2p::ServiceFlags::NONE
                    ),
                    bitcoin::p2p::Address::new(
                        &"127.0.0.1:1".parse().unwrap(),
                        bitcoin::p2p::ServiceFlags::NONE
                    ),
                    0,
                    String::new(),
                    0,
                )
            ))
            .starts_with(&long)
        );
    }

    #[test]
    fn codec_round_trips_messages() {
        let cases = vec![
            NetworkMessage::Ping(0xdead_beef),
            NetworkMessage::Pong(0x0102_0304),
            NetworkMessage::Verack,
            NetworkMessage::SendHeaders,
            NetworkMessage::GetAddr,
            NetworkMessage::SendAddrV2,
            NetworkMessage::FeeFilter(1234),
            NetworkMessage::MemPool,
            NetworkMessage::FilterClear,
        ];
        for msg in cases {
            let encoded = encode_message(msg.clone());
            let decoded = decode_message(&encoded).expect("decode");
            assert_eq!(decoded, msg);
        }
    }

    /// `addrv2`, by short ID and in long form, is read past a service bit
    /// that rust-bitcoin's decoder refused up to 0.32.9.
    #[test]
    fn addrv2_with_a_high_service_bit_decodes() {
        let payload = crate::net::addrv2::payload_with_service_bit_26();
        let mut short = vec![ADDRV2_SHORT_ID];
        short.extend_from_slice(&payload);
        let mut long = vec![0u8];
        long.extend_from_slice(&crate::net::addrv2::ADDRV2_COMMAND);
        long.extend_from_slice(&payload);
        for contents in [short, long] {
            let NetworkMessage::AddrV2(addrs) = decode_message(&contents).unwrap() else {
                panic!("not addrv2")
            };
            assert_eq!(addrs.len(), 3);
            assert_eq!(addrs[1].services.to_u64(), 1 << 26 | 0x409);
        }
    }

    /// v2 messages are read as Core reads them (`net::payload`): by short
    /// ID and in long form, past fields rust-bitcoin's decoder refuses.
    #[test]
    fn v2_messages_are_read_as_core_reads_them() {
        // `sendcmpct` (short ID 20) with a flag byte of 2: Core reads true.
        let mut sendcmpct = vec![20u8, 2];
        sendcmpct.extend_from_slice(&2u64.to_le_bytes());
        assert_eq!(
            decode_message(&sendcmpct).unwrap(),
            NetworkMessage::SendCmpct(bitcoin::p2p::message_compact_blocks::SendCmpct {
                send_compact: true,
                version: 2
            })
        );

        // A long-form `version` with no relay byte, then bytes after a
        // full one.
        let mut version = vec![0u8];
        version.extend_from_slice(b"version\0\0\0\0\0");
        version.extend_from_slice(&70016u32.to_le_bytes());
        version.extend_from_slice(&9u64.to_le_bytes());
        version.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        version.extend_from_slice(&[0u8; 26]);
        version.extend_from_slice(&[0u8; 26]);
        version.extend_from_slice(&7u64.to_le_bytes());
        version.extend_from_slice(&[3, b'/', b'x', b'/']);
        version.extend_from_slice(&42i32.to_le_bytes());
        let NetworkMessage::Version(v) = decode_message(&version).unwrap() else {
            panic!("not version")
        };
        assert_eq!(
            (v.nonce, v.user_agent.as_str(), v.start_height, v.relay),
            (7, "/x/", 42, true)
        );
        version.extend_from_slice(&[0, 0xee, 0xee]);
        let NetworkMessage::Version(v) = decode_message(&version).unwrap() else {
            panic!("not version")
        };
        assert!(!v.relay);

        // A long-form `ping`: Core takes the type by name.
        let mut ping = vec![0u8];
        ping.extend_from_slice(b"ping\0\0\0\0\0\0\0\0");
        ping.extend_from_slice(&5u64.to_le_bytes());
        assert_eq!(decode_message(&ping).unwrap(), NetworkMessage::Ping(5));

        // An unknown short ID is refused, and so skipped, as Core rejects it.
        assert!(decode_message(&[29, 0]).is_err());
        assert!(decode_message(&[200]).is_err());
        // A long-form unknown type passes through.
        let mut unknown = vec![0u8];
        unknown.extend_from_slice(b"napatt\0\0\0\0\0\0");
        unknown.extend_from_slice(&[1, 2]);
        assert!(matches!(decode_message(&unknown).unwrap(),
            NetworkMessage::Unknown { ref command, ref payload } if command.as_ref() == "napatt" && payload == &[1, 2]));
    }

    #[test]
    fn message_type_labels() {
        assert_eq!(v2_message_type_label(&[28, 1]), "addrv2");
        assert_eq!(v2_message_type_label(&[13]), "headers");
        assert_eq!(v2_message_type_label(&[200]), "short id 200");
        let mut long = vec![0u8];
        long.extend_from_slice(b"foo\n\0\0\0\0\0\0\0\0");
        assert_eq!(v2_message_type_label(&long), "foo");
    }

    /// Seal `contents` as one genuine packet, bypassing the encoder.
    async fn send_contents(conn: &mut V2Connection, contents: &[u8]) {
        let packet = conn
            .cipher
            .outbound()
            .encrypt_to_vec(contents, PacketType::Genuine, None);
        conn.stream.write_all(&packet).await.unwrap();
    }

    /// The defect over v2: a peer's `getaddr` reply listing a node with
    /// service bit 26 failed to decode, the reader ended, and the peer was
    /// dropped. Now its addresses arrive, and so do the messages after it.
    #[tokio::test]
    async fn a_v2_addrv2_with_a_high_service_bit_arrives_whole() {
        let (mut server, mut client, _, _) = counted_pair(Magic::REGTEST).await;
        let mut contents = vec![ADDRV2_SHORT_ID];
        contents.extend_from_slice(&crate::net::addrv2::payload_with_service_bit_26());
        send_contents(&mut client, &contents).await;
        client.send(NetworkMessage::Ping(9)).await.unwrap();
        let NetworkMessage::AddrV2(addrs) = server.recv().await.unwrap() else {
            panic!("not addrv2")
        };
        let ips: Vec<_> = addrs
            .iter()
            .map(|a| a.socket_addr().unwrap().ip().to_string())
            .collect();
        assert_eq!(ips, ["1.2.3.4", "5.6.7.8", "9.9.9.9"]);
        assert_eq!(server.recv().await.unwrap(), NetworkMessage::Ping(9));
    }

    /// A genuine packet that decrypts but does not decode (a malformed
    /// payload, an unknown short ID, a truncated long-form type) is skipped
    /// and the connection kept, as Core keeps it.
    #[tokio::test]
    async fn a_v2_connection_survives_an_undecodable_packet() {
        let (mut server, mut client, _, _) = counted_pair(Magic::REGTEST).await;
        // `ping` (short ID 18) with a 3-byte payload: too short for its nonce.
        send_contents(&mut client, &[18, 1, 2, 3]).await;
        // An ID BIP 324 leaves unassigned.
        send_contents(&mut client, &[200, 0]).await;
        // A long-form type cut short.
        send_contents(&mut client, &[0, b'f', b'o']).await;
        client.send(NetworkMessage::Ping(10)).await.unwrap();
        assert_eq!(server.recv().await.unwrap(), NetworkMessage::Ping(10));
    }

    #[test]
    fn decode_rejects_truncated_contents() {
        assert!(matches!(decode_message(&[]), Err(V2CodecError::Truncated)));
        // Zero-byte command form requires at least 13 bytes.
        assert!(matches!(
            decode_message(&[0u8, 1, 2]),
            Err(V2CodecError::Truncated)
        ));
    }

    /// End-to-end: a real loopback TCP pair runs the initiator and
    /// responder handshake drivers, then exchanges encrypted messages
    /// through `V2Connection` in both directions. Mirrors the inbound
    /// detection (responder reads the first 4 bytes, then drives the
    /// handshake with them as prefetch).
    #[tokio::test]
    async fn v2_handshake_over_tcp_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let net = Magic::BITCOIN;

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Mimic the manager's v1/v2 detection: read the first 4 bytes
            // (which are the start of the initiator's ellswift key here).
            let mut first = [0u8; 4];
            sock.read_exact(&mut first).await.unwrap();
            let (cipher, leftover, _) = drive_handshake(&mut sock, net, Role::Responder, &first, 0)
                .await
                .unwrap();
            let mut conn = V2Connection::new(sock, cipher, leftover);

            let got = conn.recv().await.unwrap();
            assert_eq!(got, NetworkMessage::Ping(7));
            conn.send(NetworkMessage::Pong(7)).await.unwrap();
            // A second message after a split to exercise the reader half.
            let got2 = conn.recv().await.unwrap();
            assert_eq!(got2, NetworkMessage::GetAddr);
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let (cipher, leftover) = initiator_handshake(&mut client, net, 0, None)
            .await
            .unwrap();
        let mut conn = V2Connection::new(client, cipher, leftover);

        conn.send(NetworkMessage::Ping(7)).await.unwrap();
        let reply = conn.recv().await.unwrap();
        assert_eq!(reply, NetworkMessage::Pong(7));
        conn.send(NetworkMessage::GetAddr).await.unwrap();

        server.await.unwrap();
    }

    /// A handshake pair over loopback, each side counting into its own stats.
    async fn counted_pair(
        net: Magic,
    ) -> (V2Connection, V2Connection, Arc<PeerStats>, Arc<PeerStats>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_stats = PeerStats::new(crate::net::stats::NetTotals::new());
        let client_stats = PeerStats::new(crate::net::stats::NetTotals::new());
        let ss = server_stats.clone();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (cipher, leftover) = responder_handshake(&mut sock, net, &[], 1, Some(&ss))
                .await
                .unwrap();
            V2Connection::new(sock, cipher, leftover)
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (cipher, leftover) = initiator_handshake(&mut client, net, 2, Some(&client_stats))
            .await
            .unwrap();
        let client = V2Connection::new(client, cipher, leftover);
        (server.await.unwrap(), client, server_stats, client_stats)
    }

    /// The initiator reports what the responder sent before its first
    /// message: satd's own garbage (the bytes it sent less its key, the
    /// terminator and its 20-byte empty version packet), no decoy, and an
    /// empty version packet.
    #[tokio::test]
    async fn the_initiator_reports_the_responders_greeting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_stats = PeerStats::new(crate::net::stats::NetTotals::new());
        let ss = server_stats.clone();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (cipher, leftover) =
                responder_handshake(&mut sock, Magic::REGTEST, &[], 1, Some(&ss))
                    .await
                    .unwrap();
            V2Connection::new(sock, cipher, leftover)
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (_, _, greeting) = initiator_handshake_observed(&mut client, Magic::REGTEST, 2, None)
            .await
            .unwrap();
        let _server = server.await.unwrap();
        assert_eq!(greeting.decoys, 0);
        assert_eq!(greeting.version_len, 0);
        assert_eq!(
            u64::from(greeting.garbage_len),
            server_stats.bytes_sent() - 100,
            "{greeting:?}"
        );
    }

    /// Decoy packets before the version packet are counted.
    #[tokio::test]
    async fn the_initiator_counts_the_responders_decoys() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let decoys: [&[u8]; 2] = [b"decoy", b""];
            drive_handshake_with(
                &mut sock,
                Magic::REGTEST,
                Role::Responder,
                &[],
                1,
                Some(&decoys),
            )
            .await
            .unwrap()
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (_, _, greeting) = initiator_handshake_observed(&mut client, Magic::REGTEST, 2, None)
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(
            (greeting.decoys, greeting.version_len),
            (2, 0),
            "{greeting:?}"
        );
    }

    /// Every byte one side of the handshake writes, the other counts as read.
    #[tokio::test]
    async fn handshake_bytes_are_counted_on_both_sides() {
        let (_server, _client, server_stats, client_stats) = counted_pair(Magic::REGTEST).await;
        assert!(client_stats.bytes_sent() > 64, "at least the key went out");
        assert_eq!(server_stats.bytes_recv(), client_stats.bytes_sent());
        assert_eq!(client_stats.bytes_recv(), server_stats.bytes_sent());
    }

    /// Each side sends 0..=4095 random garbage bytes after its key, so the
    /// handshake has no fixed length. With no garbage both sides send exactly
    /// 100 bytes: key 64, terminator 16, empty version packet 20. The chance
    /// that 16 random lengths all match is about 4096^-15.
    #[tokio::test]
    async fn handshake_sends_random_length_garbage() {
        let mut sent = Vec::new();
        for _ in 0..8 {
            let (_server, _client, server_stats, client_stats) = counted_pair(Magic::REGTEST).await;
            sent.push(server_stats.bytes_sent());
            sent.push(client_stats.bytes_sent());
        }
        assert!(
            sent.iter()
                .all(|n| (100..=100 + MAX_GARBAGE_LEN as u64).contains(n)),
            "handshake sizes out of range: {sent:?}"
        );
        assert!(
            sent.iter().any(|&n| n != sent[0]),
            "{} handshakes all sent {:?} bytes: no random garbage",
            sent.len(),
            sent[0]
        );
    }

    /// Core's `MAX_CONTENTS_LEN` admits a 4 MB payload under a 12-byte
    /// message type; the packet framing around it must not be refused.
    #[tokio::test]
    async fn a_four_megabyte_message_fits_a_v2_packet() {
        let (mut server, mut client, _, _) = counted_pair(Magic::REGTEST).await;
        let msg = NetworkMessage::Unknown {
            command: bitcoin::p2p::message::CommandString::try_from_static("unknown").unwrap(),
            payload: vec![0xab; 4_000_000],
        };
        let sent = msg.clone();
        let send = tokio::spawn(async move { client.send(sent).await.map(|_| client) });
        let got = server.recv().await.expect("a 4 MB message is accepted");
        assert_eq!(got, msg);
        send.await.unwrap().unwrap();
    }

    /// A v2 initiator against a v1-only peer must fail the handshake — this
    /// is the trigger for the outbound v1 downgrade in the peer manager.
    /// The "v1 peer" replies to the initiator's key with bytes whose first
    /// four are the network magic, which BIP 324 treats as a v1 fallback.
    #[tokio::test]
    async fn initiator_handshake_fails_against_v1_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Consume the initiator's ellswift key.
            let mut key = [0u8; 64];
            sock.read_exact(&mut key).await.unwrap();
            // Respond as a v1 peer would: a message starting with the
            // network magic (padded to a full ellswift-key read).
            let magic = Magic::BITCOIN.to_bytes();
            let mut reply = magic.to_vec();
            reply.extend_from_slice(&[0u8; 60]);
            let _ = sock.write_all(&reply).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let result = initiator_handshake(&mut client, Magic::BITCOIN, 0, None).await;
        assert!(
            result.is_err(),
            "v2 initiator handshake must fail against a v1 peer"
        );
        let _ = server.await;
    }
}

#[cfg(test)]
#[path = "v2transport_bounds_tests.rs"]
mod bounds_tests;
