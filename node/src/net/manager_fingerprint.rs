//! `fingerprintnode`: one crawl session to an address the operator names,
//! returned as a capture in the `contrib/peer-fingerprint/fixtures/crawl`
//! format with satd's verdict beside it, so a fingerprint row can be
//! written for an implementation nobody here can run.
//!
//! The session is the crawl's discovery session (the passive wait,
//! `getaddr`, every probe), dialled as the crawl dials: BIP 324 first,
//! then v1; `-crawlproxy` for IPv4 and IPv6, `-onion`/`-proxy` for onion;
//! `-onlynet` and `-crawlnet` narrowing. With the crawl on it uses the
//! crawl's run (its proxy health, its nonces); with the crawl off, the run
//! `enable_fingerprint` readied. Nothing is written to the crawl book.
//!
//! The capture names no address of the remote node: it can be committed
//! as a fixture as it is. It is marked `live`, with its `peer_state`
//! unknown (we cannot see the remote node's sync state or address book),
//! and its `label`, `implementation` and `implementation_version` are left
//! for whoever commits it.

use super::PeerManager;
use super::crawl_conn::{SessionDetail, SessionFor, SessionOpts};
use crate::net::crawl;
use crate::net::crawlbook::{CrawlAddr, SessionKind};
use crate::net::fingerprint::{AddrKind, Family, Fingerprint};
use crate::net::peer::{PeerAddr, default_p2p_port};
use crate::net::stats::{MSG_TYPE_OTHER, PeerStats};
use crate::net::survey::{Probe, ProbeOutcome};
use serde_json::{Value, json};
use std::sync::Arc;

/// Why `fingerprintnode` was refused before it dialled.
#[derive(Debug, PartialEq, Eq)]
pub enum FingerprintRefused {
    /// Not an IP address and port, or an onion address and port.
    BadAddress(String),
    /// Neither the crawl nor `enable_fingerprint` readied a run.
    Off,
    /// The crawl would not dial it: the reason.
    NotDialled(String),
    /// A session to it is under way.
    InFlight,
    /// [`MAX_FINGERPRINT_SESSIONS`] sessions are under way.
    Busy,
}

/// The most `fingerprintnode` sessions at once. They are outside the
/// crawl's own limits (its rate and concurrency count the crawl's
/// sessions), so they are bounded here.
pub const MAX_FINGERPRINT_SESSIONS: usize = 4;

/// Holds an address in [`PeerManager::fingerprinting`] for one session.
struct InFlight<'a>(&'a PeerManager, PeerAddr);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fingerprinting.lock().remove(&self.1);
    }
}

impl PeerManager {
    /// Fingerprint the node at `target` (an IP address or onion address,
    /// with or without a port): one recorded discovery session, bounded as
    /// a crawl session is. `Ok` with `{"reached": false, ...}` when no
    /// handshake completed; with `{"reached": true, "verdict", "capture"}`
    /// when one did.
    pub async fn fingerprint_node(
        self: &Arc<Self>,
        target: &str,
    ) -> Result<Value, FingerprintRefused> {
        let addr = PeerAddr::parse_with_default_port(
            target.trim(),
            default_p2p_port(self.chain_state.network),
        )
        .map_err(FingerprintRefused::BadAddress)?;
        let run = self.session_run().ok_or(FingerprintRefused::Off)?;
        self.fingerprint_may_dial(&addr)
            .map_err(FingerprintRefused::NotDialled)?;
        // Reserved under the scheduler's lock, which a crawl tick holds
        // while it picks addresses (skipping reserved ones,
        // `crawl_may_dial`) and marks them dialling: so neither a crawl
        // session nor another fingerprint session overlaps this one.
        {
            let _tick = run.scheduler.lock();
            let now = crate::time::now_secs();
            let crawling = run
                .book
                .lock()
                .get(&CrawlAddr::Peer(addr.clone()))
                .is_some_and(|e| e.in_flight(now));
            let mut held = self.fingerprinting.lock();
            // A `checkcrawlnode` session to it too: `checking` is written
            // only under `fingerprinting`'s lock, held here.
            if crawling || held.contains(&addr) || self.checking.lock().contains(&addr) {
                return Err(FingerprintRefused::InFlight);
            }
            if held.len() >= MAX_FINGERPRINT_SESSIONS {
                return Err(FingerprintRefused::Busy);
            }
            held.insert(addr.clone());
        }
        let _held = InFlight(self, addr.clone());

        // Counted nowhere, as a check's: not the crawl's traffic.
        let recorder = PeerStats::recording(crate::net::stats::NetTotals::new());
        let opts = SessionOpts {
            v2_first: true,
            probes: true,
            recorder: Some(recorder),
        };
        let cap = run.config.timings.session_cap(
            SessionKind::Discovery,
            addr.is_onion(),
            run.config.proxy.is_some(),
        );
        let out = tokio::time::timeout(
            cap,
            self.crawl_session_with(
                &addr,
                SessionKind::Discovery,
                SessionFor::Fingerprint,
                &opts,
            ),
        )
        .await;
        let attempt = |a: crate::net::crawlbook::Attempt| match a {
            crate::net::crawlbook::Attempt::Ok => "ok",
            crate::net::crawlbook::Attempt::Failed => "failed",
            crate::net::crawlbook::Attempt::NotTried => "not_tried",
        };
        let out = match out {
            Ok(out) => out,
            Err(_) => {
                return Ok(json!({
                    "reached": false,
                    "v2": null,
                    "v1": null,
                    "error": format!("the session passed its {} s bound", cap.as_secs()),
                }));
            }
        };
        if out.proxy_failed {
            return Ok(json!({
                "reached": false,
                "v2": attempt(out.result.v2),
                "v1": attempt(out.result.v1),
                "error": "the crawl proxy (-crawlproxy) failed",
            }));
        }
        let (Some(detail), Some(obs)) = (out.detail, out.result.observation) else {
            // BIP 324 is always tried first, so a v2 attempt not made is a
            // connection that was not made.
            let connected = out.result.v2 != crate::net::crawlbook::Attempt::NotTried;
            return Ok(json!({
                "reached": false,
                "v2": if connected { attempt(out.result.v2) } else { "no_connection" },
                "v1": attempt(out.result.v1),
                "error": if connected { "no handshake completed" } else { "could not connect" },
            }));
        };
        let verdict = verdict_json(&obs.fingerprint, obs.verdict, &detail);
        let capture = self.capture_json(run, &addr, &detail, &obs, out.answer.as_deref());
        Ok(json!({
            "reached": true,
            "verdict": verdict,
            "capture": capture,
        }))
    }

    /// Whether the crawl would dial `addr`, and if not, why: its network
    /// left out by `-crawlnet` or not reached (`-onlynet`), clearnet that
    /// would leave through `-proxy` with no `-crawlproxy`, the crawl proxy
    /// paused after a failure, a port Core never dials, a banned address,
    /// or our own.
    fn fingerprint_may_dial(&self, addr: &PeerAddr) -> Result<(), String> {
        let run = self.session_run().expect("a session run");
        let net = crawl::network_of(addr);
        if run
            .config
            .networks
            .as_ref()
            .is_some_and(|nets| !nets.contains(&net))
        {
            return Err(format!("-crawlnet leaves out {}", net.name()));
        }
        match addr {
            PeerAddr::Socket(sa) => {
                if !crate::net::is_valid(sa.ip()) {
                    return Err("not an address a node can have".into());
                }
                if !self.reachable.read().contains_socket(sa) {
                    return Err(format!("the node does not reach {} (-onlynet)", net.name()));
                }
                match run.config.proxy {
                    Some(_) if !run.proxy_ready() => {
                        return Err("the crawl proxy is paused after a failure".into());
                    }
                    None if self.dials_through_proxy(*sa) => {
                        return Err(
                            "clearnet would leave through -proxy; the crawl dials it only through -crawlproxy"
                                .into(),
                        );
                    }
                    _ => {}
                }
            }
            PeerAddr::Onion { .. } => {
                if !self.network_reachable(crate::net::reachable::Network::Onion) {
                    return Err("the node does not reach onion".into());
                }
            }
        }
        if crate::net::is_bad_port(addr.port()) {
            return Err(format!("port {} is one Core never dials", addr.port()));
        }
        if self.is_peer_addr_banned_or_discouraged(addr) {
            return Err("the address is banned or discouraged".into());
        }
        if self.is_own_address(addr) {
            return Err("the address is this node's".into());
        }
        Ok(())
    }

    /// The capture, in the `fixtures/crawl` format (`capture_format` 1),
    /// with `capture.py`'s field shapes. Its clock starts at the first
    /// message of the connection that reached the handshake. Messages that
    /// did not decode (and BIP 324 decoys) are left out of `received`, as
    /// the transcript leaves them out. What the crawl does not see is kept
    /// as its key with a null value: how the BIP 324 attempt failed
    /// (`v2_failure.kind`, `after_ms`), the decoys' lengths, the bytes
    /// after the `version` fields, the BIP 324 message IDs, and the
    /// address messages other than the answer.
    fn capture_json(
        &self,
        run: &super::crawl_conn::CrawlRun,
        target: &PeerAddr,
        d: &SessionDetail,
        obs: &crate::net::crawlbook::Observation,
        answer: Option<&[bitcoin::p2p::address::AddrV2Message]>,
    ) -> Value {
        let t = run.config.timings;
        let v = &d.version;
        let greeting = d.features.v2;
        let v2_transport = greeting.map(|g| {
            json!({
                "garbage_len": g.garbage_len,
                // Their lengths are not kept: one entry per decoy.
                "decoys_before_version": vec![Value::Null; g.decoys as usize],
                "version_packet_len": g.version_len,
                "version_packet_hex": null,
                "decoys_after_handshake": null,
                "message_ids": null,
            })
        });
        let version = json!({
            "protocol_version": v.version,
            "services": v.services.to_u64(),
            "services_hex": format!("{:016x}", v.services.to_u64()),
            "user_agent": v.user_agent,
            "start_height": v.start_height,
            "relay": v.relay,
            "trailing_bytes": null,
            "timestamp_skew_s": obs.clock_offset_secs,
        });
        let (mut sent, mut received) = (Vec::new(), Vec::new());
        for e in &d.timeline {
            if e.sent {
                sent.push(json!({ "t_ms": e.t_ms, "phase": e.phase, "command": e.command }));
            } else if e.command != MSG_TYPE_OTHER {
                let mut entry =
                    json!({ "t_ms": e.t_ms, "phase": e.phase, "command": e.command, "len": e.len });
                if e.command == "version" {
                    entry["fields"] = version.clone();
                }
                received.push(entry);
            }
        }
        // As capture.py: every command received in the handshake and the
        // passive wait, up to the first message of a later phase.
        let commands: Vec<&str> = received
            .iter()
            .take_while(|m| matches!(m["phase"].as_str(), Some("handshake" | "passive")))
            .filter_map(|m| m["command"].as_str())
            .collect();
        let probes: Vec<Value> = Probe::ALL
            .iter()
            .filter_map(|p| d.features.probes.get(*p).map(|o| probe_json(*p, o)))
            .collect();
        let (getaddr, addr_after_getaddr) = match (d.features.getaddr, obs.getaddr, answer) {
            (
                Some(kind),
                Some(crate::net::crawlbook::GetaddrResult::Answered { delay_ms, .. }),
                Some(entries),
            ) => {
                let kind = match kind {
                    AddrKind::AddrV2 => "addrv2",
                    AddrKind::Addr => "addr",
                };
                let summary = addr_summary(kind, entries, delay_ms, target);
                let after = json!([{
                    "kind": kind,
                    "count": entries.len(),
                    "delay_ms": delay_ms,
                    "phase": "getaddr",
                }]);
                (summary, after)
            }
            _ => (Value::Null, json!([])),
        };
        json!({
            "capture_format": 1,
            "shape": "crawl",
            "live": true,
            "label": null,
            "implementation": null,
            "implementation_version": null,
            "network": self.chain_state.network.to_core_arg(),
            "connection": "outbound",
            "peer_state": null,
            "recorder": {
                "greeting": "crawl",
                "protocol_version": crawl::CRAWL_PROTOCOL_VERSION,
                "services": 0,
                "relay": false,
                "start_height": obs.our_height,
                "user_agent": run.user_agent,
                "passive_wait_s": t.passive.as_secs_f64(),
                "getaddr_wait_s": t.discovery.as_secs_f64(),
                "probe_wait_s": t.probe_reply.as_secs_f64(),
            },
            "transport": if greeting.is_some() { "v2" } else { "v1" },
            "v2_attempted": true,
            // The v1 redial follows only a v2 attempt that got nothing
            // back; how it failed (reset, end of stream, timeout) is not
            // seen.
            "v2_failure": d.v2_failed.then(|| json!({
                "kind": null,
                "after_ms": null,
                "bytes_returned": 0,
                "error": null,
            })),
            "v2_transport": v2_transport,
            "version": version,
            "commands": commands,
            "getaddr": getaddr,
            "addr_after_getaddr": addr_after_getaddr,
            "received": received,
            "sent": sent,
            "probes": probes,
            "closed_by_peer": d.closed_at.map(|(t_ms, phase)| json!({ "t_ms": t_ms, "phase": phase })),
            "error": null,
            "session": 1,
        })
    }
}

/// A `getaddr` answer as `capture.py` summarizes one, numbers only:
/// kind, count, delay, networks, service bits, whether the node lists
/// itself, and how old the entries' `nTime` are.
fn addr_summary(
    kind: &str,
    entries: &[bitcoin::p2p::address::AddrV2Message],
    delay_ms: u32,
    target: &PeerAddr,
) -> Value {
    use bitcoin::p2p::address::AddrV2;
    use std::collections::BTreeMap;
    let now = crate::time::now_secs() as i64;
    let mut networks: BTreeMap<&str, u64> = BTreeMap::new();
    let mut services: BTreeMap<String, u64> = BTreeMap::new();
    let mut lists_itself = false;
    let mut ages: Vec<i64> = Vec::with_capacity(entries.len());
    for e in entries {
        let net = match &e.addr {
            AddrV2::Ipv4(_) => "ipv4",
            AddrV2::Ipv6(_) => "ipv6",
            AddrV2::TorV2(_) => "torv2",
            AddrV2::TorV3(_) => "torv3",
            AddrV2::I2p(_) => "i2p",
            AddrV2::Cjdns(_) => "cjdns",
            AddrV2::Unknown(..) => "unknown",
        };
        *networks.entry(net).or_insert(0) += 1;
        *services
            .entry(format!("{:x}", e.services.to_u64()))
            .or_insert(0) += 1;
        lists_itself |= e.port == target.port()
            && match (target, &e.addr) {
                (PeerAddr::Socket(sa), AddrV2::Ipv4(ip)) => {
                    std::net::IpAddr::V4(*ip) == sa.ip().to_canonical()
                }
                (PeerAddr::Socket(sa), AddrV2::Ipv6(ip)) => {
                    std::net::IpAddr::V6(*ip).to_canonical() == sa.ip().to_canonical()
                }
                (PeerAddr::Onion { host, .. }, AddrV2::TorV3(key)) => {
                    crate::net::peer::onion_host_to_torv3_pubkey(host).as_ref() == Some(key)
                }
                _ => false,
            };
        ages.push(now - i64::from(e.time));
    }
    ages.sort_unstable();
    let mut out = json!({
        "kind": kind,
        "count": entries.len(),
        "delay_ms": delay_ms,
        "networks": networks,
        "services_hex": services,
        "lists_itself": lists_itself,
    });
    if let (Some(min), Some(max)) = (ages.first(), ages.last()) {
        out["ntime_age_s"] = json!({
            "min": min,
            "median": ages[ages.len() / 2],
            "max": max,
            "spread": max - min,
            "future": ages.iter().filter(|a| **a < 0).count(),
        });
    }
    out
}

/// One probe as the fixtures give it: the replay reads `probe`,
/// `disconnected`, `answered`, and `latency_ms` (`ping`) or
/// `reply_fields.count` (the others).
fn probe_json(probe: Probe, outcome: ProbeOutcome) -> Value {
    let name = match probe {
        Probe::Ping => "ping",
        Probe::GetHeaders => "getheaders",
        Probe::GetData => "getdata_unknown_tx",
        Probe::Unknown => "unknown_message",
    };
    let mut v = json!({
        "probe": name,
        "command": probe.name(),
        "disconnected": outcome == ProbeOutcome::Disconnected,
        "answered": matches!(outcome, ProbeOutcome::Answered(_)),
    });
    if let ProbeOutcome::Answered(n) = outcome {
        if probe == Probe::Ping {
            v["latency_ms"] = json!(n);
        } else {
            v["reply_fields"] = json!({ "count": n });
        }
    }
    v
}

/// satd's verdict: the fingerprint and its parts, the session verdict,
/// and the nearest crawl row with what of it the session did not show
/// (no misses when a row matched).
fn verdict_json(
    fingerprint: &Fingerprint,
    session: crate::net::survey::Verdict,
    d: &SessionDetail,
) -> Value {
    let (family, confidence, claimed) = match *fingerprint {
        // `claimed` is what the user agent names, as in `getcrawlnodes`,
        // never the matched row's family (below).
        Fingerprint::Known(_, c) => (
            fingerprint.observed().map(Family::name),
            Some(c.name()),
            None,
        ),
        Fingerprint::Mismatch { claimed, observed } => {
            (Some(observed.name()), None, Some(claimed.name()))
        }
        Fingerprint::Unknown => (None, None, None),
    };
    let fields = crate::net::behavior::VersionFields {
        protocol_version: d.version.version,
        services: d.version.services.to_u64(),
        relay: d.version.relay,
        start_height: d.version.start_height,
        user_agent: d.version.user_agent.clone(),
    };
    let nearest = crate::net::fingerprint::nearest_crawl_row(&d.capture, &fields, &d.features)
        .map(|(row, misses)| json!({ "family": row.family.name(), "misses": misses }));
    json!({
        "fingerprint": session.fingerprint_text(*fingerprint),
        "family": family,
        "confidence": confidence,
        "claimed": claimed.or_else(|| Family::claimed_by(&d.version.user_agent).map(Family::name)),
        "mismatch": matches!(fingerprint, Fingerprint::Mismatch { .. }),
        "nearest": nearest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::p2p::ServiceFlags;
    use bitcoin::p2p::address::{AddrV2, AddrV2Message};

    fn entry(addr: AddrV2, port: u16) -> AddrV2Message {
        AddrV2Message {
            time: crate::time::now_secs() as u32,
            services: ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            addr,
            port,
        }
    }

    /// `lists_itself` compares the dialled address with each entry, onion
    /// as well as IP: the same host on another port is not it.
    #[test]
    fn an_answer_lists_its_node_by_ip_or_by_onion() {
        let key = [7u8; 32];
        let onion = PeerAddr::Onion {
            host: crate::net::peer::torv3_to_onion_host(&key),
            port: 8333,
        };
        let socket = PeerAddr::Socket("23.1.2.7:8333".parse().unwrap());
        let ip = AddrV2::Ipv4("23.1.2.7".parse().unwrap());
        let lists = |target: &PeerAddr, entries: &[AddrV2Message]| {
            addr_summary("addrv2", entries, 5, target)["lists_itself"].clone()
        };
        assert_eq!(lists(&onion, &[entry(AddrV2::TorV3(key), 8333)]), true);
        assert_eq!(
            lists(&onion, &[entry(AddrV2::TorV3([8u8; 32]), 8333)]),
            false
        );
        assert_eq!(lists(&socket, &[entry(ip.clone(), 8333)]), true);
        assert_eq!(lists(&socket, &[entry(ip, 8334)]), false);
        let summary = addr_summary("addrv2", &[entry(AddrV2::TorV3(key), 8333)], 5, &socket);
        assert_eq!(summary["networks"], json!({ "torv3": 1 }));
        assert_eq!(summary["services_hex"], json!({ "9": 1 }));
    }
}
