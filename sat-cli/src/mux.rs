//! `sat-cli mux`: the CHECKSIGMUX prototype's walkthrough tooling
//! (`prototype/checksigmux` branch, regtest only). Offline: no RPC.
//!
//! - `mux key SCHEME:SECRET` prints the CHECKSIGMUX public key (flag, then
//!   the scheme's key) for a secret.
//! - `mux tree LEAF...` builds a P2MR output with one leaf version `0xc2`
//!   leaf per argument, `pk(KEY)` or `multi_a(K,KEY,...)`, and prints its
//!   address and each leaf's script and control block.
//! - `mux sign` signs one input's leaf spend with the secrets given and
//!   prints the transaction with the witness filled in.
//!
//! Secrets are given on the command line, which is acceptable only because
//! the tool refuses every chain but regtest. They are throwaway test keys.

use bitcoin::consensus::encode::{deserialize, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::taproot::TapNodeHash;
use bitcoin::{Address, KnownHrp, ScriptBuf, Transaction, TxOut, Witness, WitnessProgram};
use consensus::checker::{ExecData, SignatureChecker as _};
use consensus::mux::{self, FLAG_BIP340, FLAG_BK383, FLAG_BK511, FLAG_FINNEY512};
use consensus::mux::{FLAG_P521, FLAG_SHRINCS, LEAF_VERSION_CHECKSIGMUX};
use consensus::sighash::TxSignatureChecker;
use consensus::witness::compute_tapleaf_hash;
use serde_json::{Value, json};

const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGADD: u8 = 0xba;
const OP_NUMEQUAL: u8 = 0x9c;

/// The SHRINCS tree a seed expands to: unbalanced, 16 stateful signatures
/// before the stateless fallback. The public key depends on it, so it is
/// fixed here.
const SHRINCS_TREE: shrincs::TreeStructure = shrincs::TreeStructure::Unbalanced { depth: 16 };

/// One signer: a scheme and its secret.
pub struct Secret {
    flag: u8,
    bytes: Vec<u8>,
    /// The CHECKSIGMUX key, derived once (SHRINCS key generation is slow).
    key: Vec<u8>,
}

impl Secret {
    /// Parse `SCHEME:HEX`. The secret is the scheme's private key: 32 bytes
    /// for bip340, 48 for bk383, 64 for bk511 and finney512, 66 for p521
    /// (big-endian), and for shrincs the 48-byte seed the key pair is
    /// generated from.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (name, hex) = s
            .split_once(':')
            .ok_or_else(|| format!("expected SCHEME:HEX, got {s:?}"))?;
        let scheme = mux::scheme_by_name(name).ok_or_else(|| {
            let known: Vec<&str> = mux::SCHEMES.iter().map(|s| s.name).collect();
            format!(
                "unknown scheme {name:?}; the schemes are {}",
                known.join(", ")
            )
        })?;
        let bytes = hex::decode(hex).map_err(|e| format!("{name}: secret is not hex: {e}"))?;
        let want = match scheme.flag {
            FLAG_BIP340 => 32,
            FLAG_BK383 | FLAG_SHRINCS => 48,
            FLAG_BK511 | FLAG_FINNEY512 => 64,
            FLAG_P521 => 66,
            _ => unreachable!("a scheme without a signer"),
        };
        if bytes.len() != want {
            return Err(format!(
                "{name}: a secret is {want} bytes, got {}",
                bytes.len()
            ));
        }
        let mut secret = Self {
            flag: scheme.flag,
            bytes,
            key: Vec::new(),
        };
        secret.key = [vec![secret.flag], secret.key_data()?].concat();
        Ok(secret)
    }

    fn shrincs(&self) -> Result<shrincs::Keypair, String> {
        let seed: &[u8; 48] = self.bytes.as_slice().try_into().expect("48 bytes");
        shrincs::keygen(seed, SHRINCS_TREE).map_err(|e| format!("shrincs: keygen: {e:?}"))
    }

    fn p521(&self) -> Result<p521::ecdsa::SigningKey, String> {
        p521::ecdsa::SigningKey::from_slice(&self.bytes)
            .map_err(|_| "p521: the secret is not a valid scalar".to_string())
    }

    /// The scheme's public key, without the flag.
    fn key_data(&self) -> Result<Vec<u8>, String> {
        let invalid = || format!("{}: the secret is not a valid key", self.name());
        match self.flag {
            FLAG_BIP340 => {
                let kp = Keypair::from_seckey_slice(&Secp256k1::new(), &self.bytes)
                    .map_err(|_| invalid())?;
                Ok(kp.x_only_public_key().0.serialize().to_vec())
            }
            FLAG_BK383 => mux::bk::bk383().public_key(&self.bytes).ok_or_else(invalid),
            FLAG_BK511 => mux::bk::bk511().public_key(&self.bytes).ok_or_else(invalid),
            FLAG_FINNEY512 => {
                let sk: &[u8; 64] = self.bytes.as_slice().try_into().expect("64 bytes");
                mux::finney::public_key(sk).ok_or_else(invalid)
            }
            FLAG_P521 => Ok(self
                .p521()?
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec()),
            FLAG_SHRINCS => Ok(self.shrincs()?.public.to_vec()),
            _ => unreachable!("a scheme without a signer"),
        }
    }

    /// The CHECKSIGMUX public key: the flag, then the scheme's key.
    pub fn mux_key(&self) -> &[u8] {
        &self.key
    }

    fn name(&self) -> &'static str {
        mux::scheme(self.flag).expect("a defined flag").name
    }

    /// `signature_data` over the 32-byte signature message. Deterministic
    /// for every scheme: BIP 340 and the bk and Finney Schnorr variants
    /// with zero auxiliary randomness, P-521 with RFC 6979 nonces, SHRINCS
    /// with no optional randomness. `shrincs_state` picks a stateful
    /// signature (one per index, never reused) or, when `None`, a stateless
    /// one.
    fn sign(&self, msg: &[u8; 32], shrincs_state: Option<u64>) -> Result<Vec<u8>, String> {
        let failed = || format!("{}: signing failed", self.name());
        match self.flag {
            FLAG_BIP340 => {
                let secp = Secp256k1::new();
                let kp = Keypair::from_seckey_slice(&secp, &self.bytes).map_err(|_| failed())?;
                Ok(secp
                    .sign_schnorr_no_aux_rand(&Message::from_digest(*msg), &kp)
                    .as_ref()
                    .to_vec())
            }
            FLAG_BK383 => mux::bk::bk383()
                .sign(&self.bytes, msg, &[0; 32])
                .ok_or_else(failed),
            FLAG_BK511 => mux::bk::bk511()
                .sign(&self.bytes, msg, &[0; 32])
                .ok_or_else(failed),
            FLAG_FINNEY512 => {
                let sk: &[u8; 64] = self.bytes.as_slice().try_into().expect("64 bytes");
                mux::finney::sign(sk, msg, &[0; 64]).ok_or_else(failed)
            }
            FLAG_P521 => {
                use p521::ecdsa::signature::Signer as _;
                let sig: p521::ecdsa::Signature = self.p521()?.sign(msg);
                Ok(sig.to_bytes().to_vec())
            }
            FLAG_SHRINCS => {
                let kp = self.shrincs()?;
                let sig =
                    shrincs::sign(msg, mux::shrincs::CONTEXT, &kp.secret, shrincs_state, None)
                        .map_err(|e| format!("shrincs: signing failed: {e:?}"))?;
                Ok(sig.as_bytes().to_vec())
            }
            _ => unreachable!("a scheme without a signer"),
        }
    }
}

/// A script push of `data` (direct, PUSHDATA1 or PUSHDATA2).
fn push(data: &[u8]) -> Vec<u8> {
    match data.len() {
        n @ 0..=75 => [&[n as u8][..], data].concat(),
        n @ 76..=255 => [&[0x4c, n as u8][..], data].concat(),
        n => [&[0x4d][..], &(n as u16).to_le_bytes(), data].concat(),
    }
}

/// A small number as a script push (`OP_1`..`OP_16`, else a minimal push).
fn push_num(n: usize) -> Vec<u8> {
    match n {
        1..=16 => vec![0x50 + n as u8],
        n => push(
            &bitcoin::script::Builder::new()
                .push_int(n as i64)
                .into_bytes()[1..],
        ),
    }
}

/// Parse a CHECKSIGMUX public key in hex and check the flag is defined.
fn parse_key(hex: &str) -> Result<Vec<u8>, String> {
    let key = hex::decode(hex).map_err(|e| format!("key {hex:?} is not hex: {e}"))?;
    let scheme = key
        .first()
        .and_then(|f| mux::scheme(*f))
        .ok_or_else(|| format!("key {hex:?} does not start with a defined scheme flag"))?;
    if key.len() != 1 + scheme.key_len {
        return Err(format!(
            "a {} key is {} bytes after the flag, got {}",
            scheme.name,
            scheme.key_len,
            key.len() - 1
        ));
    }
    Ok(key)
}

/// One leaf's script from `pk(KEY)` or `multi_a(K,KEY,...)`:
/// `<KEY> OP_CHECKSIG`, or `<KEY1> OP_CHECKSIG <KEY2> OP_CHECKSIGADD ...
/// <K> OP_NUMEQUAL`.
pub fn leaf_script(expr: &str) -> Result<Vec<u8>, String> {
    let bad = || format!("expected pk(KEY) or multi_a(K,KEY,...), got {expr:?}");
    let (func, rest) = expr.split_once('(').ok_or_else(bad)?;
    let args: Vec<&str> = rest
        .strip_suffix(')')
        .ok_or_else(bad)?
        .split(',')
        .map(str::trim)
        .collect();
    match (func, args.as_slice()) {
        ("pk", [key]) => Ok([push(&parse_key(key)?), vec![OP_CHECKSIG]].concat()),
        ("multi_a", [k, keys @ ..]) if !keys.is_empty() => {
            let k: usize = k.parse().map_err(|_| bad())?;
            if k == 0 || k > keys.len() {
                return Err(format!("multi_a: threshold {k} of {} keys", keys.len()));
            }
            let mut script = Vec::new();
            for (i, key) in keys.iter().enumerate() {
                script.extend(push(&parse_key(key)?));
                script.push(if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
            }
            script.extend(push_num(k));
            script.push(OP_NUMEQUAL);
            Ok(script)
        }
        _ => Err(bad()),
    }
}

/// The keys a leaf script checks, in order: every push that starts with a
/// defined flag and has its scheme's length.
fn script_keys(script: &[u8]) -> Vec<Vec<u8>> {
    ScriptBuf::from_bytes(script.to_vec())
        .instructions()
        .filter_map(|i| match i {
            Ok(bitcoin::script::Instruction::PushBytes(b)) => {
                let b = b.as_bytes();
                let s = b.first().and_then(|f| mux::scheme(*f))?;
                (b.len() == 1 + s.key_len).then(|| b.to_vec())
            }
            _ => None,
        })
        .collect()
}

/// A P2MR tree over `scripts`, all leaf version `0xc2`, paired left to
/// right level by level (an odd node is carried up). Returns the Merkle
/// root and each leaf's control block: `0xc2 | 1`, then its path.
fn p2mr_tree(scripts: &[Vec<u8>]) -> ([u8; 32], Vec<Vec<u8>>) {
    let mut paths: Vec<Vec<[u8; 32]>> = vec![Vec::new(); scripts.len()];
    // Each node: its hash and the leaves under it.
    let mut level: Vec<(TapNodeHash, Vec<usize>)> = scripts
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let h = compute_tapleaf_hash(LEAF_VERSION_CHECKSIGMUX, s);
            (TapNodeHash::from_byte_array(h), vec![i])
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::new();
        let mut nodes = level.into_iter();
        while let Some((a, la)) = nodes.next() {
            match nodes.next() {
                Some((b, lb)) => {
                    for &i in &la {
                        paths[i].push(b.to_byte_array());
                    }
                    for &i in &lb {
                        paths[i].push(a.to_byte_array());
                    }
                    let mut leaves = la;
                    leaves.extend(lb);
                    next.push((TapNodeHash::from_node_hashes(a, b), leaves));
                }
                None => next.push((a, la)),
            }
        }
        level = next;
    }
    let root = level[0].0.to_byte_array();
    let controls = paths
        .into_iter()
        .map(|p| {
            let mut c = vec![LEAF_VERSION_CHECKSIGMUX | 1];
            for h in p {
                c.extend(h);
            }
            c
        })
        .collect();
    (root, controls)
}

/// `mux key`: the CHECKSIGMUX key for each secret.
pub fn key(secrets: &[String]) -> Result<Value, String> {
    let keys: Result<Vec<Value>, String> = secrets
        .iter()
        .map(|s| {
            let secret = Secret::parse(s)?;
            Ok(json!({
                "scheme": secret.name(),
                "flag": format!("{:#04x}", secret.flag),
                "key": hex::encode(secret.mux_key()),
            }))
        })
        .collect();
    Ok(Value::Array(keys?))
}

/// `mux tree`: a P2MR output with one `0xc2` leaf per expression.
pub fn tree(leaves: &[String]) -> Result<Value, String> {
    if leaves.is_empty() {
        return Err("give at least one leaf".to_string());
    }
    let scripts: Vec<Vec<u8>> = leaves
        .iter()
        .map(|l| leaf_script(l))
        .collect::<Result<_, _>>()?;
    let (root, controls) = p2mr_tree(&scripts);
    let program = WitnessProgram::new(bitcoin::WitnessVersion::V2, &root)
        .map_err(|e| format!("witness program: {e}"))?;
    let address = Address::from_witness_program(program, KnownHrp::Regtest);
    Ok(json!({
        "address": address.to_string(),
        "scriptPubKey": hex::encode(address.script_pubkey().as_bytes()),
        "merkleRoot": hex::encode(root),
        "leaves": leaves.iter().zip(&scripts).zip(&controls).map(|((expr, script), control)| json!({
            "leaf": expr,
            "leafVersion": LEAF_VERSION_CHECKSIGMUX,
            "script": hex::encode(script),
            "control": hex::encode(control),
        })).collect::<Vec<_>>(),
    }))
}

/// The arguments of `mux sign`.
pub struct SignArgs<'a> {
    pub tx: &'a str,
    pub input: usize,
    /// Every input's spent output, `SCRIPTPUBKEY_HEX:SATS`, in input order.
    pub prevouts: &'a [String],
    pub script: &'a str,
    pub control: &'a str,
    pub secrets: &'a [String],
    pub hash_type: u8,
    pub shrincs_state: Option<u64>,
}

/// `mux sign`: sign `input`'s leaf spend. Each key in the leaf gets a
/// signature from the secret whose key it is, or an empty one. The
/// witness is the signatures in reverse key order (the first key's check
/// pops first), the script and the control block.
pub fn sign(args: &SignArgs) -> Result<Value, String> {
    let mut tx: Transaction =
        deserialize(&hex::decode(args.tx).map_err(|e| format!("tx is not hex: {e}"))?)
            .map_err(|e| format!("tx does not decode: {e}"))?;
    let prevs: Vec<TxOut> = args
        .prevouts
        .iter()
        .map(|p| {
            let (spk, sats) = p
                .rsplit_once(':')
                .ok_or_else(|| format!("expected SCRIPTPUBKEY_HEX:SATS, got {p:?}"))?;
            Ok(TxOut {
                script_pubkey: ScriptBuf::from_bytes(
                    hex::decode(spk).map_err(|e| format!("prevout script is not hex: {e}"))?,
                ),
                value: bitcoin::Amount::from_sat(
                    sats.parse().map_err(|_| format!("bad amount {sats:?}"))?,
                ),
            })
        })
        .collect::<Result<_, String>>()?;
    if prevs.len() != tx.input.len() {
        return Err(format!(
            "{} inputs but {} prevouts: give every input's spent output",
            tx.input.len(),
            prevs.len()
        ));
    }
    if args.input >= tx.input.len() {
        return Err(format!("no input {}", args.input));
    }
    if !mux::is_valid_hash_type(args.hash_type) {
        return Err(format!(
            "hash type {:#04x} is not valid under CHECKSIGMUX",
            args.hash_type
        ));
    }
    let script = hex::decode(args.script).map_err(|e| format!("script is not hex: {e}"))?;
    let control = hex::decode(args.control).map_err(|e| format!("control is not hex: {e}"))?;
    let secrets: Vec<Secret> = args
        .secrets
        .iter()
        .map(|s| Secret::parse(s))
        .collect::<Result<_, _>>()?;

    let keys = script_keys(&script);
    if keys.is_empty() {
        return Err("the script checks no CHECKSIGMUX key".to_string());
    }
    let mut sigs: Vec<Vec<u8>> = Vec::new();
    let mut signed = 0;
    {
        let checker = TxSignatureChecker::new(&tx, args.input, prevs[args.input].value, &prevs);
        let mut exec = ExecData::new();
        exec.tapleaf_hash_init = true;
        exec.tapleaf_hash = compute_tapleaf_hash(LEAF_VERSION_CHECKSIGMUX, &script);
        exec.codeseparator_pos_init = true;
        exec.annex_init = true;
        for key in &keys {
            let sig = match secrets.iter().find(|s| s.mux_key() == *key) {
                Some(secret) => {
                    let msg = checker
                        .mux_signature_message(args.hash_type, key[0], &exec)
                        .ok_or("no signature message (SIGHASH_SINGLE without its output?)")?;
                    signed += 1;
                    let mut sig = secret.sign(&msg, args.shrincs_state)?;
                    sig.push(args.hash_type);
                    sig
                }
                None => Vec::new(),
            };
            sigs.push(sig);
        }
    }
    if signed == 0 {
        return Err("no secret given matches a key in the script".to_string());
    }
    let mut witness: Vec<Vec<u8>> = sigs.into_iter().rev().collect();
    witness.push(script);
    witness.push(control);
    tx.input[args.input].witness = Witness::from_slice(&witness);
    Ok(json!({
        "hex": serialize_hex(&tx),
        "signed": signed,
        "keys": keys.len(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_one_leaf_tree_is_its_leaf_hash_with_an_empty_path() {
        let script = leaf_script(&format!("pk(02{})", "11".repeat(32))).unwrap();
        let (root, controls) = p2mr_tree(std::slice::from_ref(&script));
        assert_eq!(root, compute_tapleaf_hash(0xc2, &script));
        assert_eq!(controls, vec![vec![0xc3]]);
    }

    #[test]
    fn every_control_block_leads_to_the_root() {
        for n in 1..=7 {
            let scripts: Vec<Vec<u8>> = (0..n)
                .map(|i| leaf_script(&format!("pk(02{:064x})", i + 1)).unwrap())
                .collect();
            let (root, controls) = p2mr_tree(&scripts);
            for (script, control) in scripts.iter().zip(&controls) {
                let leaf = compute_tapleaf_hash(0xc2, script);
                assert_eq!(
                    consensus::witness::p2mr_merkle_root(control, &leaf),
                    root,
                    "{n}"
                );
            }
        }
    }

    #[test]
    fn multi_a_is_checksig_then_checksigadd_then_numequal() {
        let k = |b: u8| format!("02{}", hex::encode([b; 32]));
        let script = leaf_script(&format!("multi_a(2,{},{},{})", k(1), k(2), k(3))).unwrap();
        let mut want = Vec::new();
        for (i, b) in [1u8, 2, 3].into_iter().enumerate() {
            want.push(33);
            want.push(0x02);
            want.extend([b; 32]);
            want.push(if i == 0 { 0xac } else { 0xba });
        }
        want.extend([0x52, 0x9c]);
        assert_eq!(script, want);
        assert_eq!(script_keys(&script).len(), 3);
        assert!(leaf_script(&format!("multi_a(4,{},{})", k(1), k(2))).is_err());
        assert!(leaf_script(&format!("pk(f0{})", "11".repeat(32))).is_err());
        assert!(leaf_script(&format!("pk(02{})", "11".repeat(31))).is_err());
    }

    #[test]
    fn secrets_have_their_schemes_lengths() {
        assert!(Secret::parse(&format!("bip340:{}", "11".repeat(32))).is_ok());
        assert!(Secret::parse(&format!("bip340:{}", "11".repeat(31))).is_err());
        assert!(Secret::parse(&format!("ed25519:{}", "11".repeat(32))).is_err());
        assert!(Secret::parse(&format!("p521:00{}", "11".repeat(65))).is_ok());
        // Not below the group order.
        assert!(Secret::parse(&format!("p521:{}", "ff".repeat(66))).is_err());
    }
}
