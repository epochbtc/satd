//! Witness program verification: VerifyWitnessProgram, ExecuteWitnessScript,
//! and taproot commitment verification.

use sha2::{Digest, Sha256};

use crate::checker::{ExecData, SigVersion, SignatureChecker};
use crate::error::ScriptError;
use crate::eval::eval_script;
use crate::flags;
use crate::stack::{self, StackItem};

const WITNESS_V0_KEYHASH_SIZE: usize = 20;
const WITNESS_V0_SCRIPTHASH_SIZE: usize = 32;
const WITNESS_V1_TAPROOT_SIZE: usize = 32;
const WITNESS_V2_P2MR_SIZE: usize = 32;
/// A P2MR control block: the control byte, then the Merkle path (BIP 360).
const P2MR_CONTROL_BASE_SIZE: usize = 1;
const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;
const MAX_STACK_SIZE: usize = 1000;
const TAPROOT_LEAF_MASK: u8 = 0xfe;
const TAPROOT_LEAF_TAPSCRIPT: u8 = 0xc0;
const TAPROOT_CONTROL_BASE_SIZE: usize = 33;
const TAPROOT_CONTROL_NODE_SIZE: usize = 32;
const TAPROOT_CONTROL_MAX_NODE_COUNT: usize = 128;
const TAPROOT_CONTROL_MAX_SIZE: usize =
    TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_MAX_NODE_COUNT;
const ANNEX_TAG: u8 = 0x50;
const VALIDATION_WEIGHT_OFFSET: i64 = 50;

/// Execute a witness script with implicit cleanstack enforcement.
/// The script rules a leaf version runs under: BIP 342 for 0xc0, and
/// CHECKSIGMUX for 0xc2 when [`flags::VERIFY_CHECKSIGMUX`] is set. `None`
/// for a leaf version with no rules (valid, discouraged under policy).
fn tapscript_sig_version(leaf_version: u8, script_flags: u32) -> Option<SigVersion> {
    if leaf_version == TAPROOT_LEAF_TAPSCRIPT {
        Some(SigVersion::Tapscript)
    } else if leaf_version == crate::mux::LEAF_VERSION_CHECKSIGMUX
        && flags::has_flag(script_flags, flags::VERIFY_CHECKSIGMUX)
    {
        Some(SigVersion::TapscriptMux)
    } else {
        None
    }
}

pub fn execute_witness_script(
    initial_stack: &[StackItem],
    exec_script: &[u8],
    script_flags: u32,
    sig_version: SigVersion,
    checker: &dyn SignatureChecker,
    exec_data: &mut ExecData,
) -> Result<(), ScriptError> {
    let mut stack: Vec<StackItem> = initial_stack.to_vec();

    if sig_version.is_tapscript() {
        // OP_SUCCESSx processing overrides everything
        if let Some(result) = scan_for_op_success(exec_script, script_flags) {
            return result;
        }
        // Tapscript enforces initial stack size limits
        if stack.len() > MAX_STACK_SIZE {
            return Err(ScriptError::StackSize);
        }
    }

    // Disallow stack item size > MAX_SCRIPT_ELEMENT_SIZE in witness stack
    // (CHECKSIGMUX's own limit in leaf 0xc2)
    let max_element_size = if sig_version == SigVersion::TapscriptMux {
        crate::mux::MAX_ELEMENT_SIZE
    } else {
        MAX_SCRIPT_ELEMENT_SIZE
    };
    for elem in &stack {
        if elem.len() > max_element_size {
            return Err(ScriptError::PushSize);
        }
    }

    // Run the script interpreter
    eval_script(
        &mut stack,
        exec_script,
        script_flags,
        checker,
        sig_version,
        exec_data,
    )?;

    // Scripts inside witness implicitly require cleanstack
    if stack.len() != 1 {
        return Err(ScriptError::CleanStack);
    }
    if !stack::cast_to_bool(&stack[0]) {
        return Err(ScriptError::EvalFalse);
    }

    Ok(())
}

/// Scan a tapscript for OP_SUCCESSx opcodes. If found, immediately succeed
/// (or fail if DISCOURAGE_OP_SUCCESS flag is set).
///
/// Matches Bitcoin Core's OP_SUCCESSx pre-scan in ExecuteWitnessScript
/// (src/script/interpreter.cpp): walks the script with GetOp semantics and
/// stops at the first OP_SUCCESSx. An opcode GetOp cannot read before that
/// (a push whose length field or data runs past the end of the script) is
/// SCRIPT_ERR_BAD_OPCODE, as in Core. Execution would fail on that push
/// too, so this decides only which error a failing script reports. `None`
/// when the whole script parses and has no OP_SUCCESSx.
fn scan_for_op_success(script: &[u8], script_flags: u32) -> Option<Result<(), ScriptError>> {
    let mut pc = 0;
    while pc < script.len() {
        let opcode = script[pc];
        pc += 1;

        // The push's data length, after its length field.
        let len_bytes = match opcode {
            0x4c => 1, // OP_PUSHDATA1
            0x4d => 2, // OP_PUSHDATA2
            0x4e => 4, // OP_PUSHDATA4
            _ => 0,
        };
        let data_len = if opcode <= 75 {
            opcode as usize
        } else if len_bytes > 0 {
            if script.len() - pc < len_bytes {
                return Some(Err(ScriptError::BadOpcode));
            }
            let n = script[pc..pc + len_bytes]
                .iter()
                .rev()
                .fold(0usize, |n, &b| (n << 8) | b as usize);
            pc += len_bytes;
            n
        } else {
            if is_op_success(opcode) {
                if flags::has_flag(script_flags, flags::VERIFY_DISCOURAGE_OP_SUCCESS) {
                    return Some(Err(ScriptError::DiscourageOpSuccess));
                }
                return Some(Ok(()));
            }
            0
        };
        if script.len() - pc < data_len {
            return Some(Err(ScriptError::BadOpcode));
        }
        pc += data_len;
    }
    None
}

/// Check if an opcode is an OP_SUCCESSx (BIP342).
///
/// Bitcoin Core's `IsOpSuccess` (src/script/script.cpp:364-370), ranges
/// copied as written there.
fn is_op_success(opcode: u8) -> bool {
    matches!(
        opcode,
        80 | 98 | 126..=129 | 131..=134 | 137..=138 | 141..=142 | 149..=153 | 187..=254
    )
}

/// Core's `CScript::IsPayToAnchor(version, program)`
/// (src/script/script.cpp:215-221): witness v1 with the 2-byte program 0x4e73.
fn is_pay_to_anchor(wit_version: u8, program: &[u8]) -> bool {
    wit_version == 1 && program == [0x4e, 0x73]
}

/// Verify a witness program (v0 P2WPKH, v0 P2WSH, v1 Taproot).
pub fn verify_witness_program(
    witness_stack: &[StackItem],
    wit_version: u8,
    program: &[u8],
    script_flags: u32,
    checker: &dyn SignatureChecker,
    is_p2sh: bool,
) -> Result<(), ScriptError> {
    let mut exec_data = ExecData::new();

    if wit_version == 0 {
        if program.len() == WITNESS_V0_SCRIPTHASH_SIZE {
            // P2WSH: 32-byte witness v0 program
            if witness_stack.is_empty() {
                return Err(ScriptError::WitnessProgramWitnessEmpty);
            }
            let script_bytes = &witness_stack[witness_stack.len() - 1];
            let stack = &witness_stack[..witness_stack.len() - 1];

            // SHA256(script) must match program
            let hash = Sha256::digest(script_bytes);
            if hash.as_slice() != program {
                return Err(ScriptError::WitnessProgramMismatch);
            }

            return execute_witness_script(
                stack,
                script_bytes,
                script_flags,
                SigVersion::WitnessV0,
                checker,
                &mut exec_data,
            );
        } else if program.len() == WITNESS_V0_KEYHASH_SIZE {
            // P2WPKH: 20-byte witness v0 program
            if witness_stack.len() != 2 {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            // Build implied P2PKH script: OP_DUP OP_HASH160 <20-byte-hash> OP_EQUALVERIFY OP_CHECKSIG
            let mut exec_script = Vec::with_capacity(25);
            exec_script.push(0x76); // OP_DUP
            exec_script.push(0xa9); // OP_HASH160
            exec_script.push(0x14); // Push 20 bytes
            exec_script.extend_from_slice(program);
            exec_script.push(0x88); // OP_EQUALVERIFY
            exec_script.push(0xac); // OP_CHECKSIG

            return execute_witness_script(
                witness_stack,
                &exec_script,
                script_flags,
                SigVersion::WitnessV0,
                checker,
                &mut exec_data,
            );
        } else {
            return Err(ScriptError::WitnessProgramWrongLength);
        }
    } else if wit_version == 1 && program.len() == WITNESS_V1_TAPROOT_SIZE && !is_p2sh {
        // Taproot: 32-byte witness v1 program
        if !flags::has_flag(script_flags, flags::VERIFY_TAPROOT) {
            return Ok(());
        }
        if witness_stack.is_empty() {
            return Err(ScriptError::WitnessProgramWitnessEmpty);
        }

        let mut stack: Vec<StackItem> = witness_stack.to_vec();

        // Check for annex (last element starts with 0x50)
        if stack.len() >= 2
            && !stack.last().unwrap().is_empty()
            && stack.last().unwrap()[0] == ANNEX_TAG
        {
            let annex = stack.pop().unwrap();
            // Hashed once here; every signature check of the input reuses it.
            exec_data.annex_hash = annex_hash(&annex);
            exec_data.annex_present = true;
        } else {
            exec_data.annex_present = false;
        }
        exec_data.annex_init = true;

        if stack.len() == 1 {
            // Key path spending
            let sig = &stack[0];
            match checker.check_schnorr_signature(sig, program, SigVersion::Taproot, &exec_data) {
                Ok(true) => return Ok(()),
                Ok(false) => return Err(ScriptError::SchnorrSig),
                Err(e) => return Err(e),
            }
        } else {
            // Script path spending
            let control = stack.pop().unwrap();
            let script = stack.pop().unwrap();

            exec_data.tapleaf_hash = check_taproot_commitment(&control, &script, program)?;
            exec_data.tapleaf_hash_init = true;
            let leaf_version = control[0] & TAPROOT_LEAF_MASK;

            if let Some(sig_version) = tapscript_sig_version(leaf_version, script_flags) {
                // Tapscript (leaf version 0xc0), or CHECKSIGMUX (0xc2)
                exec_data.validation_weight_left =
                    witness_serialized_size(witness_stack) as i64 + VALIDATION_WEIGHT_OFFSET;
                exec_data.validation_weight_left_init = true;
                return execute_witness_script(
                    &stack,
                    &script,
                    script_flags,
                    sig_version,
                    checker,
                    &mut exec_data,
                );
            }
            if flags::has_flag(
                script_flags,
                flags::VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION,
            ) {
                return Err(ScriptError::DiscourageUpgradableTaprootVersion);
            }
            return Ok(());
        }
    } else if wit_version == 2
        && program.len() == WITNESS_V2_P2MR_SIZE
        && !is_p2sh
        && flags::has_flag(script_flags, flags::VERIFY_P2MR)
    {
        // P2MR, BIP 360 (prototype, `-test=checksigmux`): taproot's script
        // path with no key path, no internal key and no tweak. Without the
        // flag a version 2 program falls through to the unknown-version
        // branch below, valid unchecked, as Core treats it.
        return verify_p2mr(
            witness_stack,
            program,
            script_flags,
            checker,
            &mut exec_data,
        );
    } else if !is_p2sh && is_pay_to_anchor(wit_version, program) {
        // Pay-to-anchor is spendable without being discouraged, as in Core
        // (src/script/interpreter.cpp:1990).
        return Ok(());
    } else {
        if flags::has_flag(
            script_flags,
            flags::VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM,
        ) {
            return Err(ScriptError::DiscourageUpgradableWitnessProgram);
        }
        // Other version/size/p2sh combinations return Ok for future softfork compatibility
        return Ok(());
    }
}

/// BIP 360's script validation for a P2MR output with the 32-byte Merkle
/// root `program` (draft v0.13.0, "Script Validation"), steps in its order.
fn verify_p2mr(
    witness_stack: &[StackItem],
    program: &[u8],
    script_flags: u32,
    checker: &dyn SignatureChecker,
    exec_data: &mut ExecData,
) -> Result<(), ScriptError> {
    // "Fail if the witness stack does not have two or more elements."
    if witness_stack.len() < 2 {
        return Err(ScriptError::P2mrWitnessTooSmall);
    }
    let mut stack: Vec<StackItem> = witness_stack.to_vec();
    let last_is_annex = stack.last().is_some_and(|e| e.first() == Some(&ANNEX_TAG));
    // "Fail if the witness stack has exactly two elements and the first
    // byte of the last element is 0x50."
    if last_is_annex && stack.len() == 2 {
        return Err(ScriptError::P2mrWitnessTooSmall);
    }
    // "If there are at least three witness elements, and the first byte of
    // the last element is 0x50, this last element is called annex a and is
    // removed from the witness stack."
    if last_is_annex {
        let annex = stack.pop().expect("three or more elements");
        exec_data.annex_hash = annex_hash(&annex);
        exec_data.annex_present = true;
    } else {
        exec_data.annex_present = false;
    }
    exec_data.annex_init = true;

    // Two or more elements are left: the script s and the control block c.
    let control = stack.pop().expect("two or more elements");
    let script = stack.pop().expect("two or more elements");
    // "c ... must have length 1 + 32 * m, for a value of m that is an
    // integer between 0 and 128, inclusive."
    if control.len() < P2MR_CONTROL_BASE_SIZE
        || control.len()
            > P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_MAX_NODE_COUNT
        || !(control.len() - P2MR_CONTROL_BASE_SIZE).is_multiple_of(TAPROOT_CONTROL_NODE_SIZE)
    {
        return Err(ScriptError::P2mrWrongControlSize);
    }
    // "the last bit of c[0] is unused and must be 1."
    if control[0] & 1 != 1 {
        return Err(ScriptError::P2mrControlParity);
    }
    let leaf_version = control[0] & TAPROOT_LEAF_MASK;
    let tapleaf_hash = compute_tapleaf_hash(leaf_version, &script);
    // "If q != r, fail."
    if p2mr_merkle_root(&control, &tapleaf_hash) != program {
        return Err(ScriptError::WitnessProgramMismatch);
    }
    exec_data.tapleaf_hash = tapleaf_hash;
    exec_data.tapleaf_hash_init = true;

    // "Execute the script, according to the script rules specified in
    // BIP 342 ... This implies that for the future leaf versions
    // (non-0xC0) the execution must succeed."
    // CHECKSIGMUX: "Future Tapscript-supporting output types (e.g.,
    // P2TRv2, P2MR) ... may enforce leaf version 0xc2"; here under the same
    // flag as for P2TR.
    if let Some(sig_version) = tapscript_sig_version(leaf_version, script_flags) {
        exec_data.validation_weight_left =
            witness_serialized_size(witness_stack) as i64 + VALIDATION_WEIGHT_OFFSET;
        exec_data.validation_weight_left_init = true;
        return execute_witness_script(
            &stack,
            &script,
            script_flags,
            sig_version,
            checker,
            exec_data,
        );
    }
    if flags::has_flag(
        script_flags,
        flags::VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION,
    ) {
        return Err(ScriptError::DiscourageUpgradableTaprootVersion);
    }
    Ok(())
}

/// BIP 360's Merkle root `r` for a P2MR control block (control byte, then
/// the path) and a tapleaf hash: BIP 341's path walk without the internal
/// key.
pub fn p2mr_merkle_root(control: &[u8], tapleaf_hash: &[u8; 32]) -> [u8; 32] {
    let mut k = *tapleaf_hash;
    for node in control[P2MR_CONTROL_BASE_SIZE..].chunks_exact(TAPROOT_CONTROL_NODE_SIZE) {
        let node: &[u8; 32] = node.try_into().expect("32-byte chunk");
        k = compute_tapbranch_hash(&k, node);
    }
    k
}

/// The script path commitment check of Core's `VerifyWitnessProgram`: the
/// control block's size, then that the leaf `script` (at the control
/// block's leaf version) and the control block's path commit to the
/// 32-byte witness `program`. Returns the tapleaf hash.
pub fn check_taproot_commitment(
    control: &[u8],
    script: &[u8],
    program: &[u8],
) -> Result<[u8; 32], ScriptError> {
    if control.len() < TAPROOT_CONTROL_BASE_SIZE
        || control.len() > TAPROOT_CONTROL_MAX_SIZE
        || !(control.len() - TAPROOT_CONTROL_BASE_SIZE).is_multiple_of(TAPROOT_CONTROL_NODE_SIZE)
    {
        return Err(ScriptError::TaprootWrongControlSize);
    }
    let tapleaf_hash = compute_tapleaf_hash(control[0] & TAPROOT_LEAF_MASK, script);
    if !verify_taproot_commitment(control, program, &tapleaf_hash) {
        return Err(ScriptError::WitnessProgramMismatch);
    }
    Ok(tapleaf_hash)
}

/// BIP 341's `sha_annex`: the annex with its compact-size length, as Core's
/// `(HashWriter{} << annex).GetSHA256()`.
pub fn annex_hash(annex: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bitcoin::consensus::encode::serialize(&bitcoin::VarInt(
        annex.len() as u64,
    )));
    hasher.update(annex);
    hasher.finalize().into()
}

/// Compute BIP341 tapleaf hash:SHA256(SHA256("TapLeaf") || SHA256("TapLeaf") || leaf_version || compact_size(script.len()) || script)
pub fn compute_tapleaf_hash(leaf_version: u8, script: &[u8]) -> [u8; 32] {
    use bitcoin::hashes::{Hash, HashEngine, sha256};
    let tag_hash = sha256::Hash::hash(b"TapLeaf");
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_byte_array());
    engine.input(tag_hash.as_byte_array());
    engine.input(&[leaf_version]);
    // Compact size encoding of script length
    let compact = bitcoin::consensus::encode::serialize(&bitcoin::VarInt(script.len() as u64));
    engine.input(&compact);
    engine.input(script);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Compute BIP341 tapbranch hash.
pub fn compute_tapbranch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    use bitcoin::hashes::{Hash, HashEngine, sha256};
    let tag_hash = sha256::Hash::hash(b"TapBranch");
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_byte_array());
    engine.input(tag_hash.as_byte_array());
    if a < b {
        engine.input(a);
        engine.input(b);
    } else {
        engine.input(b);
        engine.input(a);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Compute the taproot merkle root from a control block and tapleaf hash.
fn compute_taproot_merkle_root(control: &[u8], tapleaf_hash: &[u8; 32]) -> [u8; 32] {
    let path_len = (control.len() - TAPROOT_CONTROL_BASE_SIZE) / TAPROOT_CONTROL_NODE_SIZE;
    let mut k = *tapleaf_hash;
    for i in 0..path_len {
        let offset = TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * i;
        let mut node = [0u8; 32];
        node.copy_from_slice(&control[offset..offset + 32]);
        k = compute_tapbranch_hash(&k, &node);
    }
    k
}

/// Verify taproot commitment: output pubkey = internal_pubkey tweaked by merkle_root.
fn verify_taproot_commitment(control: &[u8], program: &[u8], tapleaf_hash: &[u8; 32]) -> bool {
    use bitcoin::secp256k1::{self, XOnlyPublicKey};

    let internal_key = match XOnlyPublicKey::from_slice(&control[1..33]) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let output_key = match XOnlyPublicKey::from_slice(program) {
        Ok(k) => k,
        Err(_) => return false,
    };

    let merkle_root = compute_taproot_merkle_root(control, tapleaf_hash);
    let parity_bit = control[0] & 1;

    // Compute tweaked key: internal_key + H("TapTweak" || internal_key || merkle_root) * G
    let tweak = compute_tap_tweak_hash(&internal_key.serialize(), &merkle_root);
    let secp = secp256k1::Secp256k1::verification_only();
    let tweak_scalar = match secp256k1::Scalar::from_be_bytes(tweak) {
        Ok(s) => s,
        Err(_) => return false,
    };

    let (tweaked, tweaked_parity) = match internal_key.add_tweak(&secp, &tweak_scalar) {
        Ok(pair) => pair,
        Err(_) => return false,
    };

    let expected_parity = if parity_bit == 1 {
        secp256k1::Parity::Odd
    } else {
        secp256k1::Parity::Even
    };

    tweaked == output_key && tweaked_parity == expected_parity
}

/// Compute TapTweak hash.
fn compute_tap_tweak_hash(internal_key: &[u8; 32], merkle_root: &[u8; 32]) -> [u8; 32] {
    use bitcoin::hashes::{Hash, HashEngine, sha256};
    let tag_hash = sha256::Hash::hash(b"TapTweak");
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_byte_array());
    engine.input(tag_hash.as_byte_array());
    engine.input(internal_key);
    engine.input(merkle_root);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Approximate serialized size of witness stack (for validation weight budget).
fn witness_serialized_size(stack: &[StackItem]) -> usize {
    let mut size = bitcoin::consensus::encode::VarInt(stack.len() as u64).size();
    for elem in stack {
        size += bitcoin::consensus::encode::VarInt(elem.len() as u64).size();
        size += elem.len();
    }
    size
}

#[cfg(test)]
#[path = "witness_opsuccess_tests.rs"]
mod opsuccess_tests;
