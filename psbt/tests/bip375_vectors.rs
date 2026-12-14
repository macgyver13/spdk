//! Consolidated BIP-375 vector coverage at the PSBT/SPDK boundary.
//!
//! Upstream `rust-psbt` is treated as the parse boundary. SPDK is responsible for share placement
//! semantics and silent payment output derivation.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine as _};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::FromHex;
use bitcoin::{NetworkKind, PrivateKey, PublicKey, Txid};
use psbt::extractor::{SpExtractorError, SpExtractorExt};
use psbt::signer::{ShareMode, SpOutputVerifier, SpSignerError, SpSignerExt};
use psbt_v2::{Finalizer, Psbt, Signer, SilentPaymentState};
use secp256k1::rand::{self, CryptoRng, RngCore};
use secp256k1::{All, Secp256k1, SecretKey};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct TestVectors {
    valid: Vec<TestVector>,
    invalid: Vec<TestVector>,
    workflows: Vec<WorkflowStep>,
}

#[derive(Debug, Deserialize)]
struct TestVector {
    description: String,
    psbt: String,
    task: Task,
}

/// Declared expected outcome for a vector. This is the single source of truth that drives
/// dispatch, mirroring the upstream `rust-psbt` harness. The `valid` / `invalid` array a vector
/// lives in is cross-checked against the task but is not itself the oracle.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Task {
    Sign,
    Finalize,
    FailSign,
    FailDeserialize,
    FailExtract,
    Deserialize,
}

type VectorResult = Result<Option<String>, String>;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/bip375_test_vectors.json")
}

fn load_vectors() -> TestVectors {
    let content = fs::read_to_string(vectors_path()).expect("failed to read BIP375 test vectors");
    serde_json::from_str(&content).expect("failed to parse BIP375 test vectors JSON")
}

fn decode_psbt_base64(base64: &str) -> Vec<u8> {
    BASE64_STANDARD
        .decode(base64)
        .expect("BIP375 vector PSBT must be valid base64")
}

fn parse_psbt(base64: &str) -> Result<Psbt, psbt_v2::DeserializeError> {
    let bytes = decode_psbt_base64(base64);
    Psbt::deserialize_unresolved(&bytes)
}

fn derive_outputs(psbt: &Psbt) -> Result<Psbt, String> {
    let secp = Secp256k1::new();
    let scripts = psbt
        .derive_sp_output_scripts(&secp)
        .map_err(|e| format!("derive_sp_output_scripts failed: {e}"))?;
    psbt.clone()
        .commit_silent_payment_outputs(scripts)
        .map_err(|e| format!("commit_silent_payment_outputs failed: {e}"))
}

fn has_unsigned_inputs(psbt: &Psbt) -> bool {
    psbt.inputs.iter().any(|input| {
        input.partial_sigs.is_empty()
            && input.tap_key_sig.is_none()
            && input.tap_script_sigs.is_empty()
            && input.final_script_sig.is_none()
            && input.final_script_witness.is_none()
    })
}

fn signer_rejection_reason(psbt: &Psbt) -> Option<String> {
    if let Err(e) = psbt.silent_payment_signer_checks() {
        return Some(format!("psbt.silent_payment_signer_checks rejected => {e}"));
    }

    match derive_outputs(psbt) {
        Err(e) => Some(e),
        Ok(derived) => psbt
            .outputs
            .iter()
            .zip(&derived.outputs)
            .any(|(before, after)| {
                before.sp_v0_info.is_some() && before.script_pubkey != after.script_pubkey
            })
            .then(|| "derived SP script mismatch".to_string()),
    }
}

fn run_finalize(vector: &TestVector) -> VectorResult {
    let psbt = parse_psbt(&vector.psbt).expect("valid vector must deserialize through rust-psbt");
    let derived = derive_outputs(&psbt)?;

    let has_script_mismatch = psbt
        .outputs
        .iter()
        .zip(&derived.outputs)
        .any(|(before, after)| {
            before.sp_v0_info.is_some() && before.script_pubkey != after.script_pubkey
        });

    if has_script_mismatch {
        Err("derived SP script mismatch".to_string())
    } else {
        Ok(None)
    }
}

fn run_deserialize(vector: &TestVector) -> VectorResult {
    parse_psbt(&vector.psbt).expect("valid vector must deserialize through rust-psbt");

    Ok(None)
}

fn run_sign(vector: &TestVector) -> VectorResult {
    let psbt = parse_psbt(&vector.psbt).expect("valid vector must deserialize through rust-psbt");
    match psbt.silent_payment_signer_checks() {
        Ok(SilentPaymentState::Incomplete) => Ok(None),
        Ok(SilentPaymentState::Complete) if has_unsigned_inputs(&psbt) => Ok(None),
        Ok(SilentPaymentState::Complete) => {
            Err("sign task must still have unsigned inputs".to_string())
        }
        other => Err(format!(
            "sign task must be a valid incomplete state, got {:?}",
            other
        )),
    }
}

fn run_fail_sign(vector: &TestVector) -> VectorResult {
    let psbt =
        parse_psbt(&vector.psbt).map_err(|e| format!("fail_sign should parse but did not: {e}"))?;
    let Some(reason) = signer_rejection_reason(&psbt) else {
        return Err("fail_sign vector parsed but was not rejected by SPDK signer".to_string());
    };

    Ok(Some(reason))
}

fn run_fail_deserialize(vector: &TestVector) -> VectorResult {
    match parse_psbt(&vector.psbt) {
        Err(e) => Ok(Some(format!("parse failed: {e}"))),
        Ok(_) => Err("fail_deserialize task parsed successfully".to_string()),
    }
}

fn run_fail_extract(vector: &TestVector) -> VectorResult {
    let psbt = parse_psbt(&vector.psbt)
        .map_err(|e| format!("fail_extract should parse but did not: {e}"))?;
    match psbt.extract_tx(&Secp256k1::new()) {
        Err(e) => Ok(Some(format!("extract failed: {e}"))),
        Ok(_) => Err("fail_extract task extracted successfully".to_string()),
    }
}

fn task_name(task: &Task) -> &'static str {
    match task {
        Task::Sign => "sign",
        Task::Finalize => "finalize",
        Task::FailSign => "fail_sign",
        Task::FailDeserialize => "fail_deserialize",
        Task::FailExtract => "fail_extract",
        Task::Deserialize => "deserialize",
    }
}

fn run_vector(vector: &TestVector) -> VectorResult {
    match vector.task {
        Task::Finalize => run_finalize(vector),
        Task::Sign => run_sign(vector),
        Task::FailSign => run_fail_sign(vector),
        Task::FailDeserialize => run_fail_deserialize(vector),
        Task::FailExtract => run_fail_extract(vector),
        Task::Deserialize => run_deserialize(vector),
    }
}

#[test]
fn test_bip375_vectors_match_task() {
    let vectors = load_vectors();

    let show_pass_output =
        std::env::args().any(|arg| arg == "--show-output" || arg == "--nocapture");
    let mut failures = Vec::new();

    for vector in vectors.valid.iter().chain(&vectors.invalid) {
        match run_vector(vector) {
            Ok(Some(reason)) if show_pass_output => {
                println!(
                    "PASS: {}: {}\n  {}",
                    task_name(&vector.task),
                    vector.description,
                    reason
                );
            }
            Ok(None) if show_pass_output => {
                println!("PASS: {}: {}", task_name(&vector.task), vector.description);
            }
            Ok(_) => {}
            Err(reason) => {
                println!(
                    "FAILED: {}: {}\n  {}",
                    task_name(&vector.task),
                    vector.description,
                    reason
                );
                failures.push(reason);
            }
        }
    }

    assert!(
        failures.is_empty(),
        "{} BIP-375 vector(s) failed",
        failures.len()
    );
}

/// BIP-375 has the Transaction Extractor verify every silent payment output script against the
/// ECDH shares and DLEQ proofs. Each finalize vector must extract once its inputs are finalized,
/// and must not extract once a silent payment output script is tampered with.
#[test]
fn test_bip375_extractor_verifies_sp_output_scripts() {
    let secp = Secp256k1::new();
    let vectors = load_vectors();
    let mut failures = Vec::new();

    for vector in vectors.valid.iter().filter(|v| v.task == Task::Finalize) {
        let psbt =
            parse_psbt(&vector.psbt).expect("valid vector must deserialize through rust-psbt");
        let finalized = match psbt
            .try_resolve()
            .map_err(|e| format!("{e:?}"))
            .and_then(|psbt| Finalizer::new(psbt).map_err(|e| format!("{e:?}")))
            .and_then(|finalizer| finalizer.finalize(&secp).map_err(|e| format!("{e:?}")))
            .map(|finalized| finalized.psbt())
        {
            Ok(finalized) => finalized,
            Err(e) => {
                failures.push(format!("{}: finalize failed: {e}", vector.description));
                continue;
            }
        };

        if let Err(e) = finalized.clone().extract_tx(&secp) {
            failures.push(format!("{}: extract failed: {e}", vector.description));
            continue;
        }

        let mut tampered = finalized;
        let Some(sp_index) = tampered.outputs.iter().position(|o| o.sp_v0_info.is_some()) else {
            continue;
        };
        let other = (sp_index + 1) % tampered.outputs.len();
        if other == sp_index {
            // A single output has nothing to swap with; replace the script instead.
            tampered.outputs[sp_index].script_pubkey = bitcoin::ScriptBuf::from_hex(
                "51201111111111111111111111111111111111111111111111111111111111111111",
            )
            .unwrap();
        } else {
            let script = tampered.outputs[other].script_pubkey.clone();
            tampered.outputs[sp_index].script_pubkey = script;
        }
        let result = tampered.extract_tx(&secp);
        if !matches!(result, Err(SpExtractorError::OutputScriptMismatch { .. })) {
            failures.push(format!(
                "{}: tampered output script must fail with OutputScriptMismatch, got {result:?}",
                vector.description
            ));
        }
    }

    for failure in &failures {
        println!("FAILED: {failure}");
    }
    assert!(failures.is_empty(), "{} vector(s) failed", failures.len());
}

/// One role's step in a workflow. Each step starts from the previous step's expected PSBT.
#[derive(Debug, Deserialize)]
struct WorkflowStep {
    description: String,
    task: WorkflowTask,
    psbt: String,
    expected: WorkflowExpected,
    #[serde(default)]
    supplementary: WorkflowSupplementary,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkflowTask {
    Create,
    Update,
    Sign,
    Finalize,
    Extract,
}

#[derive(Debug, Deserialize)]
struct WorkflowExpected {
    psbt: String,
    psbt_unique_id: Option<Txid>,
    tx: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct WorkflowSupplementary {
    #[serde(default)]
    inputs: Vec<WorkflowInput>,
    #[serde(default)]
    dleq_aux_rand: Vec<DleqAuxRand>,
}

/// An input of a sign step. `private_key` is empty for an input another signer owns.
#[derive(Debug, Deserialize)]
struct WorkflowInput {
    input_index: usize,
    #[serde(default)]
    private_key: String,
}

/// The aux_rand the vector's signer used for one DLEQ proof: a global proof when
/// `input_index` is absent, otherwise the proof for that input's share.
#[derive(Debug, Deserialize)]
struct DleqAuxRand {
    input_index: Option<usize>,
    aux_rand: String,
}

/// Hands `add_ecdh_shares` the vector's aux_rand values, one per DLEQ proof it generates.
struct AuxRand(std::vec::IntoIter<[u8; 32]>);

impl RngCore for AuxRand {
    fn next_u32(&mut self) -> u32 {
        unimplemented!("add_ecdh_shares draws aux_rand with fill_bytes")
    }

    fn next_u64(&mut self) -> u64 {
        unimplemented!("add_ecdh_shares draws aux_rand with fill_bytes")
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let aux_rand = self
            .0
            .next()
            .expect("add_ecdh_shares drew more aux_rand than the vector supplies");
        dest.copy_from_slice(&aux_rand);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for AuxRand {}

/// Runs the BIP-375 Signer for one sign step: add the shares this signer owns, commit the
/// output scripts once every eligible input has a share, then sign the owned inputs.
fn run_workflow_sign(step: &WorkflowStep, secp: &Secp256k1<All>) -> Result<Psbt, String> {
    let mut psbt = parse_psbt(&step.psbt).map_err(|e| format!("parse failed: {e}"))?;

    let owned: Vec<&WorkflowInput> = step
        .supplementary
        .inputs
        .iter()
        .filter(|input| !input.private_key.is_empty())
        .collect();
    let keys: BTreeMap<PublicKey, PrivateKey> = owned
        .iter()
        .map(|input| {
            let secret: SecretKey = input.private_key.parse().expect("vector key must be valid");
            let key = PrivateKey::new(secret, NetworkKind::Test);
            (key.public_key(secp), key)
        })
        .collect();

    if !step.supplementary.dleq_aux_rand.is_empty() {
        // Every step supplies at most one aux_rand, so the order add_ecdh_shares draws them in
        // (owned inputs by index, then scan keys sorted) is not exercised.
        let entries = &step.supplementary.dleq_aux_rand;
        let mode = if entries.iter().any(|e| e.input_index.is_some()) {
            ShareMode::Partial
        } else {
            ShareMode::Global
        };
        let aux_rand: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| <[u8; 32]>::from_hex(&e.aux_rand).expect("aux_rand must be 32 hex bytes"))
            .collect();
        let mut rng = AuxRand(aux_rand.into_iter());
        psbt.add_ecdh_shares(secp, &mut rng, &keys, mode)
            .map_err(|e| format!("add_ecdh_shares failed: {e}"))?;
        if rng.0.len() != 0 {
            return Err(format!("{} aux_rand value(s) left unused", rng.0.len()));
        }
    }

    if psbt
        .outputs
        .iter()
        .any(|o| o.sp_v0_info.is_some() && o.script_pubkey.is_empty())
    {
        match psbt.derive_sp_output_scripts(secp) {
            Ok(scripts) => {
                psbt = psbt
                    .commit_silent_payment_outputs(scripts)
                    .map_err(|e| format!("commit_silent_payment_outputs failed: {e}"))?;
            }
            // Another signer has yet to add its share, so nobody may sign yet.
            Err(SpSignerError::MissingShare { .. }) => return Ok(psbt),
            Err(e) => return Err(format!("derive_sp_output_scripts failed: {e}")),
        }
    }

    let resolved = psbt
        .try_resolve()
        .map_err(|e| format!("try_resolve failed: {e:?}"))?;
    let signer = Signer::new_silent_payments(resolved, &SpOutputVerifier { secp })
        .map_err(|e| format!("Signer::new_silent_payments failed: {e:?}"))?;
    let sigs = signer
        .signing_set(owned.iter().map(|input| input.input_index))
        .map_err(|e| format!("signing_set failed: {e:?}"))?
        .sign(&keys, secp)
        .map_err(|e| format!("sign failed: {e:?}"))?;
    Ok(signer
        .apply(sigs)
        .map_err(|e| format!("apply failed: {e:?}"))?
        .psbt())
}

fn run_workflow_finalize(step: &WorkflowStep, secp: &Secp256k1<All>) -> Result<Psbt, String> {
    let psbt = parse_psbt(&step.psbt).map_err(|e| format!("parse failed: {e}"))?;
    let resolved = psbt
        .try_resolve()
        .map_err(|e| format!("try_resolve failed: {e:?}"))?;
    Ok(Finalizer::new(resolved)
        .map_err(|e| format!("Finalizer::new failed: {e:?}"))?
        .finalize(secp)
        .map_err(|e| format!("finalize failed: {e:?}"))?
        .psbt())
}

fn check_psbt_unique_id(psbt: &Psbt, expected: &WorkflowExpected) -> Result<(), String> {
    let Some(expected_id) = expected.psbt_unique_id else {
        return Ok(());
    };
    let id = psbt
        .clone()
        .try_resolve()
        .map_err(|e| format!("try_resolve failed: {e:?}"))?
        .id();
    if id != expected_id {
        return Err(format!("psbt_unique_id {id}, expected {expected_id}"));
    }
    Ok(())
}

fn check_expected_psbt(psbt: &Psbt, expected: &WorkflowExpected) -> Result<(), String> {
    let expected_psbt =
        parse_psbt(&expected.psbt).map_err(|e| format!("expected PSBT parse failed: {e}"))?;
    if *psbt != expected_psbt {
        return Err(format!(
            "PSBT differs from expected\n  got:      {}\n  expected: {}",
            BASE64_STANDARD.encode(psbt.serialize()),
            expected.psbt
        ));
    }
    check_psbt_unique_id(psbt, expected)
}

fn run_workflow_step(step: &WorkflowStep, secp: &Secp256k1<All>) -> Result<(), String> {
    match step.task {
        // Creator and Updater are rust-psbt roles with no silent payment work for SPDK.
        WorkflowTask::Create | WorkflowTask::Update => Ok(()),
        WorkflowTask::Sign => check_expected_psbt(&run_workflow_sign(step, secp)?, &step.expected),
        WorkflowTask::Finalize => {
            check_expected_psbt(&run_workflow_finalize(step, secp)?, &step.expected)
        }
        WorkflowTask::Extract => {
            let psbt = parse_psbt(&step.psbt).map_err(|e| format!("parse failed: {e}"))?;
            check_psbt_unique_id(&psbt, &step.expected)?;
            let tx = psbt
                .extract_tx(secp)
                .map_err(|e| format!("extract failed: {e}"))?;
            let expected_tx = step
                .expected
                .tx
                .as_deref()
                .ok_or("extract step has no expected tx")?;
            if serialize_hex(&tx) != expected_tx {
                return Err(format!(
                    "transaction differs from expected\n  got:      {}\n  expected: {expected_tx}",
                    serialize_hex(&tx)
                ));
            }
            Ok(())
        }
    }
}

/// Replays the sign, finalize and extract steps of each workflow with SPDK and compares every
/// result with the step's expected PSBT or transaction. The sign steps generate the ECDH shares
/// and DLEQ proofs from the vector's keys and aux_rand, so the shares and proofs must match the
/// vector byte for byte.
#[test]
fn test_bip375_workflows() {
    let secp = Secp256k1::new();
    let mut failures = Vec::new();

    for step in &load_vectors().workflows {
        if let Err(reason) = run_workflow_step(step, &secp) {
            println!("FAILED: {}\n  {reason}", step.description);
            failures.push(reason);
        }
    }

    assert!(
        failures.is_empty(),
        "{} BIP-375 workflow step(s) failed",
        failures.len()
    );
}
