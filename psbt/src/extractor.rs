//! BIP-375 Transaction Extractor.
//!
//! BIP-375: "For silent payment capable PSBTs, the transaction extractor should compute all
//! output scripts for silent payment codes and verify they are correct using the ECDH shares and
//! DLEQ proofs, otherwise fail."
//!
//! `psbt_v2::Extractor::new_silent_payments` takes that check from the caller as a
//! `SilentPaymentExtractorVerifier`, because it needs BIP-352 output derivation and BIP-374 proof
//! verification. This role supplies it.

use std::fmt;

use bitcoin::taproot::ControlBlock;
use bitcoin::{FeeRate, Transaction, XOnlyPublicKey};
use psbt_v2::{
    DetermineLockTimeError, ExtractError, Extractor, NewSilentPaymentExtractorError, Psbt,
    SilentPaymentExtractorVerifier,
};
use secp256k1::{Secp256k1, Signing, Verification};
use silentpayments::TransactionInputs;
use silentpayments::utils::receiving::get_pubkey_from_input;
use silentpayments::utils::{NUMS_H, OutPoint as SpOutPoint};

use super::signer::{SpSignerError, derive_sp_output_scripts_from_inputs};

/// Fee rate above which extraction fails, guarding against an absurd fee.
///
/// psbt-v2 dropped its default limit; this keeps its former value of 25,000 sat/vB.
pub const MAX_FEE_RATE: FeeRate = FeeRate::from_sat_per_vb_u32(25_000);

#[derive(Debug)]
pub enum SpExtractorError {
    /// The public key of a finalized input could not be recovered from its scriptSig and
    /// witness.
    InputPubkey {
        vin: usize,
        error: silentpayments::Error,
    },
    /// The silent payment output scripts could not be derived from the ECDH shares.
    Derive(SpSignerError),
    /// A silent payment output does not match the script derived from the ECDH shares.
    OutputScriptMismatch { index: usize },
    /// A finalized script-path witness claims the NUMS_H internal key, but its control block
    /// does not commit to the prevout.
    NumsControlBlockMismatch { vin: usize },
    /// The PSBT's lock time could not be resolved.
    LockTime(DetermineLockTimeError),
    /// rust-psbt refused to extract the transaction.
    Extractor(ExtractError),
    /// `psbt_v2::Extractor::new_silent_payments` failed in a way this crate does not name.
    NewExtractor(Box<NewSilentPaymentExtractorError<SpExtractorError>>),
}

impl fmt::Display for SpExtractorError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use SpExtractorError as E;
        match self {
            E::InputPubkey { vin, error } => {
                write!(f, "input {vin}: cannot recover its public key: {error}")
            }
            E::Derive(e) => write!(f, "cannot derive silent payment output scripts: {e}"),
            E::OutputScriptMismatch { index } => write!(
                f,
                "silent payment output {index} does not match the script derived from the ECDH shares"
            ),
            E::NumsControlBlockMismatch { vin } => write!(
                f,
                "input {vin}: NUMS control block does not commit to the prevout"
            ),
            E::LockTime(e) => write!(f, "cannot resolve the lock time: {e}"),
            E::Extractor(e) => write!(f, "cannot extract: {e}"),
            E::NewExtractor(e) => write!(f, "cannot extract: {e}"),
        }
    }
}

impl std::error::Error for SpExtractorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use SpExtractorError as E;
        match self {
            E::InputPubkey { error, .. } => Some(error),
            E::Derive(e) => Some(e),
            E::LockTime(e) => Some(e),
            E::Extractor(e) => Some(e),
            E::NewExtractor(e) => Some(e),
            E::OutputScriptMismatch { .. } | E::NumsControlBlockMismatch { .. } => None,
        }
    }
}

impl From<SpSignerError> for SpExtractorError {
    fn from(value: SpSignerError) -> Self {
        Self::Derive(value)
    }
}

pub trait SpExtractorExt {
    /// Derives every silent payment output script from the ECDH shares and DLEQ proofs and
    /// checks it against the PSBT, as BIP-375 requires of the Transaction Extractor.
    ///
    /// The Input Finalizer clears the fields the Signer reads input public keys from, so they
    /// are recovered from the final scriptSig and witness, as a BIP-352 receiver does.
    ///
    /// A receiver skips a script-path input whose control block has the NUMS_H internal key
    /// (BIP-352). The control block is only trusted once it proves its leaf against the
    /// prevout's output key; one that does not is an error.
    fn verify_sp_output_scripts<C>(&self, secp: &Secp256k1<C>) -> Result<(), SpExtractorError>
    where
        C: Signing + Verification;

    /// Verifies the silent payment output scripts, then extracts the transaction with
    /// `psbt_v2::Extractor`.
    fn extract_tx<C>(self, secp: &Secp256k1<C>) -> Result<Transaction, SpExtractorError>
    where
        C: Signing + Verification;
}

impl SpExtractorExt for Psbt {
    fn verify_sp_output_scripts<C>(&self, secp: &Secp256k1<C>) -> Result<(), SpExtractorError>
    where
        C: Signing + Verification,
    {
        if self
            .outputs
            .iter()
            .all(|output| output.sp_v0_info.is_none())
        {
            return Ok(());
        }

        let mut transaction_inputs = TransactionInputs::with_capacity(self.global.input_count.into());
        for (vin, (input, funding_utxo)) in self
            .inputs
            .iter()
            .zip(self.iter_funding_utxos())
            .enumerate()
        {
            let outpoint = SpOutPoint::from_txid_and_vout(
                &input.previous_txid.to_string(),
                input.spent_output_index.into(),
            )
            .map_err(SpSignerError::from)?;
            let spk = &funding_utxo.map_err(SpSignerError::from)?.script_pubkey;
            // `get_pubkey_from_input` trusts the redeem script in the final scriptSig. A P2SH
            // prevout that does not commit to it would let an eligible input pass as ineligible.
            input.silent_payment_input(vin).map_err(SpSignerError::from)?;
            let script_sig = input
                .final_script_sig
                .as_ref()
                .map(|script| script.as_bytes())
                .unwrap_or_default();
            let nums_control_block = input
                .final_script_witness
                .as_ref()
                .filter(|_| spk.is_p2tr())
                .and_then(|witness| {
                    Some((
                        witness.taproot_leaf_script()?,
                        witness.taproot_control_block()?,
                    ))
                })
                .filter(|(_, control_block)| control_block.get(1..33) == Some(&NUMS_H[..]));
            if let Some((leaf_script, control_block)) = nums_control_block {
                let committed = ControlBlock::decode(control_block)
                    .ok()
                    .zip(XOnlyPublicKey::from_slice(&spk.as_bytes()[2..]).ok())
                    .is_some_and(|(control_block, output_key)| {
                        control_block.verify_taproot_commitment(
                            secp,
                            output_key,
                            leaf_script.script,
                        )
                    });
                if !committed {
                    return Err(SpExtractorError::NumsControlBlockMismatch { vin });
                }
            }
            let witness = input
                .final_script_witness
                .as_ref()
                .map(|witness| witness.to_vec())
                .unwrap_or_default();
            let pubkey = get_pubkey_from_input(script_sig, &witness, spk.as_bytes())
                .map_err(|error| SpExtractorError::InputPubkey { vin, error })?;
            transaction_inputs.push(outpoint, spk.to_bytes(), pubkey);
        }

        for (index, script) in
            derive_sp_output_scripts_from_inputs(self, secp, &transaction_inputs)?
        {
            if self.outputs[index].script_pubkey != script {
                return Err(SpExtractorError::OutputScriptMismatch { index });
            }
        }
        Ok(())
    }

    fn extract_tx<C>(self, secp: &Secp256k1<C>) -> Result<Transaction, SpExtractorError>
    where
        C: Signing + Verification,
    {
        let verifier = SpExtractorVerifier { secp };
        Extractor::new_silent_payments(
            self.try_resolve().map_err(SpExtractorError::LockTime)?,
            &verifier,
        )
        .map_err(|e| match e {
            NewSilentPaymentExtractorError::Extract(e) => SpExtractorError::Extractor(e),
            NewSilentPaymentExtractorError::Verifier(e) => e,
            // `NewSilentPaymentExtractorError` is non-exhaustive.
            e => SpExtractorError::NewExtractor(Box::new(e)),
        })?
        .extract_tx_with_fee_limit(MAX_FEE_RATE, secp)
        .map_err(SpExtractorError::Extractor)
    }
}

/// [`SilentPaymentExtractorVerifier`] for [`psbt_v2::Extractor::new_silent_payments`].
///
/// Runs [`SpExtractorExt::verify_sp_output_scripts`].
struct SpExtractorVerifier<'a, C: Signing + Verification> {
    secp: &'a Secp256k1<C>,
}

impl<C: Signing + Verification> SilentPaymentExtractorVerifier for SpExtractorVerifier<'_, C> {
    type Error = SpExtractorError;

    fn verify(&self, psbt: &Psbt) -> Result<(), Self::Error> {
        psbt.verify_sp_output_scripts(self.secp)
    }
}
