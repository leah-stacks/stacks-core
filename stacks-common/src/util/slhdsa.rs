// Copyright (C) 2025 Stacks Open Internet Foundation
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! SLH-DSA-SHA2-128s (FIPS 205) signature verification for the Clarity
//! `slh-dsa-sha2-128s-verify` builtin.
//!
//! This is a verify-only wrapper over the RustCrypto `slh-dsa` crate. Verification
//! is the only operation on the consensus path; the signing helpers in the tests
//! are test-only. The verify path must be deterministic: for a given
//! `(public_key, message, signature, context)` it returns the same answer on every
//! node and platform, and malformed inputs are rejected rather than panicking.
//!
//! LIBRARY: RustCrypto `slh-dsa`, the leaning reference from the vetting harness.
//! It is pure Rust and is cross-checked in CI against `fips205` and the
//! `oqs-native-slh-dsa` oracle over the NIST ACVP vectors, differential testing,
//! and malformed-input fuzzing. No SLH-DSA implementation is independently audited
//! yet; that harness is the assurance. See the SIP's "Library selection and
//! assurance" section.
//!
//! DESIGN DECISIONS (to be ratified in the SIP, not settled here):
//!   * Scheme is SLH-DSA-SHA2-128s (FIPS 205, category 1). Encoded sizes are fixed:
//!     public key 32 bytes, signature 7856 bytes.
//!   * Verification uses the FIPS 205 external interface with a caller-supplied
//!     `context` string of up to 255 bytes (SIP decision; still open for review).
//!   * Pure SLH-DSA (no pre-hash). The message bytes are verified directly.

use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
use thiserror::Error;

/// FIPS 205 SLH-DSA-SHA2-128s encoded public key length, in bytes.
pub const SLHDSA_SHA2_128S_PUBLIC_KEY_LEN: usize = 32;
/// FIPS 205 SLH-DSA-SHA2-128s encoded signature length, in bytes.
pub const SLHDSA_SHA2_128S_SIGNATURE_LEN: usize = 7856;
/// FIPS 205 maximum context-string length, in bytes.
pub const SLHDSA_MAX_CONTEXT_LEN: usize = 255;

#[derive(Debug, PartialEq, Eq, Clone, Error)]
pub enum SlhDsaError {
    #[error("Invalid public key length")]
    InvalidKey,
    #[error("Invalid signature length")]
    InvalidSignature,
    #[error("Signature verification failed")]
    VerificationFailed,
}

/// Verify an SLH-DSA-SHA2-128s signature of `message` under `public_key` and
/// `context`.
///
/// Returns `Ok(())` for a valid signature, and an error otherwise. Wrong-length
/// keys or signatures are rejected as `InvalidKey` / `InvalidSignature`; a
/// well-formed but incorrect signature is `VerificationFailed`. The Clarity type
/// system constrains `context` to at most 255 bytes before this is called. This
/// function does not panic on any input.
pub fn slhdsa_sha2_128s_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), SlhDsaError> {
    let vk =
        VerifyingKey::<Sha2_128s>::try_from(public_key).map_err(|_| SlhDsaError::InvalidKey)?;
    let sig =
        Signature::<Sha2_128s>::try_from(signature).map_err(|_| SlhDsaError::InvalidSignature)?;

    vk.try_verify_with_context(message, context, &sig)
        .map_err(|_| SlhDsaError::VerificationFailed)
}

/// Boolean convenience form used by the Clarity builtin dispatch: `true` iff the
/// signature verifies. Any malformed input or verification failure yields
/// `false`.
pub fn slhdsa_sha2_128s_verify_bool(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> bool {
    slhdsa_sha2_128s_verify(public_key, message, signature, context).is_ok()
}

#[cfg(test)]
mod tests {
    use slh_dsa::signature::Keypair;
    use slh_dsa::{Sha2_128s, SigningKey};

    use super::*;

    /// n (hash length) for SLH-DSA-SHA2-128s.
    const N: usize = 16;

    /// Deterministic signing key from fixed seeds (FIPS 205 keygen_internal), so
    /// the test vectors are reproducible across runs and platforms.
    fn test_key(seed_byte: u8) -> SigningKey<Sha2_128s> {
        SigningKey::<Sha2_128s>::slh_keygen_internal(
            &[seed_byte; N],
            &[seed_byte ^ 0x5a; N],
            &[seed_byte ^ 0xa5; N],
        )
    }

    fn pk_bytes(sk: &SigningKey<Sha2_128s>) -> Vec<u8> {
        sk.verifying_key().to_vec()
    }

    /// Deterministic signing: `opt_rand = None` uses the public seed as the
    /// randomizer, so the signature is reproducible.
    fn sign(sk: &SigningKey<Sha2_128s>, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        sk.try_sign_with_context(msg, ctx, None)
            .expect("signing failed")
            .to_vec()
    }

    #[test]
    fn encoded_sizes_match_crate() {
        let sk = test_key(1);
        assert_eq!(SLHDSA_SHA2_128S_PUBLIC_KEY_LEN, pk_bytes(&sk).len());
        assert_eq!(SLHDSA_SHA2_128S_SIGNATURE_LEN, sign(&sk, b"x", b"").len());
    }

    #[test]
    fn valid_signature_verifies_empty_and_nonempty_context() {
        let sk = test_key(1);
        let msg = [0xABu8; 32];
        for ctx in [b"".as_slice(), b"stacks".as_slice()] {
            let sig = sign(&sk, &msg, ctx);
            assert!(slhdsa_sha2_128s_verify_bool(&pk_bytes(&sk), &msg, &sig, ctx));
        }
    }

    #[test]
    fn wrong_context_is_rejected() {
        let sk = test_key(7);
        let msg = [0x33u8; 32];
        let sig = sign(&sk, &msg, b"ctx-a");
        assert!(slhdsa_sha2_128s_verify_bool(&pk_bytes(&sk), &msg, &sig, b"ctx-a"));
        assert!(!slhdsa_sha2_128s_verify_bool(&pk_bytes(&sk), &msg, &sig, b"ctx-b"));
        assert!(!slhdsa_sha2_128s_verify_bool(&pk_bytes(&sk), &msg, &sig, b""));
    }

    #[test]
    fn wrong_message_is_rejected() {
        let sk = test_key(2);
        let msg = [0x01u8; 32];
        let sig = sign(&sk, &msg, b"");
        let mut other = msg;
        other[0] ^= 0xFF;
        assert!(!slhdsa_sha2_128s_verify_bool(&pk_bytes(&sk), &other, &sig, b""));
    }

    #[test]
    fn flipped_signature_bit_is_rejected() {
        let sk = test_key(3);
        let msg = [0x07u8; 32];
        let mut sig = sign(&sk, &msg, b"");
        sig[0] ^= 0x01;
        assert!(!slhdsa_sha2_128s_verify_bool(&pk_bytes(&sk), &msg, &sig, b""));
    }

    #[test]
    fn wrong_length_key_or_sig_is_rejected_not_panicking() {
        let sk = test_key(4);
        let msg = [0x09u8; 32];
        let sig = sign(&sk, &msg, b"");
        let pk = pk_bytes(&sk);
        assert_eq!(
            slhdsa_sha2_128s_verify(&[], &msg, &sig, b""),
            Err(SlhDsaError::InvalidKey)
        );
        assert_eq!(
            slhdsa_sha2_128s_verify(
                &vec![0u8; SLHDSA_SHA2_128S_PUBLIC_KEY_LEN + 1],
                &msg,
                &sig,
                b""
            ),
            Err(SlhDsaError::InvalidKey)
        );
        assert_eq!(
            slhdsa_sha2_128s_verify(&pk, &msg, &[], b""),
            Err(SlhDsaError::InvalidSignature)
        );
        assert_eq!(
            slhdsa_sha2_128s_verify(
                &pk,
                &msg,
                &vec![0u8; SLHDSA_SHA2_128S_SIGNATURE_LEN - 1],
                b""
            ),
            Err(SlhDsaError::InvalidSignature)
        );
    }

    #[test]
    fn verification_is_deterministic() {
        let sk = test_key(5);
        let msg = [0x42u8; 32];
        let sig = sign(&sk, &msg, b"");
        let pk = pk_bytes(&sk);
        for _ in 0..8 {
            assert!(slhdsa_sha2_128s_verify_bool(&pk, &msg, &sig, b""));
        }
    }

    #[test]
    fn right_length_garbage_signature_is_rejected() {
        let sk = test_key(6);
        let msg = [0x11u8; 32];
        let pk = pk_bytes(&sk);
        let garbage_sig = vec![0xFFu8; SLHDSA_SHA2_128S_SIGNATURE_LEN];
        assert!(!slhdsa_sha2_128s_verify_bool(&pk, &msg, &garbage_sig, b""));
    }

    // NOTE: end-to-end NIST ACVP known-answer tests for the Clarity builtin live
    // in clarity/src/vm/tests/crypto.rs, and the full ACVP conformance +
    // cross-crate differential + malformed-input harness runs in CI (see the PR
    // description).
}
