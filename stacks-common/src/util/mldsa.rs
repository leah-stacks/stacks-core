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

//! ML-DSA-65 (FIPS 204) signature verification for the Clarity `ml-dsa-65-verify`
//! builtin.
//!
//! This is a verify-only wrapper over the RustCrypto `ml-dsa` crate. Verification
//! is the only operation on the consensus path; the signing helpers in the tests
//! are test-only. The verify path must be deterministic: for a given
//! `(public_key, message, signature, context)` it returns the same answer on every
//! node and platform, and malformed inputs are rejected rather than panicking.
//!
//! LIBRARY: RustCrypto `ml-dsa`, the leaning reference from the vetting harness.
//! It is pure Rust, covers ML-DSA-44/65/87, and is cross-checked by that harness
//! against `fips204` and `libcrux-ml-dsa` over the NIST ACVP vectors,
//! differential testing, and malformed-input fuzzing.
//!
//! ASSURANCE: the `ml-dsa` release pinned in `Cargo.toml` has not been
//! independently audited, and neither have the two crates it is cross-checked
//! against. (Other ML-DSA implementations have been; this statement is only
//! about the candidates assessed for this builtin.) The harness is evidence from
//! a finite set of vectors and fuzz inputs. It does not replace an audit. See
//! the SIP's "Library selection and assurance" section.
//!
//! DESIGN DECISIONS (to be ratified in the SIP, not settled here):
//!   * Scheme is ML-DSA-65 (FIPS 204, category 3). Encoded sizes are fixed:
//!     public key 1952 bytes, signature 3309 bytes.
//!   * Verification uses the FIPS 204 external interface with a caller-supplied
//!     `context` string of up to 255 bytes (SIP decision; still open for review).
//!     An empty context is the common case. Taking a context lets the builtin be
//!     validated against the NIST ACVP vectors (which carry non-empty contexts)
//!     and interoperate with any conformant signer.
//!   * Pure ML-DSA (no pre-hash). The message bytes are verified directly.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use thiserror::Error;

/// FIPS 204 ML-DSA-65 encoded public key length, in bytes.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// FIPS 204 ML-DSA-65 encoded signature length, in bytes.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// FIPS 204 maximum context-string length, in bytes.
pub const MLDSA_MAX_CONTEXT_LEN: usize = 255;

#[derive(Debug, PartialEq, Eq, Clone, Error)]
pub enum MlDsaError {
    #[error("Invalid public key length")]
    InvalidKey,
    #[error("Invalid signature length")]
    InvalidSignature,
    #[error("Signature verification failed")]
    VerificationFailed,
}

/// Verify an ML-DSA-65 signature of `message` under `public_key` and `context`.
///
/// Returns `Ok(())` for a valid signature, and an error otherwise. Wrong-length
/// keys or signatures are rejected as `InvalidKey` / `InvalidSignature`; a
/// well-formed but incorrect signature (or one that fails to decode) is
/// `VerificationFailed`. The Clarity type system constrains `context` to at most
/// 255 bytes before this is called. This function does not panic on any input.
pub fn mldsa65_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), MlDsaError> {
    let evk = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
        .map_err(|_| MlDsaError::InvalidKey)?;
    let esig = EncodedSignature::<MlDsa65>::try_from(signature)
        .map_err(|_| MlDsaError::InvalidSignature)?;

    let vk = VerifyingKey::<MlDsa65>::decode(&evk);
    let sig = Signature::<MlDsa65>::decode(&esig).ok_or(MlDsaError::VerificationFailed)?;

    if vk.verify_with_context(message, context, &sig) {
        Ok(())
    } else {
        Err(MlDsaError::VerificationFailed)
    }
}

/// Boolean convenience form used by the Clarity builtin dispatch: `true` iff the
/// signature verifies. Any malformed input or verification failure yields
/// `false`.
pub fn mldsa65_verify_bool(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> bool {
    mldsa65_verify(public_key, message, signature, context).is_ok()
}

/// Test-only ML-DSA-65 signing, for tests in this crate and in crates that
/// enable the `testing` feature. Signing is never on the consensus path, so it
/// is compiled out of production builds.
#[cfg(any(test, feature = "testing"))]
pub mod test_util {
    use ml_dsa::{Keypair, MlDsa65, SigningKey};

    /// An ML-DSA-65 signing key derived deterministically from a 32-byte seed
    /// (FIPS 204 `ML-DSA.KeyGen_internal`), so test inputs are reproducible
    /// across runs and platforms.
    pub struct MlDsa65TestKey(SigningKey<MlDsa65>);

    impl MlDsa65TestKey {
        pub fn from_seed(seed: &[u8; 32]) -> Self {
            Self(SigningKey::<MlDsa65>::from_seed(&ml_dsa::B32::from(*seed)))
        }

        /// The encoded verifying key (`MLDSA65_PUBLIC_KEY_LEN` bytes).
        pub fn public_key_bytes(&self) -> Vec<u8> {
            self.0.verifying_key().encode().to_vec()
        }

        /// Deterministic signature (`rnd` = 0) over `message` under `context`.
        /// Panics if `context` is longer than 255 bytes.
        pub fn sign(&self, message: &[u8], context: &[u8]) -> Vec<u8> {
            self.0
                .expanded_key()
                .sign_deterministic(message, context)
                .expect("ML-DSA-65 signing failed")
                .encode()
                .to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::MlDsa65TestKey;
    use super::*;

    /// Deterministic signing key from a fixed 32-byte seed, so the test vectors
    /// are reproducible across runs and platforms.
    fn test_key(seed_byte: u8) -> MlDsa65TestKey {
        MlDsa65TestKey::from_seed(&[seed_byte; 32])
    }

    fn pk_bytes(sk: &MlDsa65TestKey) -> Vec<u8> {
        sk.public_key_bytes()
    }

    fn sign(sk: &MlDsa65TestKey, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        sk.sign(msg, ctx)
    }

    #[test]
    fn encoded_sizes_match_crate() {
        let sk = test_key(1);
        assert_eq!(MLDSA65_PUBLIC_KEY_LEN, pk_bytes(&sk).len());
        assert_eq!(MLDSA65_SIGNATURE_LEN, sign(&sk, b"x", b"").len());
    }

    #[test]
    fn valid_signature_verifies_empty_and_nonempty_context() {
        let sk = test_key(1);
        let msg = [0xABu8; 32];
        for ctx in [b"".as_slice(), b"stacks".as_slice()] {
            let sig = sign(&sk, &msg, ctx);
            assert!(mldsa65_verify_bool(&pk_bytes(&sk), &msg, &sig, ctx));
        }
    }

    #[test]
    fn wrong_context_is_rejected() {
        let sk = test_key(7);
        let msg = [0x33u8; 32];
        let sig = sign(&sk, &msg, b"ctx-a");
        assert!(mldsa65_verify_bool(&pk_bytes(&sk), &msg, &sig, b"ctx-a"));
        assert!(!mldsa65_verify_bool(&pk_bytes(&sk), &msg, &sig, b"ctx-b"));
        // a signature made with a non-empty context must not verify under empty
        assert!(!mldsa65_verify_bool(&pk_bytes(&sk), &msg, &sig, b""));
    }

    #[test]
    fn wrong_message_is_rejected() {
        let sk = test_key(2);
        let msg = [0x01u8; 32];
        let sig = sign(&sk, &msg, b"");
        let mut other = msg;
        other[0] ^= 0xFF;
        assert!(!mldsa65_verify_bool(&pk_bytes(&sk), &other, &sig, b""));
    }

    #[test]
    fn flipped_signature_bit_is_rejected() {
        let sk = test_key(3);
        let msg = [0x07u8; 32];
        let mut sig = sign(&sk, &msg, b"");
        sig[0] ^= 0x01;
        assert!(!mldsa65_verify_bool(&pk_bytes(&sk), &msg, &sig, b""));
    }

    #[test]
    fn wrong_length_key_or_sig_is_rejected_not_panicking() {
        let sk = test_key(4);
        let msg = [0x09u8; 32];
        let sig = sign(&sk, &msg, b"");
        let pk = pk_bytes(&sk);
        assert_eq!(
            mldsa65_verify(&[], &msg, &sig, b""),
            Err(MlDsaError::InvalidKey)
        );
        assert_eq!(
            mldsa65_verify(&vec![0u8; MLDSA65_PUBLIC_KEY_LEN + 1], &msg, &sig, b""),
            Err(MlDsaError::InvalidKey)
        );
        assert_eq!(
            mldsa65_verify(&pk, &msg, &[], b""),
            Err(MlDsaError::InvalidSignature)
        );
        assert_eq!(
            mldsa65_verify(&pk, &msg, &vec![0u8; MLDSA65_SIGNATURE_LEN - 1], b""),
            Err(MlDsaError::InvalidSignature)
        );
    }

    #[test]
    fn verification_is_deterministic() {
        let sk = test_key(5);
        let msg = [0x42u8; 32];
        let sig = sign(&sk, &msg, b"");
        let pk = pk_bytes(&sk);
        for _ in 0..16 {
            assert!(mldsa65_verify_bool(&pk, &msg, &sig, b""));
        }
    }

    #[test]
    fn right_length_garbage_signature_is_rejected() {
        let sk = test_key(6);
        let msg = [0x11u8; 32];
        let pk = pk_bytes(&sk);
        let garbage_sig = vec![0xFFu8; MLDSA65_SIGNATURE_LEN];
        assert!(!mldsa65_verify_bool(&pk, &msg, &garbage_sig, b""));
    }

    // NOTE: end-to-end NIST ACVP known-answer tests for the Clarity builtin live
    // in clarity/src/vm/tests/crypto.rs, and the full ACVP conformance +
    // cross-crate differential + malformed-input harness runs in CI (see the PR
    // description).
}
