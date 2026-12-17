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

//! ML-DSA (FIPS 204) signature verification for the Clarity `ml-dsa-44-verify`,
//! `ml-dsa-65-verify` and `ml-dsa-87-verify` builtins.
//!
//! This is a verify-only wrapper over the RustCrypto `ml-dsa` crate. Verification
//! is the only operation on the consensus path; the signing helpers in
//! `test_util` are test-only. The verify path must be deterministic: for a given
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
//!   * All three FIPS 204 parameter sets are wrapped, one function each. Encoded
//!     sizes are fixed per set:
//!
//!     | Set       | NIST category | public key | signature |
//!     | --------- | ------------- | ---------- | --------- |
//!     | ML-DSA-44 | 2             | 1312 bytes | 2420 bytes |
//!     | ML-DSA-65 | 3             | 1952 bytes | 3309 bytes |
//!     | ML-DSA-87 | 5             | 2592 bytes | 4627 bytes |
//!
//!     Which sets the builtins expose is a SIP decision; ML-DSA-87 in particular
//!     is an open question there.
//!   * Verification uses the FIPS 204 external interface with a caller-supplied
//!     `context` string of up to 255 bytes (SIP decision; still open for review).
//!     An empty context is the common case. Taking a context lets the builtin be
//!     validated against the NIST ACVP vectors (which carry non-empty contexts)
//!     and interoperate with any conformant signer.
//!   * Pure ML-DSA (no pre-hash). The message bytes are verified directly.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
    VerifyingKey,
};
use thiserror::Error;

/// FIPS 204 ML-DSA-44 encoded public key length, in bytes.
pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
/// FIPS 204 ML-DSA-44 encoded signature length, in bytes.
pub const MLDSA44_SIGNATURE_LEN: usize = 2420;
/// FIPS 204 ML-DSA-65 encoded public key length, in bytes.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// FIPS 204 ML-DSA-65 encoded signature length, in bytes.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// FIPS 204 ML-DSA-87 encoded public key length, in bytes.
pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
/// FIPS 204 ML-DSA-87 encoded signature length, in bytes.
pub const MLDSA87_SIGNATURE_LEN: usize = 4627;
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

/// Verify an ML-DSA signature for parameter set `P`. Shared by the three public
/// entry points so every set takes exactly the same path.
fn verify<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), MlDsaError> {
    let evk = EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| MlDsaError::InvalidKey)?;
    let esig =
        EncodedSignature::<P>::try_from(signature).map_err(|_| MlDsaError::InvalidSignature)?;

    let vk = VerifyingKey::<P>::decode(&evk);
    let sig = Signature::<P>::decode(&esig).ok_or(MlDsaError::VerificationFailed)?;

    if vk.verify_with_context(message, context, &sig) {
        Ok(())
    } else {
        Err(MlDsaError::VerificationFailed)
    }
}

/// Verify an ML-DSA-44 signature of `message` under `public_key` and `context`.
///
/// Returns `Ok(())` for a valid signature, and an error otherwise. Wrong-length
/// keys or signatures are rejected as `InvalidKey` / `InvalidSignature`; a
/// well-formed but incorrect signature (or one that fails to decode) is
/// `VerificationFailed`. The Clarity type system constrains `context` to at most
/// 255 bytes before this is called. This function does not panic on any input.
pub fn mldsa44_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), MlDsaError> {
    verify::<MlDsa44>(public_key, message, signature, context)
}

/// Verify an ML-DSA-65 signature. See [`mldsa44_verify`] for the contract.
pub fn mldsa65_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), MlDsaError> {
    verify::<MlDsa65>(public_key, message, signature, context)
}

/// Verify an ML-DSA-87 signature. See [`mldsa44_verify`] for the contract.
pub fn mldsa87_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), MlDsaError> {
    verify::<MlDsa87>(public_key, message, signature, context)
}

/// Boolean convenience form used by the Clarity builtin dispatch: `true` iff the
/// ML-DSA-44 signature verifies. Any malformed input or verification failure
/// yields `false`.
pub fn mldsa44_verify_bool(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> bool {
    mldsa44_verify(public_key, message, signature, context).is_ok()
}

/// Boolean form of [`mldsa65_verify`].
pub fn mldsa65_verify_bool(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> bool {
    mldsa65_verify(public_key, message, signature, context).is_ok()
}

/// Boolean form of [`mldsa87_verify`].
pub fn mldsa87_verify_bool(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> bool {
    mldsa87_verify(public_key, message, signature, context).is_ok()
}

/// Test-only ML-DSA signing, for tests in this crate and in crates that enable
/// the `testing` feature. Signing is never on the consensus path, so these
/// helpers are compiled out of production builds.
#[cfg(any(test, feature = "testing"))]
pub mod test_util {
    use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey};

    /// An ML-DSA signing key derived deterministically from a 32-byte seed
    /// (FIPS 204 `ML-DSA.KeyGen_internal`), so test inputs are reproducible
    /// across runs and platforms.
    pub struct MlDsaTestKey<P: MlDsaParams>(SigningKey<P>);

    /// ML-DSA-44 test key.
    pub type MlDsa44TestKey = MlDsaTestKey<MlDsa44>;
    /// ML-DSA-65 test key.
    pub type MlDsa65TestKey = MlDsaTestKey<MlDsa65>;
    /// ML-DSA-87 test key.
    pub type MlDsa87TestKey = MlDsaTestKey<MlDsa87>;

    impl<P: MlDsaParams> MlDsaTestKey<P> {
        pub fn from_seed(seed: &[u8; 32]) -> Self {
            Self(SigningKey::<P>::from_seed(&ml_dsa::B32::from(*seed)))
        }

        /// The encoded verifying key.
        pub fn public_key_bytes(&self) -> Vec<u8> {
            self.0.verifying_key().encode().to_vec()
        }

        /// Deterministic signature (`rnd` = 0) over `message` under `context`.
        /// Panics if `context` is longer than 255 bytes.
        pub fn sign(&self, message: &[u8], context: &[u8]) -> Vec<u8> {
            self.0
                .expanded_key()
                .sign_deterministic(message, context)
                .expect("ML-DSA signing failed")
                .encode()
                .to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same checks for each parameter set.
    macro_rules! parameter_set_tests {
        ($module:ident, $key:ty, $verify:ident, $verify_bool:ident, $pk_len:ident, $sig_len:ident) => {
            mod $module {
                use super::super::*;

                type TestKey = $key;

                /// Deterministic signing key from a fixed 32-byte seed, so the
                /// test vectors are reproducible across runs and platforms.
                fn test_key(seed_byte: u8) -> TestKey {
                    TestKey::from_seed(&[seed_byte; 32])
                }

                #[test]
                fn encoded_sizes_match_crate() {
                    let sk = test_key(1);
                    assert_eq!($pk_len, sk.public_key_bytes().len());
                    assert_eq!($sig_len, sk.sign(b"x", b"").len());
                }

                #[test]
                fn valid_signature_verifies_empty_and_nonempty_context() {
                    let sk = test_key(1);
                    let msg = [0xABu8; 32];
                    for ctx in [b"".as_slice(), b"stacks".as_slice(), &[0x5a; 255]] {
                        let sig = sk.sign(&msg, ctx);
                        assert!($verify_bool(&sk.public_key_bytes(), &msg, &sig, ctx));
                    }
                }

                #[test]
                fn wrong_context_is_rejected() {
                    let sk = test_key(7);
                    let pk = sk.public_key_bytes();
                    let msg = [0x33u8; 32];
                    let sig = sk.sign(&msg, b"ctx-a");
                    assert!($verify_bool(&pk, &msg, &sig, b"ctx-a"));
                    assert!(!$verify_bool(&pk, &msg, &sig, b"ctx-b"));
                    // a signature made with a non-empty context must not verify under empty
                    assert!(!$verify_bool(&pk, &msg, &sig, b""));
                }

                #[test]
                fn wrong_message_is_rejected() {
                    let sk = test_key(2);
                    let msg = [0x01u8; 32];
                    let sig = sk.sign(&msg, b"");
                    let mut other = msg;
                    other[0] ^= 0xFF;
                    assert!(!$verify_bool(&sk.public_key_bytes(), &other, &sig, b""));
                }

                #[test]
                fn wrong_key_is_rejected() {
                    let msg = [0x05u8; 32];
                    let sig = test_key(8).sign(&msg, b"");
                    assert!(!$verify_bool(
                        &test_key(9).public_key_bytes(),
                        &msg,
                        &sig,
                        b""
                    ));
                }

                #[test]
                fn flipped_signature_bit_is_rejected() {
                    let sk = test_key(3);
                    let msg = [0x07u8; 32];
                    let mut sig = sk.sign(&msg, b"");
                    sig[0] ^= 0x01;
                    assert!(!$verify_bool(&sk.public_key_bytes(), &msg, &sig, b""));
                }

                #[test]
                fn wrong_length_key_or_sig_is_rejected_not_panicking() {
                    let sk = test_key(4);
                    let msg = [0x09u8; 32];
                    let sig = sk.sign(&msg, b"");
                    let pk = sk.public_key_bytes();
                    assert_eq!($verify(&[], &msg, &sig, b""), Err(MlDsaError::InvalidKey));
                    assert_eq!(
                        $verify(&vec![0u8; $pk_len + 1], &msg, &sig, b""),
                        Err(MlDsaError::InvalidKey)
                    );
                    assert_eq!(
                        $verify(&pk, &msg, &[], b""),
                        Err(MlDsaError::InvalidSignature)
                    );
                    assert_eq!(
                        $verify(&pk, &msg, &vec![0u8; $sig_len - 1], b""),
                        Err(MlDsaError::InvalidSignature)
                    );
                }

                #[test]
                fn verification_is_deterministic() {
                    let sk = test_key(5);
                    let msg = [0x42u8; 32];
                    let sig = sk.sign(&msg, b"");
                    let pk = sk.public_key_bytes();
                    for _ in 0..16 {
                        assert!($verify_bool(&pk, &msg, &sig, b""));
                    }
                }

                #[test]
                fn right_length_garbage_signature_is_rejected() {
                    let sk = test_key(6);
                    let msg = [0x11u8; 32];
                    let garbage_sig = vec![0xFFu8; $sig_len];
                    assert!(!$verify_bool(
                        &sk.public_key_bytes(),
                        &msg,
                        &garbage_sig,
                        b""
                    ));
                }
            }
        };
    }

    parameter_set_tests!(
        mldsa44,
        test_util::MlDsa44TestKey,
        mldsa44_verify,
        mldsa44_verify_bool,
        MLDSA44_PUBLIC_KEY_LEN,
        MLDSA44_SIGNATURE_LEN
    );
    parameter_set_tests!(
        mldsa65,
        test_util::MlDsa65TestKey,
        mldsa65_verify,
        mldsa65_verify_bool,
        MLDSA65_PUBLIC_KEY_LEN,
        MLDSA65_SIGNATURE_LEN
    );
    parameter_set_tests!(
        mldsa87,
        test_util::MlDsa87TestKey,
        mldsa87_verify,
        mldsa87_verify_bool,
        MLDSA87_PUBLIC_KEY_LEN,
        MLDSA87_SIGNATURE_LEN
    );

    /// A signature or key from one parameter set is never accepted by another.
    #[test]
    fn parameter_sets_do_not_cross_verify() {
        let msg = [0x21u8; 32];
        let k44 = test_util::MlDsa44TestKey::from_seed(&[1; 32]);
        let k65 = test_util::MlDsa65TestKey::from_seed(&[1; 32]);
        let k87 = test_util::MlDsa87TestKey::from_seed(&[1; 32]);
        let (s44, s65, s87) = (
            k44.sign(&msg, b""),
            k65.sign(&msg, b""),
            k87.sign(&msg, b""),
        );
        let (p44, p65, p87) = (
            k44.public_key_bytes(),
            k65.public_key_bytes(),
            k87.public_key_bytes(),
        );

        assert!(mldsa44_verify_bool(&p44, &msg, &s44, b""));
        assert!(mldsa65_verify_bool(&p65, &msg, &s65, b""));
        assert!(mldsa87_verify_bool(&p87, &msg, &s87, b""));

        assert!(!mldsa44_verify_bool(&p65, &msg, &s65, b""));
        assert!(!mldsa44_verify_bool(&p87, &msg, &s87, b""));
        assert!(!mldsa65_verify_bool(&p44, &msg, &s44, b""));
        assert!(!mldsa65_verify_bool(&p87, &msg, &s87, b""));
        assert!(!mldsa87_verify_bool(&p44, &msg, &s44, b""));
        assert!(!mldsa87_verify_bool(&p65, &msg, &s65, b""));
    }

    // NOTE: end-to-end NIST ACVP and Wycheproof known-answer tests for the Clarity
    // builtins live in clarity/src/vm/tests/crypto.rs. The full conformance,
    // cross-crate differential and malformed-input harness is
    // contrib/tools/pq-signature-vetting.
}
