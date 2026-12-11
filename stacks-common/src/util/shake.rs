// Copyright (C) 2026 Stacks Open Internet Foundation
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

//! SHAKE128 and SHAKE256 extendable-output functions (FIPS 202).
//!
//! Thin wrappers over the RustCrypto `sha3` crate, which stacks-common already
//! depends on for `keccak256`. These back the Clarity `shake128` and `shake256`
//! builtins. Note that `keccak256` is the original Keccak padding, not FIPS 202
//! SHA-3, so it cannot stand in for SHAKE.
//!
//! The output length is chosen by the caller. The Clarity builtins bound it with
//! [`SHAKE_MAX_OUTPUT_LEN`]; these helpers assume the caller has already checked
//! it.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};

/// Largest output, in bytes, the Clarity SHAKE builtins may request.
///
/// TODO(SIP): ratify this bound. 4096 bytes covers Fiat-Shamir challenges and
/// per-polynomial seed expansion for every ML-DSA parameter set (rejection
/// sampling for one ExpandA polynomial typically reads under 1 KiB), while keeping
/// the worst-case output, and its cost, small.
pub const SHAKE_MAX_OUTPUT_LEN: usize = 4096;

fn squeeze<R: XofReader>(mut reader: R, output_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; output_len];
    reader.read(&mut out);
    out
}

/// SHAKE128(`data`), squeezed to `output_len` bytes.
pub fn shake128(data: &[u8], output_len: usize) -> Vec<u8> {
    let mut hasher = Shake128::default();
    hasher.update(data);
    squeeze(hasher.finalize_xof(), output_len)
}

/// SHAKE256(`data`), squeezed to `output_len` bytes.
pub fn shake256(data: &[u8], output_len: usize) -> Vec<u8> {
    let mut hasher = Shake256::default();
    hasher.update(data);
    squeeze(hasher.finalize_xof(), output_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::hash::{hex_bytes, to_hex};

    // Known answers from FIPS 202 / NIST CSRC examples, cross-checked with
    // Python's hashlib.shake_128 / shake_256.

    #[test]
    fn shake128_empty() {
        assert_eq!(
            to_hex(&shake128(b"", 32)),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
    }

    #[test]
    fn shake256_empty() {
        assert_eq!(
            to_hex(&shake256(b"", 64)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
             d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        );
    }

    #[test]
    fn shake128_abc() {
        assert_eq!(
            to_hex(&shake128(b"abc", 32)),
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
        );
    }

    #[test]
    fn shake256_abc() {
        assert_eq!(
            to_hex(&shake256(b"abc", 32)),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }

    #[test]
    fn output_is_a_prefix_of_longer_output() {
        // XOF property: a shorter squeeze is a prefix of a longer one.
        let data = hex_bytes("68656c6c6f").unwrap();
        for f in [shake128, shake256] {
            let long = f(&data, SHAKE_MAX_OUTPUT_LEN);
            assert_eq!(long.len(), SHAKE_MAX_OUTPUT_LEN);
            for n in [1, 31, 32, 168, 169, 1000] {
                assert_eq!(f(&data, n), long[..n]);
            }
        }
    }

    #[test]
    fn shake128_and_shake256_differ() {
        assert_ne!(shake128(b"abc", 32), shake256(b"abc", 32));
    }
}
