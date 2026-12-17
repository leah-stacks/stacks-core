use clarity_types::types::MAX_VALUE_SIZE;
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
use pinny::tag;
use proptest::collection::vec;
use proptest::prelude::*;
use stacks_common::types::chainstate::{StacksPrivateKey, StacksPublicKey};
use stacks_common::types::{PrivateKey, PublicKey, StacksEpochId};
use stacks_common::util::ed25519::{self, Ed25519PrivateKey, Ed25519PublicKey, MessageSignature};
use stacks_common::util::hash::{Sha256Sum, hex_bytes, to_hex};
use stacks_common::util::mldsa::test_util::{MlDsa44TestKey, MlDsa65TestKey, MlDsa87TestKey};
use stacks_common::util::mldsa::{
    MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN,
    MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN,
};
use stacks_common::util::secp256k1::{
    MessageSignature as Secp256k1Signature, Secp256k1PrivateKey, Secp256k1PublicKey,
};
use stacks_common::util::secp256r1::{Secp256r1PrivateKey, Secp256r1PublicKey};

use crate::vm::errors::{ClarityEvalError, RuntimeCheckErrorKind, VmExecutionError};
use crate::vm::types::{BuffData, ResponseData, SequenceData, TypeSignature, Value};
use crate::vm::{ClarityVersion, execute_with_parameters};

/// NIST P-256 inputs for signing and signature verification.
struct NistVector {
    msg: &'static str,
    d: &'static str,
    q_x: &'static str,
    q_y: &'static str,
    r: &'static str,
    s: &'static str,
}

// Test vectors from NIST,
// https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program/Component-Testing
static NIST_VECTORS: &[NistVector] = &[
    NistVector {
        msg: "44acf6b7e36c1342c2c5897204fe09504e1e2efb1a900377dbc4e7a6a133ec56",
        d: "519b423d715f8b581f4fa8ee59f4771a5b44c8130b4e3eacca54a56dda72b464",
        q_x: "1ccbe91c075fc7f4f033bfa248db8fccd3565de94bbfb12f3c59ff46c271bf83",
        q_y: "ce4014c68811f9a21a1fdb2c0e6113e06db7ca93b7404e78dc7ccd5ca89a4ca9",
        r: "f3ac8061b514795b8843e3d6629527ed2afd6b1f6a555a7acabb5e6f79c8c2ac",
        s: "8bf77819ca05a6b2786c76262bf7371cef97b218e96f175a3ccdda2acc058903",
    },
    NistVector {
        msg: "9b2db89cb0e8fa3cc7608b4d6cc1dec0114e0b9ff4080bea12b134f489ab2bbc",
        d: "0f56db78ca460b055c500064824bed999a25aaf48ebb519ac201537b85479813",
        q_x: "e266ddfdc12668db30d4ca3e8f7749432c416044f2d2b8c10bf3d4012aeffa8a",
        q_y: "bfa86404a2e9ffe67d47c587ef7a97a7f456b863b4d02cfc6928973ab5b1cb39",
        r: "976d3a4e9d23326dc0baa9fa560b7c4e53f42864f508483a6473b6a11079b2db",
        s: "1b766e9ceb71ba6c01dcd46e0af462cd4cfa652ae5017d4555b8eeefe36e1932",
    },
    NistVector {
        msg: "b804cf88af0c2eff8bbbfb3660ebb3294138e9d3ebd458884e19818061dacff0",
        d: "e283871239837e13b95f789e6e1af63bf61c918c992e62bca040d64cad1fc2ef",
        q_x: "74ccd8a62fba0e667c50929a53f78c21b8ff0c3c737b0b40b1750b2302b0bde8",
        q_y: "29074e21f3a0ef88b9efdf10d06aa4c295cc1671f758ca0e4cd108803d0f2614",
        r: "35fb60f5ca0f3ca08542fb3cc641c8263a2cab7a90ee6a5e1583fac2bb6f6bd1",
        s: "ee59d81bc9db1055cc0ed97b159d8784af04e98511d0a9a407b99bb292572e96",
    },
    NistVector {
        msg: "85b957d92766235e7c880ac5447cfbe97f3cb499f486d1e43bcb5c2ff9608a1a",
        d: "a3d2d3b7596f6592ce98b4bfe10d41837f10027a90d7bb75349490018cf72d07",
        q_x: "322f80371bf6e044bc49391d97c1714ab87f990b949bc178cb7c43b7c22d89e1",
        q_y: "3c15d54a5cc6b9f09de8457e873eb3deb1fceb54b0b295da6050294fae7fd999",
        r: "d7c562370af617b581c84a2468cc8bd50bb1cbf322de41b7887ce07c0e5884ca",
        s: "b46d9f2d8c4bf83546ff178f1d78937c008d64e8ecc5cbb825cb21d94d670d89",
    },
    NistVector {
        msg: "3360d699222f21840827cf698d7cb635bee57dc80cd7733b682d41b55b666e22",
        d: "53a0e8a8fe93db01e7ae94e1a9882a102ebd079b3a535827d583626c272d280d",
        q_x: "1bcec4570e1ec2436596b8ded58f60c3b1ebc6a403bc5543040ba82963057244",
        q_y: "8af62a4c683f096b28558320737bf83b9959a46ad2521004ef74cf85e67494e1",
        r: "18caaf7b663507a8bcd992b836dec9dc5703c080af5e51dfa3a9a7c387182604",
        s: "77c68928ac3b88d985fb43fb615fb7ff45c18ba5c81af796c613dfa98352d29c",
    },
    NistVector {
        msg: "c413c4908cd0bc6d8e32001aa103043b2cf5be7fcbd61a5cec9488c3a577ca57",
        d: "4af107e8e2194c830ffb712a65511bc9186a133007855b49ab4b3833aefc4a1d",
        q_x: "a32e50be3dae2c8ba3f5e4bdae14cf7645420d425ead94036c22dd6c4fc59e00",
        q_y: "d623bf641160c289d6742c6257ae6ba574446dd1d0e74db3aaa80900b78d4ae9",
        r: "8524c5024e2d9a73bde8c72d9129f57873bbad0ed05215a372a84fdbc78f2e68",
        s: "d18c2caf3b1072f87064ec5e8953f51301cada03469c640244760328eb5a05cb",
    },
    NistVector {
        msg: "88fc1e7d849794fc51b135fa135deec0db02b86c3cd8cebdaa79e8689e5b2898",
        d: "78dfaa09f1076850b3e206e477494cddcfb822aaa0128475053592c48ebaf4ab",
        q_x: "8bcfe2a721ca6d753968f564ec4315be4857e28bef1908f61a366b1f03c97479",
        q_y: "0f67576a30b8e20d4232d8530b52fb4c89cbc589ede291e499ddd15fe870ab96",
        r: "c5a186d72df452015480f7f338970bfe825087f05c0088d95305f87aacc9b254",
        s: "84a58f9e9d9e735344b316b1aa1ab5185665b85147dc82d92e969d7bee31ca30",
    },
    NistVector {
        msg: "41fa8d8b4cd0a5fdf021f4e4829d6d1e996bab6b4a19dcb85585fe76c582d2bc",
        d: "80e692e3eb9fcd8c7d44e7de9f7a5952686407f90025a1d87e52c7096a62618a",
        q_x: "a88bc8430279c8c0400a77d751f26c0abc93e5de4ad9a4166357952fe041e767",
        q_y: "2d365a1eef25ead579cc9a069b6abc1b16b81c35f18785ce26a10ba6d1381185",
        r: "9d0c6afb6df3bced455b459cc21387e14929392664bb8741a3693a1795ca6902",
        s: "d7f9ddd191f1f412869429209ee3814c75c72fa46a9cccf804a2f5cc0b7e739f",
    },
    NistVector {
        msg: "2d72947c1731543b3d62490866a893952736757746d9bae13e719079299ae192",
        d: "5e666c0db0214c3b627a8e48541cc84a8b6fd15f300da4dff5d18aec6c55b881",
        q_x: "1bc487570f040dc94196c9befe8ab2b6de77208b1f38bdaae28f9645c4d2bc3a",
        q_y: "ec81602abd8345e71867c8210313737865b8aa186851e1b48eaca140320f5d8f",
        r: "2f9e2b4e9f747c657f705bffd124ee178bbc5391c86d056717b140c153570fd9",
        s: "f5413bfd85949da8d83de83ab0d19b2986613e224d1901d76919de23ccd03199",
    },
    NistVector {
        msg: "e138bd577c3729d0e24a98a82478bcc7482499c4cdf734a874f7208ddbc3c116",
        d: "f73f455271c877c4d5334627e37c278f68d143014b0a05aa62f308b2101c5308",
        q_x: "b8188bd68701fc396dab53125d4d28ea33a91daf6d21485f4770f6ea8c565dde",
        q_y: "423f058810f277f8fe076f6db56e9285a1bf2c2a1dae145095edd9c04970bc4a",
        r: "1cc628533d0004b2b20e7f4baad0b8bb5e0673db159bbccf92491aef61fc9620",
        s: "880e0bbf82a8cf818ed46ba03cf0fc6c898e36fca36cc7fdb1d2db7503634430",
    },
];

#[test]
fn secp256r1_verify_valid_signatures_nist() {
    use stacks_common::util::hash::hex_bytes;
    use stacks_common::util::secp256r1::MessageSignature;

    for NistVector {
        msg,
        d,
        q_x,
        q_y,
        r,
        s,
    } in NIST_VECTORS
    {
        let message_hash = hex_bytes(msg).unwrap();
        let privk = Secp256r1PrivateKey::from_hex(d).unwrap();
        let mut pubk = Secp256r1PublicKey::from_hex(&format!("04{q_x}{q_y}")).unwrap();
        pubk.set_compressed(true);

        let signature_dh = privk.sign(&message_hash).unwrap();
        let signature_nist = MessageSignature::from_hex(&format!("{r}{s}")).unwrap();

        let verified_double_hash = pubk.verify(&message_hash, &signature_dh).is_ok();
        let verified_nist_sign = pubk.verify_digest(&message_hash, &signature_nist).is_ok();

        info!(
            "Signed with SK";
            "nist_signature" => format!("{r}{s}"),
            "double_hash" => to_hex(&signature_dh.0),
            "pubk" => to_hex(&pubk.to_bytes()),
            "verified_double_hash" => verified_double_hash,
            "verified_nist_sign" => verified_nist_sign,
        );

        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message_hash),
            buff_literal(&signature_dh.0),
            buff_literal(&pubk.to_bytes())
        );

        assert_eq!(
            Value::Bool(true),
            execute_with_parameters(
                program.as_str(),
                ClarityVersion::Clarity4,
                StacksEpochId::Epoch33,
                false
            )
            .expect("execution should succeed")
            .expect("should return a value")
        );

        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message_hash),
            buff_literal(&signature_nist.0),
            buff_literal(&pubk.to_bytes())
        );

        assert_eq!(
            Value::Bool(true),
            execute_with_parameters(
                program.as_str(),
                ClarityVersion::latest(),
                StacksEpochId::latest(),
                false
            )
            .expect("execution should succeed")
            .expect("should return a value")
        );
    }
}

/// Returns (message_hash, signature, pubkey) for secp256r1 using double-hash signing
/// (Clarity 4 and earlier behavior: `sign()` hashes the message again internally).
fn secp256r1_vectors() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let privk = Secp256r1PrivateKey::from_seed(&[7u8; 32]);
    let pubk = Secp256r1PublicKey::from_private(&privk);
    let message_hash = Sha256Sum::from_data(b"clarity-secp256r1-tests");
    let signature = privk
        .sign(message_hash.as_bytes())
        .expect("secp256r1 signing should succeed");

    (
        message_hash.as_bytes().to_vec(),
        signature.0.to_vec(),
        pubk.to_bytes_compressed(),
    )
}

/// Returns (message_hash, signature, pubkey) for secp256r1 using digest signing
/// (Clarity 5+ behavior: `sign_digest()` uses the message hash directly without re-hashing).
fn secp256r1_vectors_digest() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let privk = Secp256r1PrivateKey::from_seed(&[7u8; 32]);
    let pubk = Secp256r1PublicKey::from_private(&privk);
    let message_hash = Sha256Sum::from_data(b"clarity-secp256r1-tests");
    let signature = privk
        .sign_digest(message_hash.as_bytes())
        .expect("secp256r1 digest signing should succeed");

    (
        message_hash.as_bytes().to_vec(),
        signature.0.to_vec(),
        pubk.to_bytes_compressed(),
    )
}

fn secp256k1_vectors() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let privk = StacksPrivateKey::from_seed(&[9u8; 32]);
    let pubk = StacksPublicKey::from_private(&privk);
    let message_hash = Sha256Sum::from_data(b"clarity-secp256k1-tests");
    let signature: Secp256k1Signature = privk
        .sign(message_hash.as_bytes())
        .expect("secp256k1 signing should succeed");
    // Clarity expects R || S || v ordering.
    let signature_bytes = signature.to_rsv();

    (
        message_hash.as_bytes().to_vec(),
        signature_bytes,
        pubk.to_bytes_compressed(),
    )
}

fn buff_literal(bytes: &[u8]) -> String {
    format!("0x{}", to_hex(bytes))
}

fn zeroed_buff_literal(len: usize) -> String {
    buff_literal(&vec![0u8; len])
}

#[test]
fn test_secp256r1_verify_valid_signature_returns_true() {
    // Clarity 4 (double-hash): sign() hashes internally, secp256r1-verify hashes again
    let (message, signature, pubkey) = secp256r1_vectors();
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );

    assert_eq!(
        Value::Bool(true),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::Clarity4,
            StacksEpochId::Epoch33,
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );

    // Same double-hash signature must NOT verify under Clarity 5+ (direct digest)
    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );

    // Clarity 5+ (direct digest): sign_digest() signs the hash directly
    let (message, signature, pubkey) = secp256r1_vectors_digest();
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );

    assert_eq!(
        Value::Bool(true),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );

    // Same digest signature must NOT verify under Clarity 4 (double-hash)
    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::Clarity4,
            StacksEpochId::Epoch33,
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256r1_verify_valid_high_s_signature_returns_true() {
    use stacks_common::util::secp256r1::MessageSignature;

    // secp256r1-verify accepts high-S signatures (unlike secp256k1-verify).

    // Clarity 4 (double-hash path)
    let (message, signature, pubkey) = secp256r1_vectors();
    let high_s_sig = MessageSignature(signature.as_slice().try_into().unwrap())
        .to_high_s()
        .expect("should create high-S signature");
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&high_s_sig.0),
        buff_literal(&pubkey)
    );
    assert_eq!(
        Value::Bool(true),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::Clarity4,
            StacksEpochId::Epoch33,
            false
        )
        .expect("execution should succeed")
        .expect("should return a value"),
        "High-S signature should verify in Clarity 4"
    );

    // Clarity 5+ (direct digest path)
    let (message, signature, pubkey) = secp256r1_vectors_digest();
    let high_s_sig = MessageSignature(signature.as_slice().try_into().unwrap())
        .to_high_s()
        .expect("should create high-S signature");
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&high_s_sig.0),
        buff_literal(&pubkey)
    );
    assert_eq!(
        Value::Bool(true),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value"),
        "High-S signature should verify in Clarity 5+"
    );
}

#[test]
fn test_secp256r1_verify_invalid_signature_returns_false() {
    // Clarity 4 (double-hash)
    let (message, mut signature, pubkey) = secp256r1_vectors();
    signature[0] ^= 0x01;
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );
    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::Clarity4,
            StacksEpochId::Epoch33,
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );

    // Clarity 5+ (direct digest)
    let (message, mut signature, pubkey) = secp256r1_vectors_digest();
    signature[0] ^= 0x01;
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );
    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256r1_verify_signature_too_short_returns_false() {
    // Clarity 4 (double-hash)
    let (message, mut signature, pubkey) = secp256r1_vectors();
    signature.truncate(63);
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );
    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::Clarity4,
            StacksEpochId::Epoch33,
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );

    // Clarity 5+ (direct digest)
    let (message, mut signature, pubkey) = secp256r1_vectors_digest();
    signature.truncate(63);
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );
    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256r1_verify_signature_too_long_errors() {
    // Clarity 4 (double-hash)
    let (message, mut signature, pubkey) = secp256r1_vectors();
    signature.push(0x00);
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );
    let err = execute_with_parameters(
        program.as_str(),
        ClarityVersion::Clarity4,
        StacksEpochId::Epoch33,
        false,
    )
    .unwrap_err();
    match err {
        ClarityEvalError::Vm(VmExecutionError::RuntimeCheck(
            RuntimeCheckErrorKind::TypeValueError(expected, _),
        )) => {
            assert_eq!(*expected, TypeSignature::BUFFER_64);
        }
        _ => panic!("expected BUFFER_64 type error, found {err:?}"),
    }

    // Clarity 5+ (direct digest)
    let (message, mut signature, pubkey) = secp256r1_vectors_digest();
    signature.push(0x00);
    let program = format!(
        "(secp256r1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );
    let err = execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .unwrap_err();
    match err {
        ClarityEvalError::Vm(VmExecutionError::RuntimeCheck(
            RuntimeCheckErrorKind::TypeValueError(expected, _),
        )) => {
            assert_eq!(*expected, TypeSignature::BUFFER_64);
        }
        _ => panic!("expected BUFFER_64 type error, found {err:?}"),
    }
}

#[test]
fn test_secp256k1_verify_valid_signature_returns_true() {
    let (message, signature, pubkey) = secp256k1_vectors();
    let program = format!(
        "(secp256k1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );

    println!("program: {program}");

    assert_eq!(
        Value::Bool(true),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256k1_verify_valid_high_s_signature_returns_false() {
    let message = "0x89171d7815da4bc1f644665a3234bc99d1680afa0b3285eff4878f4275fbfa89";
    let signature = "0x54cd3f378a424a3e50ff1c911b7d80cf424e1b86dddecadbcf39077e62fa1e54ee6514347c1608df2c3995e7356f2d60a1fab60878214642134d78cd923ce27a01";
    let pubkey = "0x0256b328b30c8bf5839e24058747879408bdb36241dc9c2e7c619faa12b2920967";

    let program = format!("(secp256k1-verify {message} {signature} {pubkey})");

    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256k1_verify_invalid_signature_returns_false() {
    let (message, mut signature, pubkey) = secp256k1_vectors();
    signature[10] ^= 0x01;

    let program = format!(
        "(secp256k1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );

    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256k1_verify_signature_too_short_returns_false() {
    let (message, mut signature, pubkey) = secp256k1_vectors();
    signature.truncate(63);

    let program = format!(
        "(secp256k1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );

    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256k1_verify_recovery_id_out_of_range_returns_false() {
    let (message, mut signature, pubkey) = secp256k1_vectors();
    if let Some(last) = signature.last_mut() {
        *last = 0x04;
    }

    let program = format!(
        "(secp256k1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );

    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256k1_verify_signature_too_long_errors() {
    let (message, mut signature, pubkey) = secp256k1_vectors();
    signature.extend([0x00, 0x01]);

    let program = format!(
        "(secp256k1-verify {} {} {})",
        buff_literal(&message),
        buff_literal(&signature),
        buff_literal(&pubkey)
    );

    let err = execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .unwrap_err();
    match err {
        ClarityEvalError::Vm(VmExecutionError::RuntimeCheck(
            RuntimeCheckErrorKind::TypeValueError(expected, _),
        )) => {
            assert_eq!(*expected, TypeSignature::BUFFER_65);
        }
        _ => panic!("expected BUFFER_65 type error, found {err:?}"),
    }
}

#[test]
fn test_secp256k1_recover_returns_expected_public_key() {
    let (message, signature, pubkey) = secp256k1_vectors();
    let fallback = zeroed_buff_literal(33);
    let program = format!(
        "(is-eq (unwrap! (secp256k1-recover? {} {}) {}) {})",
        buff_literal(&message),
        buff_literal(&signature),
        fallback,
        buff_literal(&pubkey)
    );

    assert_eq!(
        Value::Bool(true),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256k1_recover_returns_expected_public_key_even_with_high_s() {
    let (message, signature, pubkey) = secp256k1_vectors();
    let high_s_signature = Secp256k1Signature::from_rsv(&signature)
        .unwrap()
        .with_negated_s()
        .to_rsv();
    assert_ne!(
        signature, high_s_signature,
        "high s signature should be different"
    );

    let fallback = zeroed_buff_literal(33);
    let program = format!(
        "(is-eq (unwrap! (secp256k1-recover? {} {}) {}) {})",
        buff_literal(&message),
        buff_literal(&high_s_signature),
        fallback,
        buff_literal(&pubkey)
    );

    assert_eq!(
        Value::Bool(true),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256k1_recover_invalid_signature_returns_err_code() {
    let (message, mut signature, _pubkey) = secp256k1_vectors();
    signature[5] ^= 0x02;

    let program = format!(
        "(secp256k1-recover? {} {})",
        buff_literal(&message),
        buff_literal(&signature)
    );

    match execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .expect("execution should succeed")
    .expect("should return a value")
    {
        Value::Response(ResponseData { data, .. }) => {
            assert_eq!(data, Box::new(Value::UInt(1)));
        }
        other => panic!("expected err response, found {other:?}"),
    }
}

#[test]
fn test_ed25519_verify_valid_signature_returns_true() {
    let sk = Ed25519PrivateKey::random();
    let pk = Ed25519PublicKey::from_private(&sk);

    let message = b"Hello World";

    let signature = sk.sign(message).unwrap();

    let program = format!(
        "(ed25519-verify {} {} {})",
        buff_literal(message),
        buff_literal(&signature.to_bytes()),
        buff_literal(&pk.to_bytes())
    );

    assert_eq!(
        Value::Bool(true),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_ed25519_verify_rfc_test_vectors_returns_true() {
    let test_vectors = |public_key, message, signature| {
        let program = format!(
            "(ed25519-verify {} {} {})",
            buff_literal(&hex_bytes(message).unwrap()),
            buff_literal(&hex_bytes(signature).unwrap()),
            buff_literal(&hex_bytes(public_key).unwrap())
        );

        assert_eq!(
            Value::Bool(true),
            execute_with_parameters(
                program.as_str(),
                ClarityVersion::latest(),
                StacksEpochId::latest(),
                false
            )
            .expect("execution should succeed")
            .expect("should return a value")
        );
    };

    test_vectors(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );

    test_vectors(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );

    test_vectors(
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );

    test_vectors(
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380db2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
        "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
    );
}

#[test]
fn test_ed25519_verify_empty_signature_returns_err() {
    let sk = Ed25519PrivateKey::random();
    let pk = Ed25519PublicKey::from_private(&sk);

    let message = b"Hello World";

    let program = format!(
        "(ed25519-verify {} {} {})",
        buff_literal(message),
        buff_literal(&[]),
        buff_literal(&pk.to_bytes())
    );

    let err = execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .unwrap_err();
    match err {
        ClarityEvalError::Vm(VmExecutionError::RuntimeCheck(
            RuntimeCheckErrorKind::TypeValueError(expected, _),
        )) => {
            assert_eq!(*expected, TypeSignature::BUFFER_64);
        }
        _ => panic!("expected BUFFER_64 type error, found {err:?}"),
    }
}

#[test]
fn test_ed25519_verify_short_signature_returns_false() {
    let sk = Ed25519PrivateKey::random();
    let pk = Ed25519PublicKey::from_private(&sk);

    let message = b"Hello World";

    let program = format!(
        "(ed25519-verify {} {} {})",
        buff_literal(message),
        buff_literal(&[0u8; 4]),
        buff_literal(&pk.to_bytes())
    );

    let err = execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .unwrap_err();
    match err {
        ClarityEvalError::Vm(VmExecutionError::RuntimeCheck(
            RuntimeCheckErrorKind::TypeValueError(expected, _),
        )) => {
            assert_eq!(*expected, TypeSignature::BUFFER_64);
        }
        _ => panic!("expected BUFFER_64 type error, found {err:?}"),
    }
}

#[test]
fn test_ed25519_verify_zero_signature_returns_false() {
    let sk = Ed25519PrivateKey::random();
    let pk = Ed25519PublicKey::from_private(&sk);

    let message = b"Hello World";

    let signature = MessageSignature::empty();

    let program = format!(
        "(ed25519-verify {} {} {})",
        buff_literal(message),
        buff_literal(&signature.to_bytes()),
        buff_literal(&pk.to_bytes())
    );

    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_ed25519_verify_invalid_signature_returns_false() {
    let sk = Ed25519PrivateKey::random();
    let pk = Ed25519PublicKey::from_private(&sk);

    let message = b"Hello World";

    let signature = MessageSignature::from_raw(&[1u8; 64]);

    let program = format!(
        "(ed25519-verify {} {} {})",
        buff_literal(message),
        buff_literal(&signature.to_bytes()),
        buff_literal(&pk.to_bytes())
    );

    assert_eq!(
        Value::Bool(false),
        execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false
        )
        .expect("execution should succeed")
        .expect("should return a value")
    );
}

#[test]
fn test_secp256k1_decompress_returns_expected_public_key() {
    let mut sk = StacksPrivateKey::random();
    sk.set_compress_public(true);
    let pk_compressed = StacksPublicKey::from_private(&sk);
    sk.set_compress_public(false);
    let pk_uncompressed = StacksPublicKey::from_private(&sk);

    let program = format!(
        "(secp256k1-decompress? {})",
        buff_literal(&pk_compressed.to_bytes_compressed())
    );

    match execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .expect("execution should succeed")
    .expect("should return a value")
    {
        Value::Response(ResponseData { data, .. }) => {
            assert_eq!(
                data,
                Box::new(Value::Sequence(SequenceData::Buffer(BuffData {
                    data: pk_uncompressed.to_bytes(),
                })))
            );
        }
        other => panic!("expected ok response, found {other:?}"),
    }
}

#[test]
fn test_secp256k1_decompress_returns_err_on_invalid_public_key() {
    let program = format!("(secp256k1-decompress? {})", buff_literal(&[0x00; 33]));

    match execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .expect("execution should succeed")
    .expect("should return a value")
    {
        Value::Response(ResponseData { data, .. }) => {
            assert_eq!(data, Box::new(Value::UInt(1)));
        }
        other => panic!("expected err response, found {other:?}"),
    }
}

#[test]
fn test_secp256k1_decompress_returns_err_on_shorter_public_key() {
    let program = format!("(secp256k1-decompress? {})", buff_literal(&[0x00; 32]));

    let err = execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .unwrap_err();
    match err {
        ClarityEvalError::Vm(VmExecutionError::RuntimeCheck(
            RuntimeCheckErrorKind::TypeValueError(expected, _),
        )) => {
            assert_eq!(*expected, TypeSignature::BUFFER_33);
        }
        _ => panic!("expected BUFFER_33 type error, found {err:?}"),
    }
}

#[test]
fn test_secp256k1_decompress_returns_err_on_longer_public_key() {
    let program = format!("(secp256k1-decompress? {})", buff_literal(&[0x00; 34]));

    let err = execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .unwrap_err();
    match err {
        ClarityEvalError::Vm(VmExecutionError::RuntimeCheck(
            RuntimeCheckErrorKind::TypeValueError(expected, _),
        )) => {
            assert_eq!(*expected, TypeSignature::BUFFER_33);
        }
        _ => panic!("expected BUFFER_33 type error, found {err:?}"),
    }
}

#[test]
fn test_secp256k1_decompress_derive_ethereum_address() {
    let compressed_pubkey = Secp256k1PublicKey::from_hex(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .unwrap();
    let program = format!(
        "(unwrap-panic (slice? (keccak256 (unwrap-panic (slice? (unwrap-panic (secp256k1-decompress? {})) u1 u65))) u12 u32))",
        buff_literal(&compressed_pubkey.to_bytes_compressed())
    );

    match execute_with_parameters(
        program.as_str(),
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .expect("execution should succeed")
    .expect("should return a value")
    {
        Value::Sequence(SequenceData::Buffer(BuffData { data, .. })) => {
            assert_eq!(
                data,
                hex_bytes("7E5F4552091A69125D5DFCB7B8C2659029395BDF").unwrap()
            );
        }
        other => panic!("expected ok response, found {other:?}"),
    }
}

#[test]
fn test_secp256k1_decompress_with_wormhole_test_pubkeys() {
    let wormhole_keys: Vec<(&str, &str)> = vec![
        (
            "049a1e801daa25d9808e70aae9981353086f958955cc94ef33a461b0e596feaef90a8474dd10cf6ae967143f86105c16d6304a3d268ea952fda9389139d4bb9da1",
            "5893b5a76c3f739645648885bdccc06cd70a3cd3",
        ),
        (
            "042766db08820e311b22e109801ab8ea505b12e3df3d91ebc87c999ffb6929d1abb0ade987c74aa37db26eea4086ee738a2f34a5594edb8760da0eac5be356b731",
            "ff6cb952589bde862c25ef4392132fb9d4a42157",
        ),
        (
            "0454177ff4a8329520b76efd86f8bfce5c942554db16e673267dc1133b3f5e230b2d8cbf90fe274946045d4491de288d736680edc2ee9ee5b1b15416b0a34806c4",
            "114de8460193bdf3a2fcf81f86a09765f4762fd1",
        ),
        (
            "047fa3e98fcc2621337b217b61408a98facaabd25bad2b158438728ce863c14708cfcda1f3b50a16ca0211199079fb338d479a54546ec3c5f775af23a7d7f4fb24",
            "107a0086b32d7a0977926a205131d8731d39cbeb",
        ),
        (
            "040bdcbccc0297c2a4f92a7c39358c42f22a8ed700a78bd05c39c8b61aaf2338e825b6c0d26d1f2a2ae4129cd751201f73d7234c753bd0735212a5288b19748fd2",
            "8c82b2fd82faed2711d59af0f2499d16e726f6b2",
        ),
        (
            "040a872a7c2cfb93710baee3c1a91e7e3050c5a1a04a02873133b456c24f25d88b861a21afb9cbfc55be9608356b7cd2a7db8eddd86190206ae6147e47e601a625",
            "42579bffbcf4276e290ab8e4c162bd4052b97970",
        ),
        (
            "04b1afbe24acb53ac1306f3bdde910f554e06d374efee41598fbd403557c3114b5af6d363bfbd78af16a258844041e04f6dfe67fe62f305e6097c6ece48ccc92c4",
            "938f104aeb5581293216ce97d771e0cb721221b1",
        ),
        (
            "0467d211cc0c1324606495d10100d3b629d5d4d83dca1e15b9842bad4b7b1d38db29cc9e0c41e0886232998333efa34b943b32a8fc588b1ab2be4c92348808ef7d",
            "18e41674ccf26329cd111406c1d05c6c80b23edc",
        ),
        (
            "04838aba2428289fe2b798e32db1396a856c0d0c671d9b1f5a55fc0e8eb072de8c757ff6a79699d1a76df64c2ca1758a4f2c4872d2720f4332cea6dcf678f2bef3",
            "9d16870160e703324d057c3361c34c5befba2c34",
        ),
        (
            "04d9fa78b5b958bea1929080b8ad96dc555d34b051a27aebf711eb1186b807b0448316d994606ac807121838d6c41a58f308bc6307acdf69491fa4b17282f3e66f",
            "000ac0076727b35fbea2dac28fee5ccb0fea768e",
        ),
        (
            "04cc64af75ec2e2741fb9af9f6191cb9ee187d6d26af4d1e96d7bab47e6ec09be12d3192030dc4bbf54d1da319a7a2acfc7a9dd4c644af6646a4aaa02b1024bbab",
            "af45ced136b9d9e24903464ae889f5c8a723fc14",
        ),
        (
            "04b5943b6e284682ad2e011d6962d41febf86af2f5fc0c9c8f4b81358ff077f9c96ba0880eaf93541eae94b4fa41dba66dab7fb0201cc9af7c75681e5719b0c95f",
            "f93124b7c738843cbb89e864c862c38cddcccf95",
        ),
        (
            "040cfc9d5b5dcf702a1525f9d4ed1841e8eb8b34434cc82470dd35435f1dbdc73ffb51544b7500394eac9c7fa567868b495326075147a2d809ebbfd43273eeec91",
            "d2cc37a4dc036a8d232b48f62cdd4731412f4890",
        ),
        (
            "040aa78894d894a15933969f5826347439e2c309f2049277a10066c9197840499498ad19ee3d1b291f932ec0890bbdafcec292c4f02a446670cd0084f997e25e2f",
            "da798f6896a3331f64b48c12d1d57fd9cbe70811",
        ),
        (
            "049caaefc70b0491eca9782cbba710d93cdf5cf7e28c892621a867ab08b684ed5ab4ea5cd8f3e14724a94b146e8ab0bc07d72b5295593248eb6f33ae0f2865eb29",
            "d1f64e26238811de5553c40f64af41ee1b6057cc",
        ),
        (
            "04cc8705b669a9c20e44e3c3a646f3235851cb199c7b2423555a59118bd976c64a1aaead56499c52fb92515e26032a52a9edf7c668acec1af7e2d4fe3266a65ebb",
            "3f851ad586a47cef8d04748f33ab0d71395f06b4",
        ),
        (
            "044881345cbb299fa7c60ab2d16cb7fe7bf8d14675506ef6eb6037038b5b7092ea0a9e4d0b53ba3904edd99f86717d6ba81dffe44eb5b23c6fd22c91ab73c33021",
            "178e21ad2e77ae06711549cfbb1f9c7a9d8096e8",
        ),
        (
            "04fe7e6f982e4f74234e7ed3b49ce96b7dd7cf838a4cae13d9c25c67a38eec75a7c03bf6072f712c88935f128d1e5e9c7515c1f894f59a7f6c839ad1829ab0adac",
            "7899ceab1dc961dae9defdb7a4f521269a5448fc",
        ),
        (
            "0421f338444e96af31cf44958acf5764844efbddace3b823ed761c340c59ed2685d829818c83eebe8f00f783f1048a53515845536668a9e0c059ade7579a0f4204",
            "6fbebc898f403e4773e95feb15e80c9a99c8348d",
        ),
    ];

    for (pubkey, ethereum_address) in wormhole_keys {
        let mut uncompressed_pubkey = Secp256k1PublicKey::from_hex(pubkey).unwrap();
        uncompressed_pubkey.set_compressed(true);
        let program: String = format!(
            "(unwrap-panic (slice? (keccak256 (unwrap-panic (slice? (unwrap-panic (secp256k1-decompress? {})) u1 u65))) u12 u32))",
            buff_literal(&uncompressed_pubkey.to_bytes_compressed())
        );

        match execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value")
        {
            Value::Sequence(SequenceData::Buffer(BuffData { data, .. })) => {
                assert_eq!(data, hex_bytes(ethereum_address).unwrap());
            }
            other => panic!("expected ok response, found {other:?}"),
        }
    }
}

proptest! {
    #[tag(t_prop)]
    #[test]
    fn prop_secp256k1_verify_accepts_valid_signatures(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        let privk = StacksPrivateKey::from_seed(&seed);
        let pubk = StacksPublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let message = message.to_vec();
        let signature: Secp256k1Signature = privk.sign(&message).expect("secp256k1 signing should succeed");
        let signature_bytes = signature.to_rsv();
        let program = format!(
            "(secp256k1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature_bytes),
            buff_literal(&pubkey_bytes)
        );

        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");

        prop_assert_eq!(Value::Bool(true), result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256k1_recover_matches_public_key(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        let privk = StacksPrivateKey::from_seed(&seed);
        let pubk = StacksPublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let message = message.to_vec();
        let signature: Secp256k1Signature = privk.sign(&message).expect("secp256k1 signing should succeed");
        let signature_bytes = signature.to_rsv();
        let program = format!(
            "(is-eq (unwrap! (secp256k1-recover? {} {}) (err u1)) {})",
            buff_literal(&message),
            buff_literal(&signature_bytes),
            buff_literal(&pubkey_bytes)
        );

        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");

        prop_assert_eq!(Value::Bool(true), result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_verify_accepts_valid_signatures(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        let privk = Secp256r1PrivateKey::from_seed(&seed);
        let pubk = Secp256r1PublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let message = message.to_vec();

        // Clarity 4: sign() does double-hash
        let signature = privk.sign(&message).expect("secp256r1 signing should succeed");
        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature.0),
            buff_literal(&pubkey_bytes)
        );
        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::Clarity4,
            StacksEpochId::Epoch33,
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");
        prop_assert_eq!(Value::Bool(true), result.clone(), "Clarity 4 double-hash verify failed");

        // Clarity 5+: sign_digest() uses hash directly
        let signature = privk.sign_digest(&message).expect("secp256r1 digest signing should succeed");
        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature.0),
            buff_literal(&pubkey_bytes)
        );
        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");
        prop_assert_eq!(Value::Bool(true), result, "Clarity 5+ digest verify failed");
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256k1_verify_rejects_tampered_msg(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>(),
        bit in 0usize..32
    ) {
        let privk = StacksPrivateKey::from_seed(&seed);
        let pubk = StacksPublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let mut m = message.to_vec();
        let sig: Secp256k1Signature = privk.sign(&m).unwrap();
        let sig_bytes = sig.to_rsv();

        // flip one bit
        m[bit] ^= 0x01;

        let program = format!(
            "(secp256k1-verify {} {} {})",
            buff_literal(&m),
            buff_literal(&sig_bytes),
            buff_literal(&pubkey_bytes)
        );
        let result = execute_with_parameters(
            &program, ClarityVersion::latest(), StacksEpochId::latest(), false
        ).unwrap().unwrap();

        prop_assert_eq!(Value::Bool(false), result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_verify_rejects_tampered_msg(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>(),
        bit in 0usize..32
    ) {
        let privk = Secp256r1PrivateKey::from_seed(&seed);
        let pubk = Secp256r1PublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let message = message.to_vec();

        // Clarity 4: sign() does double-hash
        let signature = privk.sign(&message).expect("secp256r1 signing should succeed");
        let mut tampered = message.clone();
        tampered[bit] ^= 0x01;
        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&tampered),
            buff_literal(&signature.0),
            buff_literal(&pubkey_bytes)
        );
        let result = execute_with_parameters(
            &program, ClarityVersion::Clarity4, StacksEpochId::Epoch33, false
        ).unwrap().unwrap();
        prop_assert_eq!(Value::Bool(false), result.clone(), "Clarity 4 tampered msg should fail");

        // Clarity 5+: sign_digest() uses hash directly
        let signature = privk.sign_digest(&message).expect("secp256r1 digest signing should succeed");
        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&tampered),
            buff_literal(&signature.0),
            buff_literal(&pubkey_bytes)
        );
        let result = execute_with_parameters(
            &program, ClarityVersion::latest(), StacksEpochId::latest(), false
        ).unwrap().unwrap();
        prop_assert_eq!(Value::Bool(false), result, "Clarity 5+ tampered msg should fail");
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256k1_recover_fails_to_match_with_tampered_msg(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>(),
        bit in 0usize..32
    ) {
        let privk = StacksPrivateKey::from_seed(&seed);
        let pubk = StacksPublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let mut message = message.to_vec();
        let signature: Secp256k1Signature = privk.sign(&message).expect("secp256k1 signing should succeed");
        let signature_bytes = signature.to_rsv();

        // flip one bit
        message[bit] ^= 0x01;

        let program = format!(
            "(is-eq (unwrap! (secp256k1-recover? {} {}) (err u1)) {})",
            buff_literal(&message),
            buff_literal(&signature_bytes),
            buff_literal(&pubkey_bytes)
        );

        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");

        prop_assert_eq!(Value::Bool(false), result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_verify_rejects_wrong_key(
        seed_a in any::<[u8; 32]>(),
        seed_b in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        prop_assume!(seed_a != seed_b);

        let priv_a = Secp256r1PrivateKey::from_seed(&seed_a);
        let pub_b  = Secp256r1PublicKey::from_private(&Secp256r1PrivateKey::from_seed(&seed_b));
        let pub_b_bytes = pub_b.to_bytes_compressed();
        let msg = message.to_vec();

        // Clarity 4: sign() does double-hash
        let signature = priv_a.sign(&msg).unwrap();
        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&msg),
            buff_literal(&signature.0),
            buff_literal(&pub_b_bytes)
        );
        let result = execute_with_parameters(
            &program, ClarityVersion::Clarity4, StacksEpochId::Epoch33, false
        ).unwrap().unwrap();
        prop_assert_eq!(Value::Bool(false), result.clone(), "Clarity 4 wrong key should fail");

        // Clarity 5+: sign_digest() uses hash directly
        let signature = priv_a.sign_digest(&msg).unwrap();
        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&msg),
            buff_literal(&signature.0),
            buff_literal(&pub_b_bytes)
        );
        let result = execute_with_parameters(
            &program, ClarityVersion::latest(), StacksEpochId::latest(), false
        ).unwrap().unwrap();
        prop_assert_eq!(Value::Bool(false), result, "Clarity 5+ wrong key should fail");
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256k1_verify_rejects_wrong_key(
        seed_a in any::<[u8; 32]>(),
        seed_b in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        prop_assume!(seed_a != seed_b);
        let priv_a = StacksPrivateKey::from_seed(&seed_a);
        let pub_b  = StacksPublicKey::from_private(&StacksPrivateKey::from_seed(&seed_b));
        let pub_b_bytes = pub_b.to_bytes_compressed();

        let message = message.to_vec();
        let signature: Secp256k1Signature = priv_a.sign(&message).expect("secp256k1 signing should succeed");
        let signature_bytes = signature.to_rsv();
        let program = format!(
            "(secp256k1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature_bytes),
            buff_literal(&pub_b_bytes)
        );

        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");

        prop_assert_eq!(Value::Bool(false), result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256k1_recover_fails_to_match_with_wrong_key(
        seed_a in any::<[u8; 32]>(),
        seed_b in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        let priv_a = StacksPrivateKey::from_seed(&seed_a);
        let pub_b  = StacksPublicKey::from_private(&StacksPrivateKey::from_seed(&seed_b));
        let pub_b_bytes = pub_b.to_bytes_compressed();

        let message = message.to_vec();
        let signature: Secp256k1Signature = priv_a.sign(&message).expect("secp256k1 signing should succeed");
        let signature_bytes = signature.to_rsv();
        let program = format!(
            "(is-eq (unwrap! (secp256k1-recover? {} {}) (err u1)) {})",
            buff_literal(&message),
            buff_literal(&signature_bytes),
            buff_literal(&pub_b_bytes)
        );

        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");

        prop_assert_eq!(Value::Bool(false), result);
    }

    // Clarity5 sign_digest roundtrip. Checks both the crypto primitive and the
    // VM to catch marshalling bugs.
    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_clarity5_digest_roundtrip(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        let privk = Secp256r1PrivateKey::from_seed(&seed);
        let pubk = Secp256r1PublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let message = message.to_vec();
        let signature = privk.sign_digest(&message).unwrap();

        let primitive_ok =
            pubk.verify_digest(&message, &signature).is_ok();

        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature.0),
            buff_literal(&pubkey_bytes)
        );
        let vm_ok = execute_with_parameters(
            &program,
            ClarityVersion::Clarity5,
            StacksEpochId::Epoch34,
            false,
        )
        .unwrap()
        .unwrap() == Value::Bool(true);

        prop_assert!(primitive_ok);
        prop_assert!(vm_ok);
        prop_assert_eq!(primitive_ok, vm_ok,
            "primitive and VM diverged");
    }

    // Clarity5 uses verify_digest (prehash), so a double-hash signature from
    // sign() must fail. Both primitive and VM must agree on rejection.
    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_clarity5_rejects_double_hash(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        let privk = Secp256r1PrivateKey::from_seed(&seed);
        let pubk = Secp256r1PublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let message = message.to_vec();
        let signature = privk.sign(&message).unwrap();

        let primitive_rejected =
            pubk.verify_digest(&message, &signature).is_err();

        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature.0),
            buff_literal(&pubkey_bytes)
        );
        let vm_rejected = execute_with_parameters(
            &program,
            ClarityVersion::Clarity5,
            StacksEpochId::Epoch34,
            false,
        )
        .unwrap()
        .unwrap() == Value::Bool(false);

        prop_assert!(primitive_rejected);
        prop_assert!(vm_rejected);
        prop_assert_eq!(primitive_rejected, vm_rejected,
            "primitive and VM diverged");
    }

    // Clarity4 double-hashes, so a sign_digest() signature must not verify.
    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_clarity4_rejects_single_hash(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        let privk = Secp256r1PrivateKey::from_seed(&seed);
        let pubk = Secp256r1PublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let message = message.to_vec();
        let signature = privk.sign_digest(&message).unwrap();

        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature.0),
            buff_literal(&pubkey_bytes)
        );
        let result = execute_with_parameters(
            &program,
            ClarityVersion::Clarity4,
            StacksEpochId::Epoch33,
            false,
        )
        .unwrap()
        .unwrap();

        prop_assert_eq!(Value::Bool(false), result);
    }

    // ClarityVersion governs hashing, not epoch. A Clarity4 contract in
    // Epoch34 must still double-hash.
    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_clarity4_epoch34_double_hash(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        let privk = Secp256r1PrivateKey::from_seed(&seed);
        let pubk = Secp256r1PublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let message = message.to_vec();

        // sign() double-hashes and must verify.
        let dh_sig = privk.sign(&message).unwrap();
        let dh_prog = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&dh_sig.0),
            buff_literal(&pubkey_bytes)
        );
        let dh_result = execute_with_parameters(
            &dh_prog,
            ClarityVersion::Clarity4,
            StacksEpochId::Epoch34,
            false,
        )
        .unwrap()
        .unwrap();
        prop_assert_eq!(Value::Bool(true), dh_result);

        // sign_digest() single-hashes and must fail.
        let sh_sig = privk.sign_digest(&message).unwrap();
        let sh_prog = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&sh_sig.0),
            buff_literal(&pubkey_bytes)
        );
        let sh_result = execute_with_parameters(
            &sh_prog,
            ClarityVersion::Clarity4,
            StacksEpochId::Epoch34,
            false,
        )
        .unwrap()
        .unwrap();
        prop_assert_eq!(Value::Bool(false), sh_result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_clarity5_tampered_msg(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>(),
        byte_idx in 0usize..32
    ) {
        let privk = Secp256r1PrivateKey::from_seed(&seed);
        let pubk = Secp256r1PublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes_compressed();
        let mut message = message.to_vec();
        let signature = privk.sign_digest(&message).unwrap();

        message[byte_idx] ^= 0x01;

        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature.0),
            buff_literal(&pubkey_bytes)
        );
        let result = execute_with_parameters(
            &program,
            ClarityVersion::Clarity5,
            StacksEpochId::Epoch34,
            false,
        )
        .unwrap()
        .unwrap();

        prop_assert_eq!(Value::Bool(false), result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_clarity5_wrong_key(
        seed_a in any::<[u8; 32]>(),
        seed_b in any::<[u8; 32]>(),
        message in any::<[u8; 32]>()
    ) {
        prop_assume!(seed_a != seed_b);

        let priv_a = Secp256r1PrivateKey::from_seed(&seed_a);
        let pub_b = Secp256r1PublicKey::from_private(
            &Secp256r1PrivateKey::from_seed(&seed_b),
        );
        let pub_b_bytes = pub_b.to_bytes_compressed();

        let message = message.to_vec();
        let signature =
            priv_a.sign_digest(&message).unwrap();

        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature.0),
            buff_literal(&pub_b_bytes)
        );
        let result = execute_with_parameters(
            &program,
            ClarityVersion::Clarity5,
            StacksEpochId::Epoch34,
            false,
        )
        .unwrap()
        .unwrap();

        prop_assert_eq!(Value::Bool(false), result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_clarity5_malformed_pubkey(
        seed in any::<[u8; 32]>(),
        message in any::<[u8; 32]>(),
        fake_pubkey in any::<[u8; 33]>()
    ) {
        let privk = Secp256r1PrivateKey::from_seed(&seed);
        let message = message.to_vec();
        let signature = privk.sign_digest(&message).unwrap();

        let fake_pubkey = fake_pubkey.to_vec();

        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&message),
            buff_literal(&signature.0),
            buff_literal(&fake_pubkey)
        );
        let result = execute_with_parameters(
            &program,
            ClarityVersion::Clarity5,
            StacksEpochId::Epoch34,
            false,
        )
        .unwrap()
        .unwrap();

        prop_assert_eq!(Value::Bool(false), result);
    }

    // Random bytes, random lengths. Neither the primitive nor the VM may panic
    // on any input shape.
    #[tag(t_prop)]
    #[test]
    fn prop_secp256r1_clarity5_arbitrary_inputs(
        msg_bytes in proptest::collection::vec(
            any::<u8>(), 0..128),
        sig_bytes in proptest::collection::vec(
            any::<u8>(), 0..128),
        pubkey_bytes in proptest::collection::vec(
            any::<u8>(), 0..128),
    ) {
        let _ = stacks_common::util::secp256r1
            ::secp256r1_verify_digest(
                &msg_bytes, &sig_bytes, &pubkey_bytes,
            );

        let program = format!(
            "(secp256r1-verify {} {} {})",
            buff_literal(&msg_bytes),
            buff_literal(&sig_bytes),
            buff_literal(&pubkey_bytes)
        );
        let _ = execute_with_parameters(
            &program,
            ClarityVersion::Clarity5,
            StacksEpochId::Epoch34,
            false,
        );
    }

    #[tag(t_prop)]
    #[test]
    fn prop_ed25519_verify_accepts_valid_signatures(
        seed in any::<[u8; 32]>(),
        message_bytes in vec(any::<u8>(), 0..MAX_VALUE_SIZE as usize)
    ) {
        let privk = Ed25519PrivateKey::from_seed(&seed);
        let pubk = Ed25519PublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes();

        let signature: ed25519::MessageSignature = privk.sign(&message_bytes).expect("ed25519 signing should succeed");
        let signature_bytes = signature.to_bytes();
        let program = format!(
            "(ed25519-verify {} {} {})",
            buff_literal(&message_bytes),
            buff_literal(&signature_bytes),
            buff_literal(&pubkey_bytes)
        );

        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");

        prop_assert_eq!(Value::Bool(true), result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_ed25519_verify_rejects_malleable_scalar_overflow_signatures(
        seed in any::<[u8; 32]>(),
        message_bytes in vec(any::<u8>(), 0..MAX_VALUE_SIZE as usize)
    ) {
        let privk = Ed25519PrivateKey::from_seed(&seed);
        let pubk = Ed25519PublicKey::from_private(&privk);
        let pubkey_bytes = pubk.to_bytes();

        // 1. Generate a valid signature (64 bytes total: [0..32] is R, [32..64] is S)
        let signature = privk.sign(&message_bytes).expect("ed25519 signing should succeed");
        let mut tampered_signature_bytes = signature.to_bytes();

        // 2. Extract the canonical scalar S value
        let mut s_bytes = [0u8; 32];
        s_bytes.copy_from_slice(&tampered_signature_bytes[32..64]);

        // 3. Define the Ed25519 Curve Group Order L in Little-Endian format
        let curve_order_l = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
            0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        ];

        // 4. Compute S' = S + L.
        // We use modular/overflowing math because if S + L >= 2^256, it wraps around.
        // However, it will still yield a value greater than or equal to L, ensuring an overflow condition.
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = s_bytes[i] as u16 + curve_order_l[i] as u16 + carry;
            s_bytes[i] = (sum & 0xFF) as u8;
            carry = sum >> 8;
        }

        // 5. Inject the mutated, non-canonical S' scalar back into the signature byte array
        tampered_signature_bytes[32..64].copy_from_slice(&s_bytes);

        let program = format!(
            "(ed25519-verify {} {} {})",
            buff_literal(&message_bytes),
            buff_literal(&tampered_signature_bytes),
            buff_literal(&pubkey_bytes)
        );

        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");

        prop_assert_eq!(Value::Bool(false), result);
    }

    #[tag(t_prop)]
    #[test]
    fn prop_secp256k1_decompress_matches_public_key(
        seed in any::<[u8; 32]>(),
    ) {
        let mut privk = Secp256k1PrivateKey::from_seed(&seed);

        privk.set_compress_public(true);
        let pubkey_compressed_bytes = Secp256k1PublicKey::from_private(&privk).to_bytes_compressed();

        privk.set_compress_public(false);
        let pubkey_uncompressed_bytes = Secp256k1PublicKey::from_private(&privk).to_bytes();

        let program = format!(
            "(is-eq (unwrap! (secp256k1-decompress? {}) (err u1)) {})",
            buff_literal(&pubkey_compressed_bytes),
            buff_literal(&pubkey_uncompressed_bytes),
        );

        let result = execute_with_parameters(
            program.as_str(),
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");

        prop_assert_eq!(Value::Bool(true), result);
    }
}

/// End-to-end: run official NIST ACVP FIPS 204 sigVer vectors through the
/// Clarity `ml-dsa-44-verify`, `ml-dsa-65-verify` and `ml-dsa-87-verify`
/// builtins and assert each returns the NIST-expected accept/reject.
///
/// The fixture holds, for each parameter set, the first vector for each
/// expected outcome in the external-interface, pure (no pre-hash) test group:
/// a valid signature, a modified message, and a signature modified in its
/// commitment, in `z`, and in its hints. All carry real context strings. The
/// full ACVP file runs in `contrib/tools/pq-signature-vetting`. Executed with a
/// free cost tracker, so this exercises the verify path independently of the
/// cost constants.
#[test]
fn pq_verify_nist_acvp_vectors() {
    let raw = include_str!("pq_test_vectors.json");
    let vectors: serde_json::Value =
        serde_json::from_str(raw).expect("failed to parse pq_test_vectors.json");

    // (accepted, rejected) per parameter set
    let mut run = [(0, 0); 3];
    for v in vectors
        .as_array()
        .expect("expected a JSON array of vectors")
    {
        let alg = v["alg"].as_str().unwrap();
        let (func, set_ix) = match alg {
            "ml-dsa-44" => ("ml-dsa-44-verify", 0),
            "ml-dsa-65" => ("ml-dsa-65-verify", 1),
            "ml-dsa-87" => ("ml-dsa-87-verify", 2),
            other => panic!("unknown algorithm in fixture: {other}"),
        };
        let expected = v["testPassed"].as_bool().unwrap();

        let program = format!(
            "({} 0x{} 0x{} 0x{} 0x{})",
            func,
            v["message"].as_str().unwrap(),
            v["signature"].as_str().unwrap(),
            v["publicKey"].as_str().unwrap(),
            v["context"].as_str().unwrap(),
        );

        assert_eq!(
            Value::Bool(expected),
            execute_latest(&program),
            "{} tc{} ({}) should return {}",
            alg,
            v["tcId"],
            v["reason"].as_str().unwrap(),
            expected
        );
        if expected {
            run[set_ix].0 += 1;
        } else {
            run[set_ix].1 += 1;
        }
    }
    assert_eq!(
        [(1, 4); 3],
        run,
        "fixture should hold one valid and four invalid vectors per parameter set"
    );
}

/// Wycheproof ML-DSA vectors for the bug classes that verifiers have actually
/// shipped: non-canonical hint encodings (reversed, repeated, too many,
/// non-zero padding, out-of-range limits) and the `UseHint`/`Decompose`
/// boundary values. Each runs through the Clarity builtin for its parameter
/// set. The full Wycheproof files run in `contrib/tools/pq-signature-vetting`.
#[test]
fn pq_verify_wycheproof_hint_and_boundary_vectors() {
    let fixtures = [
        (
            "ml-dsa-44-verify",
            include_str!("mldsa44_wycheproof_vectors.json"),
            27,
        ),
        (
            "ml-dsa-65-verify",
            include_str!("mldsa65_wycheproof_vectors.json"),
            28,
        ),
        (
            "ml-dsa-87-verify",
            include_str!("mldsa87_wycheproof_vectors.json"),
            28,
        ),
    ];

    for (func, raw, expected_count) in fixtures {
        let fixture: serde_json::Value =
            serde_json::from_str(raw).expect("failed to parse Wycheproof fixture");

        let mut run = 0;
        let mut invalid = 0;
        for group in fixture["groups"].as_array().expect("groups") {
            let public_key = group["publicKey"].as_str().unwrap();
            for t in group["tests"].as_array().expect("tests") {
                let expected = match t["result"].as_str().unwrap() {
                    "valid" => true,
                    "invalid" => false,
                    other => panic!("unhandled Wycheproof result {other:?}"),
                };
                let program = format!(
                    "({func} 0x{} 0x{} 0x{} 0x{})",
                    t["msg"].as_str().unwrap(),
                    t["sig"].as_str().unwrap(),
                    public_key,
                    t["ctx"].as_str().unwrap(),
                );
                assert_eq!(
                    Value::Bool(expected),
                    execute_latest(&program),
                    "{func} tc{} ({})",
                    t["tcId"],
                    t["comment"].as_str().unwrap()
                );
                run += 1;
                if !expected {
                    invalid += 1;
                }
            }
        }
        assert_eq!(expected_count, run, "{func} fixture vector count");
        assert!(invalid >= 10, "{func} fixture should hold invalid vectors");
    }
}

/// Runs `program` at the latest Clarity version and epoch and returns its value.
fn execute_latest(program: &str) -> Value {
    execute_with_parameters(
        program,
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .expect("execution should succeed")
    .expect("should return a value")
}

/// Test-only ML-DSA key generation and signing from a seed:
/// `(seed, message, context) -> (public key, signature)`.
type MlDsaSignFn = fn(&[u8; 32], &[u8], &[u8]) -> (Vec<u8>, Vec<u8>);

/// One ML-DSA parameter set as the builtin tests see it.
#[derive(Clone, Copy, Debug)]
struct MlDsaSet {
    /// Clarity name of the verify builtin.
    builtin: &'static str,
    signature_len: usize,
    public_key_len: usize,
    /// Length of the commitment hash `c_tilde` at the start of the signature.
    c_tilde_len: usize,
    /// Length of the packed `z` vector that follows it; the hints fill the rest.
    z_len: usize,
    sign: MlDsaSignFn,
}

impl MlDsaSet {
    /// `(<builtin> message signature public-key context)` with literal buffers.
    fn program(
        &self,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
        context: &[u8],
    ) -> String {
        format!(
            "({} {} {} {} {})",
            self.builtin,
            buff_literal(message),
            buff_literal(signature),
            buff_literal(public_key),
            buff_literal(context)
        )
    }

    /// A fixed key, message and context with a valid signature:
    /// `(message, signature, public key, context)`.
    fn vectors(&self) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let message = b"stacks post-quantum".to_vec();
        let context = b"ctx".to_vec();
        let (public_key, signature) = (self.sign)(&[7u8; 32], &message, &context);
        (message, signature, public_key, context)
    }

    /// The public key for `seed`.
    fn public_key(&self, seed: &[u8; 32]) -> Vec<u8> {
        (self.sign)(seed, b"", b"").0
    }
}

/// ML-DSA-44: signature = c_tilde (32) | z (2304) | hints (84); public key = rho (32) | t1 (1280).
const MLDSA44_SET: MlDsaSet = MlDsaSet {
    builtin: "ml-dsa-44-verify",
    signature_len: MLDSA44_SIGNATURE_LEN,
    public_key_len: MLDSA44_PUBLIC_KEY_LEN,
    c_tilde_len: 32,
    z_len: 2304,
    sign: |seed, message, context| {
        let key = MlDsa44TestKey::from_seed(seed);
        (key.public_key_bytes(), key.sign(message, context))
    },
};
/// ML-DSA-65: signature = c_tilde (48) | z (3200) | hints (61); public key = rho (32) | t1 (1920).
const MLDSA65_SET: MlDsaSet = MlDsaSet {
    builtin: "ml-dsa-65-verify",
    signature_len: MLDSA65_SIGNATURE_LEN,
    public_key_len: MLDSA65_PUBLIC_KEY_LEN,
    c_tilde_len: 48,
    z_len: 3200,
    sign: |seed, message, context| {
        let key = MlDsa65TestKey::from_seed(seed);
        (key.public_key_bytes(), key.sign(message, context))
    },
};
/// ML-DSA-87: signature = c_tilde (64) | z (4480) | hints (83); public key = rho (32) | t1 (2560).
const MLDSA87_SET: MlDsaSet = MlDsaSet {
    builtin: "ml-dsa-87-verify",
    signature_len: MLDSA87_SIGNATURE_LEN,
    public_key_len: MLDSA87_PUBLIC_KEY_LEN,
    c_tilde_len: 64,
    z_len: 4480,
    sign: |seed, message, context| {
        let key = MlDsa87TestKey::from_seed(seed);
        (key.public_key_bytes(), key.sign(message, context))
    },
};
const MLDSA_SETS: [MlDsaSet; 3] = [MLDSA44_SET, MLDSA65_SET, MLDSA87_SET];

#[test]
fn test_mldsa_verify_valid_signature_returns_true() {
    for set in MLDSA_SETS {
        let cases: [(Vec<u8>, Vec<u8>); 5] = [
            (b"stacks post-quantum".to_vec(), vec![]),
            (b"stacks post-quantum".to_vec(), b"ctx".to_vec()),
            // longest context FIPS 204 allows
            (b"stacks post-quantum".to_vec(), vec![0x5a; 255]),
            // empty message
            (vec![], vec![]),
            // message spanning several SHAKE256 blocks
            (vec![0xab; 4096], b"ctx".to_vec()),
        ];
        for (message, context) in cases.iter() {
            let (public_key, signature) = (set.sign)(&[7u8; 32], message, context);
            assert_eq!(set.public_key_len, public_key.len(), "{}", set.builtin);
            assert_eq!(set.signature_len, signature.len(), "{}", set.builtin);
            assert_eq!(
                Value::Bool(true),
                execute_latest(&set.program(message, &signature, &public_key, context)),
                "{}: message len {}, context len {}",
                set.builtin,
                message.len(),
                context.len()
            );
        }
    }
}

#[test]
fn test_mldsa_verify_wrong_message_key_or_context_returns_false() {
    for set in MLDSA_SETS {
        let (message, signature, public_key, context) = set.vectors();
        let other_key = set.public_key(&[8u8; 32]);

        let cases = [
            (
                "wrong message",
                set.program(b"stacks post-quantuM", &signature, &public_key, &context),
            ),
            (
                "wrong key",
                set.program(&message, &signature, &other_key, &context),
            ),
            (
                "wrong context",
                set.program(&message, &signature, &public_key, b"ctX"),
            ),
            (
                "context dropped",
                set.program(&message, &signature, &public_key, b""),
            ),
            // The context is length-prefixed inside the signed bytes, so moving a
            // byte from the message into the context must not verify.
            (
                "message/context boundary moved",
                set.program(&message[1..], &signature, &public_key, b"ctxs"),
            ),
        ];
        for (name, program) in cases.iter() {
            assert_eq!(
                Value::Bool(false),
                execute_latest(program),
                "{}: {name}",
                set.builtin
            );
        }
    }
}

#[test]
fn test_mldsa_verify_bit_flips_return_false() {
    for set in MLDSA_SETS {
        let (message, signature, public_key, context) = set.vectors();

        // Signature layout: c_tilde | z | hints.
        for (name, index) in [
            ("c_tilde", 0),
            ("z", set.c_tilde_len + set.z_len / 2),
            ("hints", set.c_tilde_len + set.z_len),
            ("last byte", set.signature_len - 1),
        ] {
            let mut bad = signature.clone();
            bad[index] ^= 0x01;
            assert_eq!(
                Value::Bool(false),
                execute_latest(&set.program(&message, &bad, &public_key, &context)),
                "{}: bit flip in signature {name}",
                set.builtin
            );
        }

        // Public key layout: rho (32 bytes) | t1.
        for (name, index) in [
            ("rho", 0),
            ("t1", 32 + (set.public_key_len - 32) / 2),
            ("last byte", set.public_key_len - 1),
        ] {
            let mut bad = public_key.clone();
            bad[index] ^= 0x01;
            assert_eq!(
                Value::Bool(false),
                execute_latest(&set.program(&message, &signature, &bad, &context)),
                "{}: bit flip in public key {name}",
                set.builtin
            );
        }
    }
}

#[test]
fn test_mldsa_verify_short_signature_or_key_returns_false() {
    for set in MLDSA_SETS {
        let (message, signature, public_key, context) = set.vectors();

        for len in [0, 1, set.signature_len - 1] {
            assert_eq!(
                Value::Bool(false),
                execute_latest(&set.program(&message, &signature[..len], &public_key, &context)),
                "{}: signature of {len} bytes",
                set.builtin
            );
        }
        for len in [0, 1, set.public_key_len - 1] {
            assert_eq!(
                Value::Bool(false),
                execute_latest(&set.program(&message, &signature, &public_key[..len], &context)),
                "{}: public key of {len} bytes",
                set.builtin
            );
        }
        assert_eq!(
            Value::Bool(false),
            execute_latest(&format!("({} 0x 0x 0x 0x)", set.builtin)),
            "{}: all arguments empty",
            set.builtin
        );
    }
}

#[test]
fn test_mldsa_verify_zero_and_ff_inputs_return_false() {
    for set in MLDSA_SETS {
        let (message, signature, public_key, context) = set.vectors();
        for fill in [0x00u8, 0xff] {
            assert_eq!(
                Value::Bool(false),
                execute_latest(&set.program(
                    &message,
                    &vec![fill; set.signature_len],
                    &public_key,
                    &context
                )),
                "{}: signature of all {fill:#04x}",
                set.builtin
            );
            assert_eq!(
                Value::Bool(false),
                execute_latest(&set.program(
                    &message,
                    &signature,
                    &vec![fill; set.public_key_len],
                    &context
                )),
                "{}: public key of all {fill:#04x}",
                set.builtin
            );
        }
    }
}

/// Asserts that `program` fails at runtime with a type error whose expected
/// type is `(buff max_len)`.
fn assert_overlong_buffer_error(program: &str, max_len: usize, what: &str) {
    let err = execute_with_parameters(
        program,
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .unwrap_err();
    match err {
        ClarityEvalError::Vm(VmExecutionError::RuntimeCheck(
            RuntimeCheckErrorKind::TypeValueError(expected, _),
        )) => {
            assert_eq!(format!("(buff {max_len})"), format!("{expected}"), "{what}");
        }
        _ => panic!("expected a type error for {what}, found {err:?}"),
    }
}

/// A buffer longer than its declared maximum is a type error, not `false`.
/// Analysis rejects these; this pins the runtime's own check.
#[test]
fn test_mldsa_verify_overlong_inputs_error() {
    for set in MLDSA_SETS {
        let (message, signature, public_key, context) = set.vectors();

        let mut long_signature = signature.clone();
        long_signature.push(0);
        let mut long_key = public_key.clone();
        long_key.push(0);

        let cases = [
            (
                "signature",
                set.program(&message, &long_signature, &public_key, &context),
                set.signature_len,
            ),
            (
                "public key",
                set.program(&message, &signature, &long_key, &context),
                set.public_key_len,
            ),
            (
                "context",
                set.program(&message, &signature, &public_key, &[0u8; 256]),
                255,
            ),
        ];
        for (name, program, max_len) in cases.iter() {
            assert_overlong_buffer_error(
                program,
                *max_len,
                &format!("{}: over-long {name}", set.builtin),
            );
        }
    }
}

/// Each builtin verifies its own parameter set only. A valid signature and key
/// from another set never verifies: from a smaller set it is a short input and
/// the call returns `false`; from a larger set it does not fit the builtin's
/// buffer types and is a type error.
#[test]
fn test_mldsa_verify_parameter_sets_do_not_cross_verify() {
    for (signer_ix, signer) in MLDSA_SETS.into_iter().enumerate() {
        let (message, signature, public_key, context) = signer.vectors();
        assert_eq!(
            Value::Bool(true),
            execute_latest(&signer.program(&message, &signature, &public_key, &context)),
            "{} verifies its own signature",
            signer.builtin
        );

        for (verifier_ix, verifier) in MLDSA_SETS.into_iter().enumerate() {
            if verifier_ix == signer_ix {
                continue;
            }
            let program = verifier.program(&message, &signature, &public_key, &context);
            let what = format!("{} given {} inputs", verifier.builtin, signer.builtin);
            if signer_ix < verifier_ix {
                assert_eq!(Value::Bool(false), execute_latest(&program), "{what}");
            } else {
                // The signature is the first over-long argument checked.
                assert_overlong_buffer_error(&program, verifier.signature_len, &what);
            }

            // The same inputs cut or zero-padded to the verifier's own lengths
            // are well-typed and full-length, and still do not verify.
            let mut resized_signature = signature.clone();
            resized_signature.resize(verifier.signature_len, 0);
            let mut resized_key = public_key.clone();
            resized_key.resize(verifier.public_key_len, 0);
            assert_eq!(
                Value::Bool(false),
                execute_latest(&verifier.program(
                    &message,
                    &resized_signature,
                    &resized_key,
                    &context
                )),
                "{what}, resized"
            );
        }
    }
}

/// Every argument is evaluated, left to right, whatever the lengths of the
/// signature and key. Each helper appends its digit to `trace`, so the final
/// value records which arguments ran and in what order.
#[test]
fn test_mldsa_verify_evaluates_all_arguments_in_order() {
    let preamble = "
        (define-data-var trace uint u0)
        (define-private (mark (digit uint))
            (var-set trace (+ (* (var-get trace) u10) digit)))
        (define-private (message) (begin (mark u1) 0x00))
        (define-private (context) (begin (mark u4) 0x))";

    for set in MLDSA_SETS {
        let builtin = set.builtin;
        let valid_length_signature = zeroed_buff_literal(set.signature_len);
        let valid_length_key = zeroed_buff_literal(set.public_key_len);

        let cases = [
            ("empty signature", "0x", valid_length_key.as_str()),
            ("short signature", "0x0000", valid_length_key.as_str()),
            ("empty key", valid_length_signature.as_str(), "0x"),
            ("short key", valid_length_signature.as_str(), "0x0000"),
            ("empty signature and key", "0x", "0x"),
            (
                "well-formed lengths",
                valid_length_signature.as_str(),
                valid_length_key.as_str(),
            ),
        ];
        for (name, signature, key) in cases.iter() {
            let program = format!(
                "{preamble}
                (define-private (signature) (begin (mark u2) {signature}))
                (define-private (public-key) (begin (mark u3) {key}))
                (asserts! (not ({builtin} (message) (signature) (public-key) (context)))
                    (err u1))
                (var-get trace)"
            );
            assert_eq!(
                Value::UInt(1234),
                execute_latest(&program),
                "{builtin}: {name}"
            );
        }
    }
}

/// A malformed signature or key must not hide an early exit in a later
/// argument. Before the fix, an empty signature returned `(ok false)` here
/// without ever evaluating the `unwrap!`.
#[test]
fn test_mldsa_verify_malformed_input_does_not_skip_early_exit() {
    for set in MLDSA_SETS {
        let builtin = set.builtin;
        let signature_len = set.signature_len;
        let public_key_len = set.public_key_len;
        let valid_length_signature = zeroed_buff_literal(signature_len);

        // early exit in the public-key argument, behind a malformed signature
        let program = format!(
            "(define-map keys uint (buff {public_key_len}))
            (define-private (check (signature (buff {signature_len})))
                (ok ({builtin} 0x00 signature
                    (unwrap! (map-get? keys u1) (err u404))
                    0x)))
            (check 0x)"
        );
        assert_eq!(
            Value::error(Value::UInt(404)).unwrap(),
            execute_latest(&program),
            "{builtin}: early exit in public-key behind an empty signature"
        );

        // early exit in the context argument, behind a malformed public key
        let program = format!(
            "(define-map contexts uint (buff 255))
            (define-private (check (public-key (buff {public_key_len})))
                (ok ({builtin} 0x00 {valid_length_signature} public-key
                    (unwrap! (map-get? contexts u1) (err u405)))))
            (check 0x)"
        );
        assert_eq!(
            Value::error(Value::UInt(405)).unwrap(),
            execute_latest(&program),
            "{builtin}: early exit in context behind an empty public key"
        );
    }
}

/// Runtime side of the activation boundary: before `FIRST_VERSION` the five
/// names are ordinary identifiers a contract may define and cannot call; from
/// it on they are builtins and reserved.
///
/// `FIRST_VERSION` is provisional (see the `DO NOT RELEASE` note on these
/// entries in `NativeFunctions`). Clarity 6 and 7 are live, so today this test
/// documents a behaviour change for existing contracts. When the SIP assigns
/// the real version, move the constant with it; the test then shows every
/// version live before activation is unaffected.
#[test]
fn test_pq_builtins_version_boundary() {
    const FIRST_VERSION: ClarityVersion = ClarityVersion::Clarity6;

    let calls = [
        ("ml-dsa-44-verify", "(ml-dsa-44-verify 0x00 0x 0x 0x)"),
        ("ml-dsa-65-verify", "(ml-dsa-65-verify 0x00 0x 0x 0x)"),
        ("ml-dsa-87-verify", "(ml-dsa-87-verify 0x00 0x 0x 0x)"),
        ("shake128", "(shake128 0x00 u32)"),
        ("shake256", "(shake256 0x00 u32)"),
    ];
    for version in ClarityVersion::ALL.iter().copied() {
        let available = version >= FIRST_VERSION;
        for (name, call) in calls.iter() {
            assert_eq!(
                available,
                execute_with_parameters(call, version, StacksEpochId::latest(), false).is_ok(),
                "{name} call at {version}"
            );

            let define = format!("(define-constant {name} u1)");
            assert_eq!(
                !available,
                execute_with_parameters(&define, version, StacksEpochId::latest(), false).is_ok(),
                "{define} at {version}"
            );
        }
    }
}

/// The property tests for one ML-DSA verify builtin, in a module named after
/// its parameter set.
macro_rules! mldsa_verify_property_tests {
    ($module:ident, $set:expr) => {
        mod $module {
            use super::*;

            const SET: MlDsaSet = $set;

            proptest! {
                #[tag(t_prop)]
                #[test]
                fn prop_verify_accepts_valid_signatures(
                    seed in any::<[u8; 32]>(),
                    message in vec(any::<u8>(), 0..512),
                    context in vec(any::<u8>(), 0..=255),
                ) {
                    let (public_key, signature) = (SET.sign)(&seed, &message, &context);
                    let program = SET.program(&message, &signature, &public_key, &context);
                    prop_assert_eq!(Value::Bool(true), execute_latest(&program));
                }

                #[tag(t_prop)]
                #[test]
                fn prop_verify_rejects_tampered_message(
                    seed in any::<[u8; 32]>(),
                    message in vec(any::<u8>(), 1..512),
                    context in vec(any::<u8>(), 0..=255),
                    position in any::<proptest::sample::Index>(),
                    bit in 0u8..8,
                ) {
                    let (public_key, signature) = (SET.sign)(&seed, &message, &context);

                    let mut tampered = message.clone();
                    tampered[position.index(message.len())] ^= 1 << bit;
                    let program = SET.program(&tampered, &signature, &public_key, &context);
                    prop_assert_eq!(Value::Bool(false), execute_latest(&program));
                }

                #[tag(t_prop)]
                #[test]
                fn prop_verify_rejects_tampered_signature(
                    seed in any::<[u8; 32]>(),
                    message in vec(any::<u8>(), 0..512),
                    context in vec(any::<u8>(), 0..=255),
                    position in 0..SET.signature_len,
                    bit in 0u8..8,
                ) {
                    let (public_key, mut signature) = (SET.sign)(&seed, &message, &context);
                    signature[position] ^= 1 << bit;
                    let program = SET.program(&message, &signature, &public_key, &context);
                    prop_assert_eq!(Value::Bool(false), execute_latest(&program));
                }

                #[tag(t_prop)]
                #[test]
                fn prop_verify_rejects_tampered_public_key(
                    seed in any::<[u8; 32]>(),
                    message in vec(any::<u8>(), 0..512),
                    context in vec(any::<u8>(), 0..=255),
                    position in 0..SET.public_key_len,
                    bit in 0u8..8,
                ) {
                    let (mut public_key, signature) = (SET.sign)(&seed, &message, &context);
                    public_key[position] ^= 1 << bit;
                    let program = SET.program(&message, &signature, &public_key, &context);
                    prop_assert_eq!(Value::Bool(false), execute_latest(&program));
                }

                #[tag(t_prop)]
                #[test]
                fn prop_verify_rejects_wrong_context(
                    seed in any::<[u8; 32]>(),
                    message in vec(any::<u8>(), 0..512),
                    signed_context in vec(any::<u8>(), 0..=255),
                    other_context in vec(any::<u8>(), 0..=255),
                ) {
                    prop_assume!(signed_context != other_context);
                    let (public_key, signature) = (SET.sign)(&seed, &message, &signed_context);
                    let program = SET.program(&message, &signature, &public_key, &other_context);
                    prop_assert_eq!(Value::Bool(false), execute_latest(&program));
                }

                #[tag(t_prop)]
                #[test]
                fn prop_verify_rejects_wrong_key(
                    seed in any::<[u8; 32]>(),
                    other_seed in any::<[u8; 32]>(),
                    message in vec(any::<u8>(), 0..512),
                    context in vec(any::<u8>(), 0..=255),
                ) {
                    prop_assume!(seed != other_seed);
                    let (_, signature) = (SET.sign)(&seed, &message, &context);
                    let other_key = SET.public_key(&other_seed);
                    let program = SET.program(&message, &signature, &other_key, &context);
                    prop_assert_eq!(Value::Bool(false), execute_latest(&program));
                }

                /// Any well-typed call returns a boolean and never errors, whatever
                /// the bytes and lengths. Random bytes do not verify.
                #[tag(t_prop)]
                #[test]
                fn prop_verify_arbitrary_inputs_return_false(
                    message in vec(any::<u8>(), 0..512),
                    signature in vec(any::<u8>(), 0..=SET.signature_len),
                    public_key in vec(any::<u8>(), 0..=SET.public_key_len),
                    context in vec(any::<u8>(), 0..=255),
                ) {
                    let program = SET.program(&message, &signature, &public_key, &context);
                    prop_assert_eq!(Value::Bool(false), execute_latest(&program));
                }

                /// The same with full-length signature and key, so every case
                /// reaches the decoder and the verification itself and not only
                /// the length checks.
                #[tag(t_prop)]
                #[test]
                fn prop_verify_arbitrary_full_length_inputs_return_false(
                    message in vec(any::<u8>(), 0..512),
                    signature in vec(any::<u8>(), SET.signature_len),
                    public_key in vec(any::<u8>(), SET.public_key_len),
                    context in vec(any::<u8>(), 0..=255),
                ) {
                    let program = SET.program(&message, &signature, &public_key, &context);
                    prop_assert_eq!(Value::Bool(false), execute_latest(&program));
                }
            }
        }
    };
}

mldsa_verify_property_tests!(mldsa44, MLDSA44_SET);
mldsa_verify_property_tests!(mldsa65, MLDSA65_SET);
mldsa_verify_property_tests!(mldsa87, MLDSA87_SET);

/// `shake128` / `shake256` return the FIPS 202 output for the requested length.
/// Expected values from Python's hashlib.shake_128 / shake_256.
#[test]
fn test_shake_known_answers() {
    let cases = [
        (
            "(shake128 0x u32)",
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        ),
        (
            "(shake128 0x616263 u32)",
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
        ),
        (
            "(shake128 0x616263 u16)",
            "5881092dd818bf5cf8a3ddb793fbcba7",
        ),
        (
            "(shake256 0x u64)",
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
             d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
        ),
        (
            "(shake256 0x616263 u32)",
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
        ),
        (
            "(shake128 0x68656c6c6f u32)",
            "8eb4b6a932f280335ee1a279f8c208a349e7bc65daf831d3021c213825292463",
        ),
    ];
    for (program, expected_hex) in cases {
        let result = execute_with_parameters(
            program,
            ClarityVersion::latest(),
            StacksEpochId::latest(),
            false,
        )
        .expect("execution should succeed")
        .expect("should return a value");
        assert_eq!(
            Value::buff_from(hex_bytes(expected_hex).unwrap()).unwrap(),
            result,
            "{program}"
        );
    }

    // The maximum output length returns exactly that many bytes.
    let result = execute_with_parameters(
        "(len (shake256 0x00 u4096))",
        ClarityVersion::latest(),
        StacksEpochId::latest(),
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(Value::UInt(4096), result);
}
