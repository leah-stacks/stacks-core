// Copyright (C) 2013-2020 Blockstack PBC, a public benefit corporation
// Copyright (C) 2020-2026 Stacks Open Internet Foundation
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

use clarity_types::types::MAX_VALUE_SIZE;
use stacks_common::address::{
    AddressHashMode, C32_ADDRESS_VERSION_MAINNET_SINGLESIG, C32_ADDRESS_VERSION_TESTNET_SINGLESIG,
};
use stacks_common::bounded_format;
use stacks_common::types::chainstate::StacksAddress;
use stacks_common::util::ed25519::ed25519_verify;
use stacks_common::util::hash;
use stacks_common::util::mldsa::{
    MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN,
    MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN, mldsa44_verify_bool, mldsa65_verify_bool,
    mldsa87_verify_bool,
};
use stacks_common::util::secp256k1::{
    Secp256k1PublicKey, secp256k1_decompress, secp256k1_recover_rsv, secp256k1_verify,
};
use stacks_common::util::secp256r1::{secp256r1_verify, secp256r1_verify_digest};
use stacks_common::util::shake::{SHAKE_MAX_OUTPUT_LEN, shake128, shake256};

use crate::vm::contexts::{ExecutionState, InvocationContext};
use crate::vm::costs::cost_functions::ClarityCostFunction;
use crate::vm::costs::runtime_cost;
use crate::vm::errors::{
    RuntimeCheckErrorKind, VmExecutionError, VmInternalError, check_argument_count,
};
use crate::vm::functions::{buff_to_array, buff_to_vec};
use crate::vm::representations::SymbolicExpression;
use crate::vm::types::signatures::SequenceSubtype;
use crate::vm::types::{BuffData, BufferLength, SequenceData, TypeSignature, Value};
use crate::vm::{ClarityVersion, LocalContext, eval};

macro_rules! native_hash_func {
    ($name:ident, $module:ty) => {
        pub fn $name(input: Value) -> Result<Value, VmExecutionError> {
            let bytes = match input {
                Value::Int(value) => Ok(value.to_le_bytes().to_vec()),
                Value::UInt(value) => Ok(value.to_le_bytes().to_vec()),
                Value::Sequence(SequenceData::Buffer(value)) => Ok(value.data),
                _ => Err(RuntimeCheckErrorKind::UnionTypeValueError(
                    vec![
                        TypeSignature::IntType,
                        TypeSignature::UIntType,
                        TypeSignature::BUFFER_MAX,
                    ],
                    input.to_error_string(),
                )),
            }?;
            let hash = <$module>::from_data(&bytes);
            let value = Value::buff_from(hash.as_bytes().to_vec())?;
            Ok(value)
        }
    };
}

native_hash_func!(native_hash160, hash::Hash160);
native_hash_func!(native_sha256, hash::Sha256Sum);
native_hash_func!(native_sha512, hash::Sha512Sum);
native_hash_func!(native_sha512trunc256, hash::Sha512Trunc256Sum);
native_hash_func!(native_keccak256, hash::Keccak256Hash);

// Note: Clarity1 had a bug in how the address is computed (issues/2619).
// This method preserves the old, incorrect behavior for those running Clarity1.
fn pubkey_to_address_v1(pub_key: Secp256k1PublicKey) -> Result<StacksAddress, VmExecutionError> {
    StacksAddress::from_public_keys(
        C32_ADDRESS_VERSION_TESTNET_SINGLESIG,
        &AddressHashMode::SerializeP2PKH,
        1,
        &vec![pub_key],
    )
    .ok_or_else(|| VmInternalError::Expect("Failed to create address from pubkey".into()).into())
}

// Note: Clarity1 had a bug in how the address is computed (issues/2619).
// This version contains the code for Clarity2 and going forward.
fn pubkey_to_address_v2(
    pub_key: Secp256k1PublicKey,
    is_mainnet: bool,
) -> Result<StacksAddress, VmExecutionError> {
    let network_byte = if is_mainnet {
        C32_ADDRESS_VERSION_MAINNET_SINGLESIG
    } else {
        C32_ADDRESS_VERSION_TESTNET_SINGLESIG
    };
    StacksAddress::from_public_keys(
        network_byte,
        &AddressHashMode::SerializeP2PKH,
        1,
        &vec![pub_key],
    )
    .ok_or_else(|| VmInternalError::Expect("Failed to create address from pubkey".into()).into())
}

pub fn special_principal_of(
    args: &[SymbolicExpression],
    exec_state: &mut ExecutionState,
    invoke_ctx: &InvocationContext,
    context: &LocalContext,
) -> Result<Value, VmExecutionError> {
    // (principal-of? (..))
    // arg0 => (buff 33)
    check_argument_count(1, args)?;

    runtime_cost(ClarityCostFunction::PrincipalOf, exec_state, 0)?;

    let param0 = eval(&args[0], exec_state, invoke_ctx, context)?;
    let pub_key = match param0.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) if data.len() == 33 => data,
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_33),
                param0.as_ref().to_error_string(),
            )
            .into());
        }
    };

    if let Ok(pub_key) = Secp256k1PublicKey::from_slice(pub_key) {
        // Note: Clarity1 had a bug in how the address is computed (issues/2619).
        // We want to preserve the old behavior unless the version is greater.
        let addr = if *invoke_ctx.contract_context.get_clarity_version() > ClarityVersion::Clarity1
        {
            pubkey_to_address_v2(pub_key, exec_state.global_context.mainnet)?
        } else {
            pubkey_to_address_v1(pub_key)?
        };
        let principal = addr.into();
        Ok(Value::okay(Value::Principal(principal))
            .map_err(|_| VmInternalError::Expect("Failed to construct ok".into()))?)
    } else {
        Ok(Value::err_uint(1))
    }
}

pub fn special_secp256k1_recover(
    args: &[SymbolicExpression],
    exec_state: &mut ExecutionState,
    invoke_ctx: &InvocationContext,
    context: &LocalContext,
) -> Result<Value, VmExecutionError> {
    // (secp256k1-recover? (..))
    // arg0 => (buff 32), arg1 => (buff 65)
    check_argument_count(2, args)?;

    runtime_cost(ClarityCostFunction::Secp256k1recover, exec_state, 0)?;

    let param0 = eval(&args[0], exec_state, invoke_ctx, context)?;
    let message = match param0.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) if data.len() == 32 => data,
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_32),
                param0.as_ref().to_error_string(),
            )
            .into());
        }
    };

    let param1 = eval(&args[1], exec_state, invoke_ctx, context)?;
    let signature = match param1.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) => {
            if data.len() > 65 {
                return Err(RuntimeCheckErrorKind::TypeValueError(
                    Box::new(TypeSignature::BUFFER_65),
                    param1.as_ref().to_error_string(),
                )
                .into());
            }
            if data.len() < 65 || data[64] > 3 {
                return Ok(Value::err_uint(2));
            }
            data
        }
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_65),
                param1.as_ref().to_error_string(),
            )
            .into());
        }
    };

    let Ok(pubkey) = secp256k1_recover_rsv(message, signature) else {
        // We do not return the runtime error. Immediately map this to an error code.
        return Ok(Value::err_uint(1));
    };
    let pubkey_buff = Value::buff_from(pubkey.to_vec())
        .map_err(|_| VmInternalError::Expect("Failed to construct buff".into()))?;
    Ok(Value::okay(pubkey_buff)
        .map_err(|_| VmInternalError::Expect("Failed to construct ok".into()))?)
}

pub fn special_secp256k1_verify(
    args: &[SymbolicExpression],
    exec_state: &mut ExecutionState,
    invoke_ctx: &InvocationContext,
    context: &LocalContext,
) -> Result<Value, VmExecutionError> {
    // (secp256k1-verify (..))
    // arg0 => (buff 32), arg1 => (buff 65), arg2 => (buff 33)
    check_argument_count(3, args)?;

    runtime_cost(ClarityCostFunction::Secp256k1verify, exec_state, 0)?;

    let param0 = eval(&args[0], exec_state, invoke_ctx, context)?;
    let message = match param0.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) if data.len() == 32 => data,
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_32),
                param0.as_ref().to_error_string(),
            )
            .into());
        }
    };

    let param1 = eval(&args[1], exec_state, invoke_ctx, context)?;
    let signature = match param1.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) => {
            if data.len() > 65 {
                return Err(RuntimeCheckErrorKind::TypeValueError(
                    Box::new(TypeSignature::BUFFER_65),
                    param1.as_ref().to_error_string(),
                )
                .into());
            }
            if data.len() < 64 {
                return Ok(Value::Bool(false));
            }
            if data.len() == 65 && data[64] > 3 {
                return Ok(Value::Bool(false));
            }
            data
        }
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_65),
                param1.as_ref().to_error_string(),
            )
            .into());
        }
    };

    let param2 = eval(&args[2], exec_state, invoke_ctx, context)?;
    let pubkey = match param2.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) if data.len() == 33 => data,
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_33),
                param2.as_ref().to_error_string(),
            )
            .into());
        }
    };

    Ok(Value::Bool(
        secp256k1_verify(message, signature, pubkey).is_ok(),
    ))
}

pub fn special_secp256r1_verify(
    args: &[SymbolicExpression],
    exec_state: &mut ExecutionState,
    invoke_ctx: &InvocationContext,
    context: &LocalContext,
) -> Result<Value, VmExecutionError> {
    // (secp256r1-verify message-hash signature public-key)
    // message-hash: (buff 32), signature: (buff 64), public-key: (buff 33)
    check_argument_count(3, args)?;

    runtime_cost(ClarityCostFunction::Secp256r1verify, exec_state, 0)?;

    let arg0 = args
        .first()
        .ok_or(RuntimeCheckErrorKind::IncorrectArgumentCount(0, 3))?;
    let message_value = eval(arg0, exec_state, invoke_ctx, context)?;
    let message = match message_value.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) if data.len() == 32 => data,
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_32),
                message_value.as_ref().to_error_string(),
            )
            .into());
        }
    };

    let arg1 = args
        .get(1)
        .ok_or(RuntimeCheckErrorKind::IncorrectArgumentCount(1, 3))?;
    let signature_value = eval(arg1, exec_state, invoke_ctx, context)?;
    let signature = match signature_value.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) if data.len() <= 64 => {
            if data.len() != 64 {
                return Ok(Value::Bool(false));
            }
            data
        }
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_64),
                signature_value.as_ref().to_error_string(),
            )
            .into());
        }
    };

    let arg2 = args
        .get(2)
        .ok_or(RuntimeCheckErrorKind::IncorrectArgumentCount(2, 3))?;
    let pubkey_value = eval(arg2, exec_state, invoke_ctx, context)?;
    let pubkey = match pubkey_value.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) if data.len() == 33 => data,
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_33),
                pubkey_value.as_ref().to_error_string(),
            )
            .into());
        }
    };

    let version = *invoke_ctx.contract_context.get_clarity_version();
    let verify_result = if version.uses_secp256r1_double_hashing() {
        secp256r1_verify(message, signature, pubkey)
    } else {
        secp256r1_verify_digest(message, signature, pubkey)
    };

    Ok(Value::Bool(verify_result.is_ok()))
}

/// Construct a `(buff N)` type signature for a compile-time-constant, in-range
/// length. Used for the PQ message/signature/key/context lengths, which have no
/// predefined `TypeSignature` constant the way `BUFFER_32`/`BUFFER_64` do.
fn pq_buff_type(n: usize) -> TypeSignature {
    TypeSignature::SequenceType(SequenceSubtype::BufferType(
        BufferLength::try_from(n as u32).expect("FATAL: PQ buffer length constant out of range"),
    ))
}

/// FIPS 204 external-interface message limit for the Clarity PQ verify
/// builtins (the same limit as `ed25519-verify`).
const PQ_MESSAGE_MAX_LEN: usize = 1_048_576;
/// FIPS 204 maximum context-string length.
const PQ_CONTEXT_MAX_LEN: usize = 255;

/// An ML-DSA verifier from `stacks-common`:
/// `(public_key, message, signature, context) -> verifies`.
type MlDsaVerifyFn = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

/// One ML-DSA parameter set as the verify builtins see it: its name, its fixed
/// encoded sizes, and the `stacks-common` verifier for it.
struct MlDsaVerifier {
    /// Clarity name of the builtin, for error messages.
    name: &'static str,
    signature_len: usize,
    public_key_len: usize,
    verify: MlDsaVerifyFn,
}

const MLDSA44: MlDsaVerifier = MlDsaVerifier {
    name: "ml-dsa-44-verify",
    signature_len: MLDSA44_SIGNATURE_LEN,
    public_key_len: MLDSA44_PUBLIC_KEY_LEN,
    verify: mldsa44_verify_bool,
};
const MLDSA65: MlDsaVerifier = MlDsaVerifier {
    name: "ml-dsa-65-verify",
    signature_len: MLDSA65_SIGNATURE_LEN,
    public_key_len: MLDSA65_PUBLIC_KEY_LEN,
    verify: mldsa65_verify_bool,
};
const MLDSA87: MlDsaVerifier = MlDsaVerifier {
    name: "ml-dsa-87-verify",
    signature_len: MLDSA87_SIGNATURE_LEN,
    public_key_len: MLDSA87_PUBLIC_KEY_LEN,
    verify: mldsa87_verify_bool,
};

/// Shared body of the three `(ml-dsa-NN-verify message signature public-key context)`
/// builtins. They differ only in the fixed signature and public-key lengths and
/// in the parameter set verified:
///
/// | builtin            | signature     | public-key    |
/// | ------------------ | ------------- | ------------- |
/// | `ml-dsa-44-verify` | `(buff 2420)` | `(buff 1312)` |
/// | `ml-dsa-65-verify` | `(buff 3309)` | `(buff 1952)` |
/// | `ml-dsa-87-verify` | `(buff 4627)` | `(buff 2592)` |
///
/// message is `(buff 1048576)` and context is `(buff 255)` for all three.
///
/// Dispatched as `Native205`: the VM evaluates all four arguments, in order,
/// before this body runs. A malformed signature or key therefore cannot skip
/// the evaluation of a later argument, and with it a side effect or an
/// `unwrap!`/`try!` early exit inside that argument's expression.
///
/// Result for a well-typed call:
///   * signature or public key shorter than its fixed length: `false`
///     (FIPS 204 section 3.6.2 treats a wrong-length input as a failed
///     verification, not an error);
///   * anything `ML-DSA.Verify` rejects (non-canonical encoding, bad hint,
///     wrong message, key or context, or a key and signature from another
///     parameter set): `false`;
///   * otherwise `true`.
///
/// A buffer longer than its declared maximum is a type error, which analysis
/// rejects; the runtime re-checks it because it does not rely on analysis.
fn native_mldsa_verify(
    verifier: &MlDsaVerifier,
    args: Vec<Value>,
) -> Result<Value, VmExecutionError> {
    let [
        message_value,
        signature_value,
        public_key_value,
        context_value,
    ]: [Value; 4] = args
        .try_into()
        .map_err(|_| VmInternalError::Expect(format!("{} received wrong arity", verifier.name)))?;

    let message = buff_to_vec(&message_value, PQ_MESSAGE_MAX_LEN).ok_or_else(|| {
        RuntimeCheckErrorKind::TypeValueError(
            Box::new(pq_buff_type(PQ_MESSAGE_MAX_LEN)),
            message_value.to_error_string(),
        )
    })?;
    let signature = buff_to_vec(&signature_value, verifier.signature_len).ok_or_else(|| {
        RuntimeCheckErrorKind::TypeValueError(
            Box::new(pq_buff_type(verifier.signature_len)),
            signature_value.to_error_string(),
        )
    })?;
    let public_key = buff_to_vec(&public_key_value, verifier.public_key_len).ok_or_else(|| {
        RuntimeCheckErrorKind::TypeValueError(
            Box::new(pq_buff_type(verifier.public_key_len)),
            public_key_value.to_error_string(),
        )
    })?;
    let ctx = buff_to_vec(&context_value, PQ_CONTEXT_MAX_LEN).ok_or_else(|| {
        RuntimeCheckErrorKind::TypeValueError(
            Box::new(pq_buff_type(PQ_CONTEXT_MAX_LEN)),
            context_value.to_error_string(),
        )
    })?;

    // Every argument has been evaluated and type-checked by this point, so a
    // wrong-length signature or key can return `false` without hiding anything.
    if signature.len() != verifier.signature_len || public_key.len() != verifier.public_key_len {
        return Ok(Value::Bool(false));
    }

    Ok(Value::Bool((verifier.verify)(
        &public_key,
        &message,
        &signature,
        &ctx,
    )))
}

/// `(ml-dsa-44-verify message signature public-key context)`. See
/// [`native_mldsa_verify`].
pub fn native_mldsa44_verify(args: Vec<Value>) -> Result<Value, VmExecutionError> {
    native_mldsa_verify(&MLDSA44, args)
}

/// `(ml-dsa-65-verify message signature public-key context)`. See
/// [`native_mldsa_verify`].
pub fn native_mldsa65_verify(args: Vec<Value>) -> Result<Value, VmExecutionError> {
    native_mldsa_verify(&MLDSA65, args)
}

/// `(ml-dsa-87-verify message signature public-key context)`. See
/// [`native_mldsa_verify`].
pub fn native_mldsa87_verify(args: Vec<Value>) -> Result<Value, VmExecutionError> {
    native_mldsa_verify(&MLDSA87, args)
}

/// Cost input for the `ml-dsa-NN-verify` builtins: the message length in bytes.
/// The key, signature and context have fixed or tightly bounded sizes, so the
/// message is the only input the runtime cost scales with.
pub fn cost_input_mldsa_verify(args: &[Value]) -> Result<u64, VmExecutionError> {
    let len = match args.first() {
        Some(Value::Sequence(SequenceData::Buffer(BuffData { data }))) => data.len(),
        _ => 0,
    };
    Ok(u64::try_from(len).unwrap_or(u64::MAX))
}

/// Shared body of `(shake128 data output-length)` and `(shake256 data output-length)`.
///
/// `output-length` is a `uint` literal, checked statically to be in
/// `1..=SHAKE_MAX_OUTPUT_LEN`; the bound is re-checked here because the runtime
/// does not rely on analysis. The cost is charged on input bytes plus output bytes
/// before hashing, so a call pays for both what it absorbs and what it squeezes.
fn special_shake(
    args: &[SymbolicExpression],
    exec_state: &mut ExecutionState,
    invoke_ctx: &InvocationContext,
    context: &LocalContext,
    cost_function: ClarityCostFunction,
    xof: fn(&[u8], usize) -> Vec<u8>,
) -> Result<Value, VmExecutionError> {
    check_argument_count(2, args)?;

    let output_len = match args[1].match_literal_value() {
        Some(Value::UInt(n)) if *n >= 1 && *n <= SHAKE_MAX_OUTPUT_LEN as u128 => *n as usize,
        // Analysis rejects a non-literal or out-of-range length.
        _ => {
            return Err(RuntimeCheckErrorKind::Unreachable(bounded_format!(
                "shake output-length must be a uint literal in 1..={SHAKE_MAX_OUTPUT_LEN}"
            ))
            .into());
        }
    };

    let data_value = eval(&args[0], exec_state, invoke_ctx, context)?;
    let data = match data_value.as_ref() {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) => data,
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_MAX),
                data_value.as_ref().to_error_string(),
            )
            .into());
        }
    };

    runtime_cost(
        cost_function,
        exec_state,
        data.len().saturating_add(output_len),
    )?;

    Ok(Value::buff_from(xof(data, output_len))?)
}

pub fn special_shake128(
    args: &[SymbolicExpression],
    exec_state: &mut ExecutionState,
    invoke_ctx: &InvocationContext,
    context: &LocalContext,
) -> Result<Value, VmExecutionError> {
    special_shake(
        args,
        exec_state,
        invoke_ctx,
        context,
        ClarityCostFunction::Shake128,
        shake128,
    )
}

pub fn special_shake256(
    args: &[SymbolicExpression],
    exec_state: &mut ExecutionState,
    invoke_ctx: &InvocationContext,
    context: &LocalContext,
) -> Result<Value, VmExecutionError> {
    special_shake(
        args,
        exec_state,
        invoke_ctx,
        context,
        ClarityCostFunction::Shake256,
        shake256,
    )
}

pub fn native_ed25519_verify(args: Vec<Value>) -> Result<Value, VmExecutionError> {
    // (ed25519-verify message signature public-key)
    // message: (buff MAX_VALUE_SIZE), signature: (buff 64), public-key: (buff 32)

    let [message_value, signature_value, public_key_value]: [Value; 3] = args
        .try_into()
        .map_err(|_| VmInternalError::Expect("ed25519-verify received wrong arity".into()))?;

    let message = buff_to_vec(&message_value, MAX_VALUE_SIZE as usize).ok_or_else(|| {
        RuntimeCheckErrorKind::TypeValueError(
            Box::new(TypeSignature::BUFFER_MAX),
            message_value.to_error_string(),
        )
    })?;
    let signature = buff_to_array::<64>(&signature_value).ok_or_else(|| {
        RuntimeCheckErrorKind::TypeValueError(
            Box::new(TypeSignature::BUFFER_64),
            signature_value.to_error_string(),
        )
    })?;
    let public_key = buff_to_array::<32>(&public_key_value).ok_or_else(|| {
        RuntimeCheckErrorKind::TypeValueError(
            Box::new(TypeSignature::BUFFER_32),
            public_key_value.to_error_string(),
        )
    })?;

    let verify_result = ed25519_verify(&message, &signature, &public_key);

    Ok(Value::Bool(verify_result.is_ok()))
}

pub fn cost_input_ed25519_verify(args: &[Value]) -> Result<u64, VmExecutionError> {
    let len = match args.first() {
        Some(Value::Sequence(SequenceData::Buffer(BuffData { data }))) => data.len(),
        _ => 0,
    };
    Ok(u64::try_from(len).unwrap_or(u64::MAX))
}

pub fn native_secp256k1_decompress(public_key: Value) -> Result<Value, VmExecutionError> {
    let public_key_bytes = match &public_key {
        Value::Sequence(SequenceData::Buffer(BuffData { data })) if data.len() == 33 => data,
        _ => {
            return Err(RuntimeCheckErrorKind::TypeValueError(
                Box::new(TypeSignature::BUFFER_33),
                public_key.to_error_string(),
            )
            .into());
        }
    };

    let Ok(public_key_uncompressed) = secp256k1_decompress(public_key_bytes) else {
        // We do not return the runtime error. Immediately map this to an error code.
        return Ok(Value::err_uint(1));
    };
    let public_key_uncompressed_buff = Value::buff_from(public_key_uncompressed.to_vec())
        .map_err(|_| VmInternalError::Expect("Failed to construct buff".into()))?;
    Ok(Value::okay(public_key_uncompressed_buff)
        .map_err(|_| VmInternalError::Expect("Failed to construct ok".into()))?)
}
