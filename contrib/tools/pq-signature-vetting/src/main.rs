//! Vetting harness for the Rust post-quantum signature verifier crates.
//!
//! Covers both schemes in the Clarity `ml-dsa-*-verify` / `slh-dsa-*-verify` SIP:
//!   ML-DSA  (FIPS 204): RustCrypto `ml-dsa`, IntegrityChain `fips204`, Cryspen `libcrux-ml-dsa`
//!   SLH-DSA (FIPS 205): RustCrypto `slh-dsa`, IntegrityChain `fips205`  (libcrux has no SLH-DSA)
//!
//! For each scheme it runs the candidate crates against:
//!   1. the official NIST ACVP sigVer known-answer vectors (conformance),
//!   2. each other, vector by vector (differential testing),
//!   3. malformed inputs (must reject, never panic).
//!
//! Only the pure / external interface groups are used, and for SLH-DSA only the
//! SHA-2 "s" parameter sets, which is what the SIP targets.

use serde_json::Value;
use std::collections::BTreeMap;

/// A verifier: `(param_set, pk, message, context, signature) -> accepted`.
type VerifyFn = fn(&str, &[u8], &[u8], &[u8], &[u8]) -> bool;

// ========================= ML-DSA (FIPS 204) =========================

// ---- RustCrypto ml-dsa ----
fn rustcrypto_verify<P: ml_dsa::MlDsaParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};
    let evk = match EncodedVerifyingKey::<P>::try_from(pk) {
        Ok(e) => e,
        Err(_) => return false,
    };
    let vk = VerifyingKey::<P>::decode(&evk);
    let esig = match EncodedSignature::<P>::try_from(sig) {
        Ok(e) => e,
        Err(_) => return false,
    };
    let s = match Signature::<P>::decode(&esig) {
        Some(s) => s,
        None => return false,
    };
    vk.verify_with_context(msg, ctx, &s)
}

fn rc_verify(param: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match param {
        "ML-DSA-44" => rustcrypto_verify::<ml_dsa::MlDsa44>(pk, msg, ctx, sig),
        "ML-DSA-65" => rustcrypto_verify::<ml_dsa::MlDsa65>(pk, msg, ctx, sig),
        "ML-DSA-87" => rustcrypto_verify::<ml_dsa::MlDsa87>(pk, msg, ctx, sig),
        _ => false,
    }
}

// ---- IntegrityChain fips204 ----
fn fips_verify(param: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use fips204::traits::{SerDes, Verifier};
    macro_rules! go {
        ($m:ident) => {{
            use fips204::$m::{PublicKey, PK_LEN, SIG_LEN};
            let pk_arr: [u8; PK_LEN] = match pk.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let sig_arr: [u8; SIG_LEN] = match sig.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            match PublicKey::try_from_bytes(pk_arr) {
                Ok(k) => k.verify(msg, &sig_arr, ctx),
                Err(_) => false,
            }
        }};
    }
    match param {
        "ML-DSA-44" => go!(ml_dsa_44),
        "ML-DSA-65" => go!(ml_dsa_65),
        "ML-DSA-87" => go!(ml_dsa_87),
        _ => false,
    }
}

// ---- Cryspen libcrux-ml-dsa ----
fn libcrux_verify(param: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    macro_rules! go {
        ($m:ident, $vk:ident, $sg:ident, $pl:expr, $sl:expr) => {{
            use libcrux_ml_dsa::$m;
            let pk_arr: [u8; $pl] = match pk.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let sig_arr: [u8; $sl] = match sig.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let vk = $m::$vk::new(pk_arr);
            let s = $m::$sg::new(sig_arr);
            $m::verify(&vk, msg, ctx, &s).is_ok()
        }};
    }
    match param {
        "ML-DSA-44" => go!(ml_dsa_44, MLDSA44VerificationKey, MLDSA44Signature, 1312, 2420),
        "ML-DSA-65" => go!(ml_dsa_65, MLDSA65VerificationKey, MLDSA65Signature, 1952, 3309),
        "ML-DSA-87" => go!(ml_dsa_87, MLDSA87VerificationKey, MLDSA87Signature, 2592, 4627),
        _ => false,
    }
}

// ========================= SLH-DSA (FIPS 205) =========================

// ---- RustCrypto slh-dsa ----
fn rustcrypto_slh_verify<P: slh_dsa::ParameterSet>(
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> bool {
    use slh_dsa::{Signature, VerifyingKey};
    let vk = match VerifyingKey::<P>::try_from(pk) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let s = match Signature::<P>::try_from(sig) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.try_verify_with_context(msg, ctx, &s).is_ok()
}

fn rc_slh_verify(param: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match param {
        "SLH-DSA-SHA2-128s" => rustcrypto_slh_verify::<slh_dsa::Sha2_128s>(pk, msg, ctx, sig),
        "SLH-DSA-SHA2-192s" => rustcrypto_slh_verify::<slh_dsa::Sha2_192s>(pk, msg, ctx, sig),
        "SLH-DSA-SHA2-256s" => rustcrypto_slh_verify::<slh_dsa::Sha2_256s>(pk, msg, ctx, sig),
        _ => false,
    }
}

// ---- IntegrityChain fips205 ----
fn fips205_verify(param: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use fips205::traits::{SerDes, Verifier};
    macro_rules! go {
        ($m:ident) => {{
            use fips205::$m::{PublicKey, PK_LEN, SIG_LEN};
            let pk_arr: [u8; PK_LEN] = match pk.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let sig_arr: [u8; SIG_LEN] = match sig.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            match PublicKey::try_from_bytes(pk_arr) {
                Ok(k) => k.verify(msg, &sig_arr, ctx),
                Err(_) => false,
            }
        }};
    }
    match param {
        "SLH-DSA-SHA2-128s" => go!(slh_dsa_sha2_128s),
        "SLH-DSA-SHA2-192s" => go!(slh_dsa_sha2_192s),
        "SLH-DSA-SHA2-256s" => go!(slh_dsa_sha2_256s),
        _ => false,
    }
}

// ---- oqs-native-slh-dsa (third independent oracle; pure-Rust port of slhdsa-c) ----
fn oqs_slh_verify(param: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use OQSNativeDomain::Signing;
    use OQSNativeSLHDSA::SLHDSA;
    let scheme = match param {
        "SLH-DSA-SHA2-128s" => SLHDSA::sha2128s,
        "SLH-DSA-SHA2-192s" => SLHDSA::sha2192s,
        "SLH-DSA-SHA2-256s" => SLHDSA::sha2256s,
        _ => return false,
    };
    // arg order here is (signature, message, context, public_key)
    scheme.isValidSignatureWithContext(sig, msg, ctx, pk)
}

// ============================= harness =============================

/// Run conformance + differential over the pure/external vectors in `path`, limited
/// to `params`, across `verifiers`, then fuzz malformed input. Returns true if clean.
fn run(title: &str, path: &str, params: &[&str], verifiers: &[(&str, VerifyFn)]) -> bool {
    let data: Value =
        serde_json::from_reader(std::fs::File::open(path).expect("open vectors")).expect("parse");
    let groups = data["testGroups"].as_array().expect("testGroups");
    let n = verifiers.len();

    let mut conf_ok = vec![0usize; n];
    let mut conf_tot = vec![0usize; n];
    let mut per_set: BTreeMap<String, usize> = Default::default();
    let mut mismatches: Vec<String> = vec![];
    let mut disagreements: Vec<String> = vec![];
    let mut base_valid: Option<(String, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> = None;

    for g in groups {
        if g["signatureInterface"].as_str() != Some("external")
            || g["preHash"].as_str() != Some("pure")
        {
            continue;
        }
        let param = g["parameterSet"].as_str().unwrap().to_string();
        if !params.contains(&param.as_str()) {
            continue;
        }
        for t in g["tests"].as_array().unwrap() {
            let tc = t["tcId"].as_u64().unwrap();
            let expected = t["testPassed"].as_bool().unwrap();
            let pk = hex::decode(t["pk"].as_str().unwrap()).unwrap();
            let msg = hex::decode(t["message"].as_str().unwrap()).unwrap();
            let ctx = hex::decode(t["context"].as_str().unwrap_or("")).unwrap_or_default();
            let sig = hex::decode(t["signature"].as_str().unwrap()).unwrap();
            let reason = t["reason"].as_str().unwrap_or("");
            *per_set.entry(param.clone()).or_default() += 1;

            let results: Vec<bool> = verifiers
                .iter()
                .map(|(_, f)| f(&param, &pk, &msg, &ctx, &sig))
                .collect();
            for i in 0..n {
                conf_tot[i] += 1;
                if results[i] == expected {
                    conf_ok[i] += 1;
                } else {
                    mismatches.push(format!(
                        "{} tc{} ({}): {} returned {}, expected {}",
                        param, tc, reason, verifiers[i].0, results[i], expected
                    ));
                }
            }
            if !results.windows(2).all(|w| w[0] == w[1]) {
                let detail: Vec<String> = verifiers
                    .iter()
                    .zip(&results)
                    .map(|((name, _), r)| format!("{}={}", name, r))
                    .collect();
                disagreements.push(format!(
                    "{} tc{}: {} (expected {})",
                    param,
                    tc,
                    detail.join(" "),
                    expected
                ));
            }
            if expected && base_valid.is_none() {
                base_valid = Some((param.clone(), pk, msg, ctx, sig));
            }
        }
    }

    println!("=== {} ===", title);
    print!("vectors per parameter set:");
    for (k, v) in &per_set {
        print!("  {}={}", k, v);
    }
    println!("\n");
    println!("Conformance (returns the NIST-expected accept/reject):");
    for i in 0..n {
        println!("  {:22}  {}/{}", verifiers[i].0, conf_ok[i], conf_tot[i]);
    }
    let conf_clean = mismatches.is_empty();
    if conf_clean {
        println!("  -> no conformance mismatches");
    } else {
        println!("  -> MISMATCHES:");
        for m in &mismatches {
            println!("     {}", m);
        }
    }

    println!(
        "\nDifferential (all {} crates agree, vector by vector):",
        n
    );
    let diff_clean = disagreements.is_empty();
    if diff_clean {
        println!("  -> all {} agree on every vector", n);
    } else {
        println!("  -> DISAGREEMENTS:");
        for d in &disagreements {
            println!("     {}", d);
        }
    }

    let fuzz_clean = fuzz(verifiers, base_valid.as_ref().expect("a valid base vector"));
    conf_clean && diff_clean && fuzz_clean
}

/// Throw malformed pk/sig at every verifier: all must reject, none may panic.
fn fuzz(verifiers: &[(&str, VerifyFn)], base: &(String, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)) -> bool {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let (param, pk, msg, ctx, sig) = base;

    let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        ("empty pk", vec![], sig.clone()),
        ("empty sig", pk.clone(), vec![]),
        ("pk + 1 byte", [pk.clone(), vec![0]].concat(), sig.clone()),
        ("pk - 1 byte", pk[..pk.len() - 1].to_vec(), sig.clone()),
        ("sig + 1 byte", pk.clone(), [sig.clone(), vec![0]].concat()),
        ("sig - 1 byte", pk.clone(), sig[..sig.len() - 1].to_vec()),
        ("sig first bit flipped", pk.clone(), {
            let mut s = sig.clone();
            s[0] ^= 1;
            s
        }),
        ("all-zero pk", vec![0u8; pk.len()], sig.clone()),
        ("all-zero sig", pk.clone(), vec![0u8; sig.len()]),
        ("all-0xFF sig", pk.clone(), vec![0xFFu8; sig.len()]),
    ];

    println!(
        "\n=== Malformed-input fuzz on {} (must reject, never panic) ===",
        param
    );
    let mut panics = 0;
    let mut false_accepts = 0;
    for (name, bad_pk, bad_sig) in &cases {
        for (name_c, f) in verifiers {
            let r = catch_unwind(AssertUnwindSafe(|| f(param, bad_pk, msg, ctx, bad_sig)));
            match r {
                Ok(true) => {
                    false_accepts += 1;
                    println!("  !! {} ACCEPTED malformed input: {}", name_c, name);
                }
                Ok(false) => {}
                Err(_) => {
                    panics += 1;
                    println!("  !! {} PANICKED on: {}", name_c, name);
                }
            }
        }
    }
    println!(
        "  {} malformed cases x {} crates: {} panics, {} false accepts",
        cases.len(),
        verifiers.len(),
        panics,
        false_accepts
    );
    let clean = panics == 0 && false_accepts == 0;
    if clean {
        println!("  -> all malformed inputs rejected cleanly, no panics");
    }
    clean
}

// ===================== randomized differential =====================
// The fixed NIST vectors have ground truth, so the third oracle adds little there.
// Its value is on inputs NIST does not cover: generate fresh keypairs, sign random
// messages under random contexts, and require every crate to accept the valid
// signature and reject a one-bit-tampered one. Keypairs/signatures come from fips204
// (ML-DSA) and fips205 (SLH-DSA); the assurance is that the *other*, independent
// crates agree.

/// Tiny deterministic PRNG so the message/context/tamper choices are reproducible.
/// (Keypairs still come from the crates' own OS-backed keygen.)
struct XorShift(u64);
impl XorShift {
    fn new(seed: u64) -> Self {
        XorShift(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() & 0xff) as u8).collect()
    }
    fn range(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() as usize) % n
        }
    }
}

/// `(message, context) -> (public_key_bytes, signature_bytes)`
type KeygenSign = fn(&[u8], &[u8]) -> (Vec<u8>, Vec<u8>);

macro_rules! ml_ks {
    ($m:ident, $msg:expr, $ctx:expr) => {{
        use fips204::traits::{SerDes, Signer};
        let (pk, sk) = fips204::$m::try_keygen().expect("ml-dsa keygen");
        let sig = sk.try_sign($msg, $ctx).expect("ml-dsa sign");
        (pk.into_bytes().to_vec(), sig.to_vec())
    }};
}
macro_rules! slh_ks {
    ($m:ident, $msg:expr, $ctx:expr) => {{
        use fips205::traits::{SerDes, Signer};
        let (pk, sk) = fips205::$m::try_keygen().expect("slh-dsa keygen");
        let sig = sk.try_sign($msg, $ctx, true).expect("slh-dsa sign");
        (pk.into_bytes().to_vec(), sig.to_vec())
    }};
}

fn ks_ml44(m: &[u8], c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    ml_ks!(ml_dsa_44, m, c)
}
fn ks_ml65(m: &[u8], c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    ml_ks!(ml_dsa_65, m, c)
}
fn ks_ml87(m: &[u8], c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    ml_ks!(ml_dsa_87, m, c)
}
fn ks_slh128s(m: &[u8], c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    slh_ks!(slh_dsa_sha2_128s, m, c)
}
fn ks_slh192s(m: &[u8], c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    slh_ks!(slh_dsa_sha2_192s, m, c)
}
fn ks_slh256s(m: &[u8], c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    slh_ks!(slh_dsa_sha2_256s, m, c)
}

fn randomized(
    title: &str,
    cases: &[(&str, KeygenSign)],
    verifiers: &[(&str, VerifyFn)],
    iters: usize,
) -> bool {
    let mut rng = XorShift::new(0xA5A5_1234_DEAD_BEEF);
    let n = verifiers.len();
    let mut valid_ok = vec![0usize; n];
    let mut tamper_rej = vec![0usize; n];
    let mut total = 0usize;
    let mut problems: Vec<String> = vec![];

    for (param, ks) in cases {
        for _ in 0..iters {
            let mlen = 1 + rng.range(64);
            let msg = rng.bytes(mlen);
            let clen = rng.range(8); // 0..7 bytes
            let ctx = rng.bytes(clen);
            let (pk, sig) = ks(&msg, &ctx);
            total += 1;

            for (i, (name, f)) in verifiers.iter().enumerate() {
                if f(param, &pk, &msg, &ctx, &sig) {
                    valid_ok[i] += 1;
                } else {
                    problems.push(format!("{}: {} REJECTED a valid signature", param, name));
                }
            }

            let mut bad = sig.clone();
            let bit = rng.range(bad.len() * 8);
            bad[bit / 8] ^= 1 << (bit % 8);
            for (i, (name, f)) in verifiers.iter().enumerate() {
                if f(param, &pk, &msg, &ctx, &bad) {
                    problems.push(format!("{}: {} ACCEPTED a tampered signature", param, name));
                } else {
                    tamper_rej[i] += 1;
                }
            }
        }
    }

    println!("=== {} ===", title);
    println!(
        "{} random (keypair, message, context) triples ({} per parameter set)",
        total, iters
    );
    for i in 0..n {
        println!(
            "  {:22}  valid accepted {}/{}   tampered rejected {}/{}",
            verifiers[i].0, valid_ok[i], total, tamper_rej[i], total
        );
    }
    if problems.is_empty() {
        println!("  -> every crate accepted each valid signature and rejected each tampered one");
        true
    } else {
        println!("  -> PROBLEMS:");
        for p in &problems {
            println!("     {}", p);
        }
        false
    }
}

fn main() {
    let ml_dsa: &[(&str, VerifyFn)] = &[
        ("RustCrypto ml-dsa", rc_verify),
        ("fips204", fips_verify),
        ("libcrux-ml-dsa", libcrux_verify),
    ];
    let slh_dsa: &[(&str, VerifyFn)] = &[
        ("RustCrypto slh-dsa", rc_slh_verify),
        ("fips205", fips205_verify),
        ("oqs-native slh-dsa", oqs_slh_verify),
    ];

    let ml_ok = run(
        "NIST ACVP ML-DSA sigVer, pure/external interface",
        "vectors/ml-dsa-sigver.json",
        &["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        ml_dsa,
    );

    println!("\n{}\n", "-".repeat(64));

    let slh_ok = run(
        "NIST ACVP SLH-DSA sigVer, pure/external, SHA-2 s-sets",
        "vectors/slh-dsa-sigver.json",
        &[
            "SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-192s",
            "SLH-DSA-SHA2-256s",
        ],
        slh_dsa,
    );

    println!("\n{}\n", "-".repeat(64));

    let ml_rand = randomized(
        "Randomized differential: ML-DSA (signer: fips204)",
        &[
            ("ML-DSA-44", ks_ml44),
            ("ML-DSA-65", ks_ml65),
            ("ML-DSA-87", ks_ml87),
        ],
        ml_dsa,
        12,
    );

    println!("\n{}\n", "-".repeat(64));

    let slh_rand = randomized(
        "Randomized differential: SLH-DSA (signer: fips205)",
        &[
            ("SLH-DSA-SHA2-128s", ks_slh128s),
            ("SLH-DSA-SHA2-192s", ks_slh192s),
            ("SLH-DSA-SHA2-256s", ks_slh256s),
        ],
        slh_dsa,
        3,
    );

    println!("\n{}", "=".repeat(64));
    let all_ok = ml_ok && slh_ok && ml_rand && slh_rand;
    println!(
        "ML-DSA  fixed:{} random:{}    SLH-DSA  fixed:{} random:{}",
        yn(ml_ok),
        yn(ml_rand),
        yn(slh_ok),
        yn(slh_rand)
    );
    if !all_ok {
        std::process::exit(1);
    }
}

fn yn(ok: bool) -> &'static str {
    if ok {
        "clean"
    } else {
        "FAIL"
    }
}
