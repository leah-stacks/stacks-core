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

//! Vetting harness for the Rust post-quantum signature verifier crates.
//!
//! Covers ML-DSA (FIPS 204), the scheme in the Clarity `ml-dsa-*-verify` SIP:
//! RustCrypto `ml-dsa`, IntegrityChain `fips204` and Cryspen `libcrux-ml-dsa`,
//! plus the verifier stacks-core actually ships: the `stacks-common` wrapper
//! behind the `ml-dsa-44-verify`, `ml-dsa-65-verify` and `ml-dsa-87-verify`
//! builtins, linked from this repository by path.
//!
//! It runs the verifiers against:
//!   1. the official NIST ACVP sigVer known-answer vectors (conformance),
//!   2. the Wycheproof ML-DSA verification vectors, which target known
//!      implementation bug classes (hint encoding, norm bounds, boundary cases),
//!   3. each other, vector by vector (differential testing),
//!   4. malformed inputs (must reject, never panic),
//!   5. freshly generated keys and signatures (randomized differential).
//!
//! Only the pure / external interface is used, which is what the SIP targets.
//!
//! This is evidence from a finite set of inputs. It is not an audit and does
//! not replace one.

use serde_json::Value;
use std::collections::BTreeMap;

/// A verifier: `(param_set, pk, message, context, signature) -> accepted`.
type VerifyFn = fn(&str, &[u8], &[u8], &[u8], &[u8]) -> bool;

// ========================= ML-DSA (FIPS 204) =========================

// ---- RustCrypto ml-dsa ----
fn rustcrypto_verify<P: ml_dsa::MlDsaParams>(
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> bool {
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
        "ML-DSA-44" => go!(
            ml_dsa_44,
            MLDSA44VerificationKey,
            MLDSA44Signature,
            1312,
            2420
        ),
        "ML-DSA-65" => go!(
            ml_dsa_65,
            MLDSA65VerificationKey,
            MLDSA65Signature,
            1952,
            3309
        ),
        "ML-DSA-87" => go!(
            ml_dsa_87,
            MLDSA87VerificationKey,
            MLDSA87Signature,
            2592,
            4627
        ),
        _ => false,
    }
}

// ---- stacks-common (the verifier stacks-core ships) ----
/// The production wrapper behind the Clarity `ml-dsa-NN-verify` builtins, one
/// entry point per parameter set. It is the same source file the node compiles,
/// so a change to the wrapper or to its pinned `ml-dsa` release is exercised
/// here and not only an adapter that resembles it.
fn shipped_verify(param: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use stacks_common::util::mldsa;
    match param {
        "ML-DSA-44" => mldsa::mldsa44_verify_bool(pk, msg, sig, ctx),
        "ML-DSA-65" => mldsa::mldsa65_verify_bool(pk, msg, sig, ctx),
        "ML-DSA-87" => mldsa::mldsa87_verify_bool(pk, msg, sig, ctx),
        _ => false,
    }
}

// ============================= harness =============================

/// One verifier under test and the parameter sets it implements.
struct Verifier {
    name: &'static str,
    verify: VerifyFn,
    params: &'static [&'static str],
}

impl Verifier {
    fn supports(&self, param: &str) -> bool {
        self.params.contains(&param)
    }
}

const ALL_PARAMS: &[&str] = &["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

/// `(param_set, pk, message, context, signature)`
type Case = (String, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Conformance and differential bookkeeping shared by the fixed-vector corpora.
struct Tally {
    conf_ok: Vec<usize>,
    conf_tot: Vec<usize>,
    per_set: BTreeMap<String, usize>,
    mismatches: Vec<String>,
    disagreements: Vec<String>,
    /// First valid vector seen for each parameter set, used as the fuzz base.
    base_valid: BTreeMap<String, Case>,
}

impl Tally {
    fn new(verifiers: &[Verifier]) -> Self {
        Tally {
            conf_ok: vec![0; verifiers.len()],
            conf_tot: vec![0; verifiers.len()],
            per_set: Default::default(),
            mismatches: vec![],
            disagreements: vec![],
            base_valid: Default::default(),
        }
    }

    /// Run one vector through every verifier that implements `param`.
    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        verifiers: &[Verifier],
        param: &str,
        id: &str,
        expected: bool,
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) {
        *self.per_set.entry(param.to_string()).or_default() += 1;

        let results: Vec<(usize, bool)> = verifiers
            .iter()
            .enumerate()
            .filter(|(_, v)| v.supports(param))
            .map(|(i, v)| (i, (v.verify)(param, pk, msg, ctx, sig)))
            .collect();

        for &(i, got) in &results {
            self.conf_tot[i] += 1;
            if got == expected {
                self.conf_ok[i] += 1;
            } else {
                self.mismatches.push(format!(
                    "{} {}: {} returned {}, expected {}",
                    param, id, verifiers[i].name, got, expected
                ));
            }
        }
        if !results.windows(2).all(|w| w[0].1 == w[1].1) {
            let detail: Vec<String> = results
                .iter()
                .map(|&(i, r)| format!("{}={}", verifiers[i].name, r))
                .collect();
            self.disagreements.push(format!(
                "{} {}: {} (expected {})",
                param,
                id,
                detail.join(" "),
                expected
            ));
        }
        if expected && !self.base_valid.contains_key(param) {
            self.base_valid.insert(
                param.to_string(),
                (
                    param.to_string(),
                    pk.to_vec(),
                    msg.to_vec(),
                    ctx.to_vec(),
                    sig.to_vec(),
                ),
            );
        }
    }

    /// Print the conformance and differential results. Returns true if clean.
    fn report(&self, title: &str, expected_by: &str, verifiers: &[Verifier]) -> bool {
        println!("=== {} ===", title);
        print!("vectors per parameter set:");
        for (k, v) in &self.per_set {
            print!("  {}={}", k, v);
        }
        println!("\n");
        println!(
            "Conformance (returns the {}-expected accept/reject):",
            expected_by
        );
        for (i, v) in verifiers.iter().enumerate() {
            println!("  {:28}  {}/{}", v.name, self.conf_ok[i], self.conf_tot[i]);
        }
        let conf_clean = self.mismatches.is_empty();
        if conf_clean {
            println!("  -> no conformance mismatches");
        } else {
            println!("  -> MISMATCHES:");
            for m in &self.mismatches {
                println!("     {}", m);
            }
        }

        println!(
            "\nDifferential (every verifier that implements the set agrees, vector by vector):"
        );
        let diff_clean = self.disagreements.is_empty();
        if diff_clean {
            println!("  -> all agree on every vector");
        } else {
            println!("  -> DISAGREEMENTS:");
            for d in &self.disagreements {
                println!("     {}", d);
            }
        }

        // A corpus that silently yields no vectors (moved file, changed schema)
        // must not read as a pass.
        let nonempty = self.per_set.values().sum::<usize>() > 0;
        if !nonempty {
            println!("  -> NO VECTORS WERE RUN");
        }
        conf_clean && diff_clean && nonempty
    }
}

fn load(path: &str) -> Value {
    let file = std::fs::File::open(path).unwrap_or_else(|e| panic!("open {}: {}", path, e));
    serde_json::from_reader(file).unwrap_or_else(|e| panic!("parse {}: {}", path, e))
}

fn hex_field(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or(""))
        .unwrap_or_else(|e| panic!("bad hex in {}: {}", key, e))
}

/// NIST ACVP sigVer: conformance + differential over the pure/external groups in
/// `path`, then fuzz malformed input for each parameter set. Returns true if clean.
fn run_acvp(title: &str, path: &str, verifiers: &[Verifier]) -> bool {
    let data = load(path);
    let groups = data["testGroups"].as_array().expect("testGroups");
    let mut tally = Tally::new(verifiers);

    for g in groups {
        if g["signatureInterface"].as_str() != Some("external")
            || g["preHash"].as_str() != Some("pure")
        {
            continue;
        }
        let param = g["parameterSet"].as_str().unwrap().to_string();
        if !ALL_PARAMS.contains(&param.as_str()) {
            continue;
        }
        for t in g["tests"].as_array().unwrap() {
            let id = format!(
                "tc{} ({})",
                t["tcId"].as_u64().unwrap(),
                t["reason"].as_str().unwrap_or("")
            );
            tally.record(
                verifiers,
                &param,
                &id,
                t["testPassed"].as_bool().unwrap(),
                &hex_field(t, "pk"),
                &hex_field(t, "message"),
                &hex_field(t, "context"),
                &hex_field(t, "signature"),
            );
        }
    }

    let fixed_clean = tally.report(title, "NIST", verifiers);
    let mut fuzz_clean = true;
    for param in ALL_PARAMS {
        let base = tally
            .base_valid
            .get(*param)
            .unwrap_or_else(|| panic!("no valid base vector for {}", param));
        fuzz_clean &= fuzz(verifiers, base);
    }
    fixed_clean && fuzz_clean
}

/// Wycheproof `MlDsaVerify` files: one file per parameter set, the public key on
/// the test group, an optional `ctx` per test. `result` is `valid` or `invalid`.
fn run_wycheproof(title: &str, files: &[(&str, &str)], verifiers: &[Verifier]) -> bool {
    let mut tally = Tally::new(verifiers);
    for (param, path) in files {
        let data = load(path);
        assert_eq!(
            data["algorithm"].as_str(),
            Some(*param),
            "{} is not a {} file",
            path,
            param
        );
        for g in data["testGroups"].as_array().expect("testGroups") {
            let pk = hex_field(g, "publicKey");
            for t in g["tests"].as_array().unwrap() {
                let expected = match t["result"].as_str().unwrap() {
                    "valid" => true,
                    "invalid" => false,
                    other => panic!("unhandled Wycheproof result {:?} in {}", other, path),
                };
                let id = format!(
                    "tc{} ({})",
                    t["tcId"].as_u64().unwrap(),
                    t["comment"].as_str().unwrap_or("")
                );
                tally.record(
                    verifiers,
                    param,
                    &id,
                    expected,
                    &pk,
                    &hex_field(t, "msg"),
                    &hex_field(t, "ctx"),
                    &hex_field(t, "sig"),
                );
            }
        }
    }
    tally.report(title, "Wycheproof", verifiers)
}

/// Throw malformed pk/sig at every verifier: all must reject, none may panic.
fn fuzz(verifiers: &[Verifier], base: &Case) -> bool {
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
    let active: Vec<&Verifier> = verifiers.iter().filter(|v| v.supports(param)).collect();
    let mut panics = 0;
    let mut false_accepts = 0;
    for (name, bad_pk, bad_sig) in &cases {
        for v in &active {
            let r = catch_unwind(AssertUnwindSafe(|| {
                (v.verify)(param, bad_pk, msg, ctx, bad_sig)
            }));
            match r {
                Ok(true) => {
                    false_accepts += 1;
                    println!("  !! {} ACCEPTED malformed input: {}", v.name, name);
                }
                Ok(false) => {}
                Err(_) => {
                    panics += 1;
                    println!("  !! {} PANICKED on: {}", v.name, name);
                }
            }
        }
    }
    println!(
        "  {} malformed cases x {} verifiers: {} panics, {} false accepts",
        cases.len(),
        active.len(),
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
// The fixed vectors have ground truth, so extra oracles add little there. The
// value here is on inputs the corpora do not cover: generate fresh keypairs, sign
// random messages under random contexts, and require every verifier to accept the
// valid signature and reject a one-bit-tampered one. Keypairs/signatures come from
// fips204; the evidence is that the *other*, independent verifiers agree.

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
fn ks_ml44(m: &[u8], c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    ml_ks!(ml_dsa_44, m, c)
}
fn ks_ml65(m: &[u8], c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    ml_ks!(ml_dsa_65, m, c)
}
fn ks_ml87(m: &[u8], c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    ml_ks!(ml_dsa_87, m, c)
}
fn randomized(
    title: &str,
    cases: &[(&str, KeygenSign)],
    verifiers: &[Verifier],
    iters: usize,
) -> bool {
    let mut rng = XorShift::new(0xA5A5_1234_DEAD_BEEF);
    let n = verifiers.len();
    let mut valid_ok = vec![0usize; n];
    let mut tamper_rej = vec![0usize; n];
    let mut tried = vec![0usize; n];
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

            let mut bad = sig.clone();
            let bit = rng.range(bad.len() * 8);
            bad[bit / 8] ^= 1 << (bit % 8);

            for (i, v) in verifiers.iter().enumerate() {
                if !v.supports(param) {
                    continue;
                }
                tried[i] += 1;
                if (v.verify)(param, &pk, &msg, &ctx, &sig) {
                    valid_ok[i] += 1;
                } else {
                    problems.push(format!("{}: {} REJECTED a valid signature", param, v.name));
                }
                if (v.verify)(param, &pk, &msg, &ctx, &bad) {
                    problems.push(format!(
                        "{}: {} ACCEPTED a tampered signature",
                        param, v.name
                    ));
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
    for (i, v) in verifiers.iter().enumerate() {
        println!(
            "  {:28}  valid accepted {}/{}   tampered rejected {}/{}",
            v.name, valid_ok[i], tried[i], tamper_rej[i], tried[i]
        );
    }
    if problems.is_empty() {
        println!(
            "  -> every verifier accepted each valid signature and rejected each tampered one"
        );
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
    let verifiers: &[Verifier] = &[
        Verifier {
            name: "RustCrypto ml-dsa",
            verify: rc_verify,
            params: ALL_PARAMS,
        },
        Verifier {
            name: "fips204",
            verify: fips_verify,
            params: ALL_PARAMS,
        },
        Verifier {
            name: "libcrux-ml-dsa",
            verify: libcrux_verify,
            params: ALL_PARAMS,
        },
        Verifier {
            name: "stacks-common (shipped)",
            verify: shipped_verify,
            params: ALL_PARAMS,
        },
    ];

    let acvp_ok = run_acvp(
        "NIST ACVP ML-DSA sigVer, pure/external interface",
        "vectors/ml-dsa-sigver.json",
        verifiers,
    );

    println!("\n{}\n", "-".repeat(64));

    let wycheproof_ok = run_wycheproof(
        "Wycheproof ML-DSA verify",
        &[
            ("ML-DSA-44", "vectors/wycheproof-mldsa-44-verify.json"),
            ("ML-DSA-65", "vectors/wycheproof-mldsa-65-verify.json"),
            ("ML-DSA-87", "vectors/wycheproof-mldsa-87-verify.json"),
        ],
        verifiers,
    );

    println!("\n{}\n", "-".repeat(64));

    let random_ok = randomized(
        "Randomized differential: ML-DSA (signer: fips204)",
        &[
            ("ML-DSA-44", ks_ml44),
            ("ML-DSA-65", ks_ml65),
            ("ML-DSA-87", ks_ml87),
        ],
        verifiers,
        12,
    );

    println!("\n{}", "=".repeat(64));
    let all_ok = acvp_ok && wycheproof_ok && random_ok;
    println!(
        "ML-DSA  acvp:{} wycheproof:{} random:{}",
        yn(acvp_ok),
        yn(wycheproof_ok),
        yn(random_ok)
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
