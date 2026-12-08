# Post-quantum signature verifier vetting harness

Vets the candidate Rust verifier crates for the Clarity `ml-dsa-*-verify` and
`slh-dsa-*-verify` builtins. For each scheme it runs independent implementations
against the official NIST ACVP known-answer vectors, against each other
(differential), and against malformed input.

Crates under test:

ML-DSA (FIPS 204):

- RustCrypto `ml-dsa` 0.1.2 — leaning reference
- IntegrityChain `fips204` 0.5.0 — independent second implementation
- Cryspen `libcrux-ml-dsa` 0.0.12 — formal-verification lineage (partial; see caveats)

SLH-DSA (FIPS 205):

- RustCrypto `slh-dsa` 0.2.0 — leaning reference
- IntegrityChain `fips205` 0.5.0 — independent second implementation
- `oqs-native-slh-dsa` 0.16.0 — third oracle (pure-Rust port of slhdsa-c / liboqs; a different lineage from the two above)
- (libcrux and aws-lc-rs have no SLH-DSA)

## Run

```sh
mkdir -p vectors
# official NIST ACVP ML-DSA sigVer vectors
curl -sSL -o vectors/ml-dsa-sigver.json \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json
# official NIST ACVP SLH-DSA sigVer vectors
curl -sSL -o vectors/slh-dsa-sigver.json \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json
cargo run --release
```

The process exits non-zero if any check fails, so it drops into CI as-is.

## What it checks

For each scheme:

1. Conformance: for every NIST ACVP sigVer vector on the pure/external interface,
   each crate returns the NIST-expected accept/reject.
2. Differential: all crates return the same result on every vector.
3. Malformed input: wrong-length keys and signatures, a flipped bit, and all-zero
   and all-0xFF buffers must all be rejected, and no crate may panic.
4. Randomized differential: generate fresh keypairs, sign random messages under random
   contexts, and require every crate to accept the valid signature and reject a one-bit
   tampered one. This covers inputs the fixed NIST set does not, where there is no
   precomputed answer and independent agreement is the whole assurance. Signatures come
   from fips204 (ML-DSA) and fips205 (SLH-DSA); the point is that the other, independent
   crates agree.

Only the pure / external interface is tested (no pre-hash, external signature format),
which is what the SIP targets. For SLH-DSA, only the SHA-2 "s" parameter sets
(128s/192s/256s) are checked, which are the sets the SIP proposes. The context string
from each vector is passed through, so this exercises the full FIPS 204 / FIPS 205
verify path.

## Results (2026-12-08)

ML-DSA:

- Conformance: 45/45 vectors for all three crates (15 each for ML-DSA-44/65/87). No mismatches.
- Differential: all three agree on every vector.
- Malformed input: 10 cases x 3 crates, 0 panics, 0 false accepts.

SLH-DSA:

- Conformance: 42/42 vectors for all three crates (14 each for SLH-DSA-SHA2-128s/192s/256s). No mismatches.
- Differential: all three agree on every vector.
- Malformed input: 10 cases x 3 crates, 0 panics, 0 false accepts.

Randomized differential (inputs beyond the NIST set):

- ML-DSA: 36 fresh keypair/message/context triples; every crate accepted the valid
  signature and rejected the one-bit-tampered one.
- SLH-DSA: 9 triples; same result across all three crates.

All implementations conform to the NIST vectors, agree with each other on the
pure/external verify path, agree on randomly generated signatures, and reject malformed
input cleanly.

## Caveats and next steps

- This is conformance and differential testing, not a security audit. None of these
  crates has been independently audited.
- SLH-DSA's third oracle (`oqs-native-slh-dsa`) is a pure-Rust port of slhdsa-c / liboqs,
  so it is a different lineage from RustCrypto `slh-dsa` and `fips205` (a genuine third
  independent codebase), but it is a port and less battle-tested than the other two. For
  maximum independence a C oracle via FFI (OpenSSL 3.5, or slhdsa-c directly) is stronger;
  it was left out here to keep the harness pure-Rust and buildable without a C toolchain.
- The NIST ACVP functional set is small (15 ML-DSA / 14 SLH-DSA vectors per parameter
  set); the randomized differential pass covers inputs beyond it. Strengthen further with
  the C2SP Wycheproof vectors and the CCTV accumulated tests, and raise the randomized
  iteration counts (currently 12 ML-DSA / 3 SLH-DSA per set; SLH-DSA signing is slow).
- Constant-time behavior is intentionally not tested: verification handles only public
  inputs (fips204/fips205 docs both note verify "uses only public data" and make no
  constant-time claim). That concern belongs to the wallet-side signing library.
- Only the SHA-2 "s" sets and the pure/external interface are covered, matching the SIP.
  If the SIP adds the SHAKE sets, the "f" variants, or the pre-hash interface, extend the
  parameter list and the dispatch the same way.
- libcrux's formal verification is partial (top-level verify/sign/encode are admitted,
  not verified) and had verify-path bugs fixed in 2026. It agrees here, but that history
  is why it is a cross-check, not the reference. It covers ML-DSA only.
- aws-lc-rs (AWS-LC) is worth adding as a verified fourth cross-check for ML-DSA. Since
  AWS-LC v5.10.0 its ML-DSA is `mldsa-native`, the most thoroughly formally-verified
  implementation available (CBMC over the C, HOL-Light / s2n-bignum over the assembly,
  secret-independent-timing proofs), and the Rust API stabilized in aws-lc-rs 1.18.0
  (`ML_DSA_44/65/87` in `aws_lc_rs::signature`). Tradeoffs for a consensus node: it is
  C-plus-assembly behind Rust bindings rather than pure Rust, so it adds a cmake/C build
  surface that every operator must build identically; it has no SLH-DSA; and its FIPS
  140-3 validation is submitted, not yet granted.

## Recommendation

The library decision is two decisions, not one.

First, the consensus build. Ship a single pure-Rust family that covers both ML-DSA and
SLH-DSA, not aws-lc-rs. The on-chain verifier runs on public inputs only, so aws-lc-rs's
constant-time guarantee buys nothing here, and its formal-verification correctness
guarantee is largely overlapped by the conformance and differential testing this harness
already does, while its costs are permanent: a BoringSSL-scale cmake/C build that every
node operator must reproduce bit-for-bit, and no SLH-DSA, which splits the stack.
aws-lc-rs / `mldsa-native` stays documented as the upgrade path if the project later
decides its whole-input-space correctness proof outweighs that, but it is not the default.

Second, which pure-Rust family. RustCrypto (`ml-dsa` + `slh-dsa`) and IntegrityChain
(`fips204` + `fips205`) are both conformant, pure Rust, and cover both schemes, and
neither is audited. This one is close. The lean is to compile RustCrypto into the node
and keep fips204/fips205 as the differential oracle in CI: correctness is gated by this
harness (conformance, differential, fuzz) regardless, so the shipped crate's multi-year
maintenance story matters more than its own test suite, and the oracle is where fips's
broader corpora (ACVP, Wycheproof, CCTV) earn their keep. It could flip on which crate
integrates more cleanly into the builtin. That is a decision for the SIP memo.

libcrux is not in the ship plan. It has no SLH-DSA and its verify path had correctness
bugs fixed in 2026. At most it is an additional ML-DSA cross-check.

What makes shipping an unaudited crate defensible is this harness running in CI against
the pinned versions: conformance, differential against the oracle, and malformed-input
fuzz, so a regression or a cross-implementation disagreement fails the build. That is the
assurance story until an independent audit exists.
