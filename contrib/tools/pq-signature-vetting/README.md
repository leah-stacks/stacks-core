# Post-quantum signature verifier vetting harness

Vets the ML-DSA (FIPS 204) verifier behind the Clarity `ml-dsa-*-verify`
builtins. It runs the verifier stacks-core ships and three candidate Rust crates
against the NIST ACVP known-answer vectors and the Wycheproof vectors, against
each other (differential), against randomly generated signatures, and against
malformed input.

This is testing over a finite set of inputs. It is useful evidence. It is not an
audit and does not replace one.

Verifiers under test:

- `stacks-common` wrapper (`stacks_common::util::mldsa`): the code the node
  ships for `ml-dsa-65-verify`, linked from this repository by path. ML-DSA-65 only.
- RustCrypto `ml-dsa` 0.1.2: the crate the wrapper is built on.
- IntegrityChain `fips204` 0.5.0: independent second implementation.
- Cryspen `libcrux-ml-dsa` 0.0.12: formal-verification lineage (partial; see caveats).

SLH-DSA was dropped from the builtin scope on 2026-12-11 to keep the first
release small. It could come back as a later add-on. The harness covers ML-DSA
only. Earlier SLH-DSA results (2026-12-08) are in this file's history.

## Run

```sh
# 1. Confirm the harness resolves the same ml-dsa dependency closure the node ships.
./check-shipped-closure.sh

# 2. Fetch the vectors at the pinned upstream commits and check their digests.
mkdir -p vectors && cd vectors
ACVP_COMMIT=c719d09ba78c58c8a2083f0967c23fafb2e088bc
WYCHEPROOF_COMMIT=cb2308fa39a7451e03405ef4796d62dc9924d82d
curl -sSL --fail -o ml-dsa-sigver.json \
  "https://raw.githubusercontent.com/usnistgov/ACVP-Server/${ACVP_COMMIT}/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json"
for set in 44 65 87; do
  curl -sSL --fail -o "wycheproof-mldsa-${set}-verify.json" \
    "https://raw.githubusercontent.com/C2SP/wycheproof/${WYCHEPROOF_COMMIT}/testvectors_v1/mldsa_${set}_verify_test.json"
done
sha256sum --check --strict ../vectors.sha256
cd ..

# 3. Run.
cargo run --release --locked
```

The process exits non-zero if any check fails. The `Checks: PQ Signature Vetting`
workflow runs these same three steps.

## Keeping the harness tied to the shipped code

A standalone harness can pass while testing something other than what the node
runs. Three things prevent that here:

- The harness links `stacks-common` by path and runs its wrapper as one of the
  verifiers, so a change to the wrapper is exercised directly.
- `ml-dsa` is pinned to the same exact version (`=0.1.2`) and features in
  `stacks-common/Cargo.toml` and in this crate's `Cargo.toml`.
- `check-shipped-closure.sh` fails if the workspace lockfile and this crate's
  lockfile resolve any crate in the `ml-dsa` dependency closure to different
  versions. It compares versions only. Feature flags on shared crates can still
  differ, because each lockfile unifies features across its own dependents.

The workflow triggers on changes to the wrapper, the builtin, the harness, and
the workspace `Cargo.toml`, `Cargo.lock` and `stacks-common/Cargo.toml`, so a
dependency-only update re-runs the vetting.

To upgrade `ml-dsa`: change the version in both manifests, update both
lockfiles, run the three steps above, and record the new results below.

## What it checks

1. NIST ACVP conformance: for every sigVer vector on the pure/external
   interface, each verifier returns the NIST-expected accept/reject.
2. Wycheproof conformance: the same for the Wycheproof `MlDsaVerify` vectors.
   These target known implementation bug classes: non-canonical hint encodings
   (reversed, repeated, too many, non-zero padding), infinity-norm violations,
   `UseHint`/`Decompose` boundary values, wrong-length keys and signatures, and
   over-long contexts.
3. Differential: every verifier that implements a parameter set returns the
   same result on every vector.
4. Malformed input, per parameter set: wrong-length keys and signatures, a
   flipped bit, and all-zero and all-0xFF buffers must all be rejected, and no
   verifier may panic.
5. Randomized differential: generate fresh keypairs, sign random messages under
   random contexts, and require every verifier to accept the valid signature and
   reject a one-bit-tampered one. Signatures come from `fips204`; the evidence is
   that the other, independent verifiers agree.

Only the pure/external interface is tested (no pre-hash), which is what the SIP
targets. The context string from each vector is passed through.

## Results (2026-12-16)

Vectors: ACVP-Server `c719d09b`, Wycheproof `cb2308fa`.

| Check | RustCrypto `ml-dsa` | `fips204` | `libcrux-ml-dsa` | `stacks-common` (shipped) |
| --- | --- | --- | --- | --- |
| NIST ACVP (15 per parameter set) | 45/45 | 45/45 | 45/45 | 15/15 |
| Wycheproof (180 + 210 + 241) | 631/631 | 631/631 | 631/631 | 210/210 |
| Randomized, valid accepted | 36/36 | 36/36 | 36/36 | 12/12 |
| Randomized, tampered rejected | 36/36 | 36/36 | 36/36 | 12/12 |

- Differential: no disagreements on any vector.
- Malformed input: 10 cases per parameter set, 0 panics, 0 false accepts.
- Dependency closure: matches the workspace lockfile.

## Caveats

- None of the three crates has been independently audited at the versions
  pinned here. Other ML-DSA implementations have been audited (for example
  Quantus's `qp-rusty-crystals`, by Neodyme); they were not assessed as
  candidates for this builtin.
- The corpora are small next to the input space: 15 NIST vectors and about 200
  Wycheproof vectors per parameter set, plus 12 random triples per set. Raising
  the randomized iteration count and adding the CCTV accumulated tests would
  strengthen this.
- The harness runs ML-DSA-44 and ML-DSA-87 through the candidate crates only.
  The shipped wrapper implements ML-DSA-65; add each new parameter set to
  `shipped_verify` when the node gains it.
- Constant-time behavior is not tested. Verification handles only public
  inputs, so that concern belongs to the wallet-side signing library.
- libcrux's formal verification is partial (top-level verify/sign/encode are
  admitted, not verified) and its verify path had bugs fixed in 2026. It agrees
  here, but that history is why it is a cross-check and not the reference.
- aws-lc-rs is not in the harness. Since AWS-LC v5.10.0 its ML-DSA is
  `mldsa-native`, which has the most extensive formal verification of the
  implementations considered (CBMC over the C, HOL Light / s2n-bignum over the
  assembly). It would be a strong fourth cross-check. It needs a cmake/C
  toolchain, which is why it was left out of a pure-Rust tool.

## Library recommendation

Open, for the SIP memo to decide. The current lean is to compile RustCrypto
`ml-dsa` into the node and keep `fips204` and `libcrux-ml-dsa` as differential
oracles in CI.

The alternative is aws-lc-rs. Its formal verification covers the whole input
space, which no amount of vector testing in this harness does, so it offers
stronger correctness evidence than any pure-Rust option. Its cost for a
consensus node is the build: C and assembly behind Rust bindings, with a cmake/C
toolchain that every operator must reproduce. Its constant-time guarantee is not
relevant to on-chain verification, which sees only public inputs.

Between the pure-Rust crates, RustCrypto `ml-dsa` and `fips204` are both
conformant on every vector here and neither is audited. The lean toward
RustCrypto rests on maintenance outlook and on how cleanly it fits the wrapper,
not on a difference this harness can measure.

An independent audit of the pinned `ml-dsa` release is being pursued separately.
Until one exists, the node would be shipping an unaudited verifier, and this
harness is the mitigation for regressions and cross-implementation
disagreements, not a replacement for that audit.
