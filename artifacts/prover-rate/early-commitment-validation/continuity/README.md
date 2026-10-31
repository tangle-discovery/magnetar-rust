---
kind: evidence
---
# Isolated adjacent-state and PCS seam

Lead steer4ba92f3d-1a3a-4bfb-9fd4-101a1a31d543 requested independent broken-cycle
authentication probes and actual execution attestation. No production source
changed; this experiment imports byte-identical root state_continuity.rs from
1de9f93a538baecb5e50b6c9f39d02a7f3a5dced and PCS owner source from
d6ce20b9ce6c12d7468d78ffab8ceeaa4937db31. The runner checks exact snapshot bytes
against git objects before compiling. Both are evidence inputs, not forked
production implementations. The external harness supplies diagnostic-only
tmark/rmark callbacks because the original callbacks are crate-private.

From repo/, with Rust1.90.0 on PATH:

```bash
cargo build --release --offline --locked
bash scripts/selfcheck.sh
python3 artifacts/prover-rate/early-commitment-validation/continuity/run-seam.py --out artifacts/prover-rate/early-commitment-validation/continuity/rerun
```

The output directory must be new. The last command compiles a native executable
against the existing shared field/hash/transcript/sumcheck/PCS dependencies,
records all rlib/source/binary hashes and argv, and invokes seven scenarios.
Expected final stdout is ISOLATED_CONTINUITY_PCS_SEAM_PASS with exit0. This is an
isolated conditional module test, never whole-C3/120-bit/hidden acceptance.

The fixture has16cycles, a_rom6, width=a_rom+33=39, trusted initial entry17.
The bit-valued witness contains StateIn and StateOut words at their actual layout
columns, with all other components zero. One actual Mosaic commitment is prepared
and bound before the continuity module samples its points. The module returns
points in cycle-first order; the actual committed tables require column-first
order. The harness rotates the two claims and authenticates them with the real
prepared Mosaic opening and verifier. All448codec bytes roundtrip; both field
limbs are live. See run2/registration.json, run2/report.json and run2.log.

case | standalone module | actual PCS | observation
--- | --- | --- | ---
honest, rotated claims | accepts | accepts | positive control
unrotated claim points | accepts | rejects | point order matters
fixed StateIn[7] broken | accepts claimed unbroken chain | rejects | fixed commitment authenticates the real words
fixed StateOut[7] broken | accepts claimed unbroken chain | rejects | adjacent output link authenticates
wrong initial entry | rejects | not reached | trusted initial parameter matters
high-limb message flip | rejects | not reached | no truncation of this message
omit both state claims | accepts | accepts | deliberately deficient caller control

Direct proving of each broken committed trace also rejects the sampled relation.
The omission control intentionally substitutes redundant valid zero-component
claims for BOTH required state claims. It exposes that a standalone relation or
PCS claim-count guard cannot authenticate omitted polynomials. It is not a
forgery of an integrated C3 proof. Final C3 must feed both returned claims through
the rotation and PCS verifier, bind the initial value to trusted VK entry, and
carry the canonical state_section envelope. Those integration checks remain
pending the announced full candidate. No global gap or production repair was
made here; the root owns full hidden acceptance and security closure.

Initial external compile failures (private diagnostic callbacks and panic=unwind
against panic=abort release libraries) are preserved in build.json and run1/.
The successful native compile uses -C panic=abort; no check was relaxed.

Identity evidence is ../identity-attestation.json. All17 mounts match frozen
inputs and all3skills match canonical mounts. Runtime receipt#19 confirms role
continuity s0:s5 of s0:s0, sequence2. Native branch/hostname/session are fresh;
`tangle --json use` reports no active sandbox. Supplied subscription/model profile
hashes are verified; executed backend/model/account routing remains UNKNOWN.
The local native CLI/action receipts are observed. Credentials were not read.

Original baseline artifacts are untouched. c309bb08b9af remains unresolved;
there is no tuning, cross-machine speedup or root acceptance claim.
