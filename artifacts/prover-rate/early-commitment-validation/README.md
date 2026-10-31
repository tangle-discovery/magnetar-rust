---
kind: evidence
---
# Independent early commitment validation

Runtime actor s0:s5 resumes original profiler s0:s0 under lead receipt spawn_worker#19,
continuity:resume, sequence2. The materialized sandbox is sandbox-34bbe5cbbc35,
hostname19b3f3888c04, with a new native session. Runtime role continuity is
confirmed; original-box/native-session continuity is not. See continuity.json.
No descendants were created. Original frozen artifacts at41606eab60bfbb31c15ff53a900c67cce87b2ec5
and stage-profile pages are unchanged. Copies live in baseline-bundle/.

The suite was registered against actual native baseline proofs before a repaired
candidate was available. It parses the 16-byte MAGP v1 header and ten bounded
length-prefixed sections. For the preserved T20 proof, Mosaic starts at346660;
its first32bytes are cm_G. Same-shape probes retain the exact VS section hash,
all section lengths, and all unmodified proof bytes. The runner saves its full
registration before executing any native verifier, then retains argv, exits,
stdout, stderr, timing event names/order, and file hashes per case.

195 native baseline cases: honest accepts; all32cm_G byte flips reject after VS
completes; all32coordinated program-SHA/public-program mutations accept; both
same-bucket retired mutations and all8same-length output-byte mutations reject
after VS; all32input-byte mutations reject before VS completes. All32ROM-root
and32RAM0-root flips reject after VS. Root/entry/header/output/input/key probes,
9other proof-section flips and5malformed wire controls are retained. Structural
and semantic guards and shape changes are categorized separately: their early
rejections do not establish first-challenge binding. The coordinated key mutation
is identity integrity evidence, not a forgery against an honestly generated key
for a different program. See summary.json and baseline-registered/report.json.

The baseline suite deliberately fails the repaired phase criterion. The decisive
negative-control command from repo/ is:

```bash
python3 artifacts/prover-rate/early-commitment-validation/probe.py --mode baseline --source-ref 9a945f651e3b2f2e1b1e78901c497ea10b9872e5 --out artifacts/prover-rate/early-commitment-validation/rerun-baseline --sweep
```

It exits0 only when honest acceptance, late cm_G rejection and coordinated
identity acceptance are observed with the calibrated honest prerequisite;
stdout ends BASELINE_DEFICIENCY_CALIBRATED. This is a successful deficiency
calibration, never repaired acceptance. The output directory must be new.
restore-baseline.py reconstructs the copies from immutable git objects and
checks known original hashes without writing the original artifact path.

The evaluator accepts the captured honest receipt and rejects eight degraded
receipt variants, including missing runs/streams, fabricated events and NaN
timing. A separate actual native /usr/bin/false control exits1 on all43cases,
including honest, and the suite returns CANDIDATE_NATIVE_PHASE_FAIL. No
always-reject target can satisfy the honest prerequisite. These scorer canaries
are separate from the real ELF proof runs; they are not proof substitutes.

Rust1.90.0/LLVM20.1.8 was restored after the initial cargo-not-found127 and a
wrong-path127. Offline locked release build and scripts/selfcheck.sh14/0/0 pass.
Rebuilt native verifier SHA2569044ebb81534943d744ea0dd3bf40fff93d6dc3198bf2d4e602b95e4b90a0e37
matches the original verifier. No production source changed. A fresh ordinary
Fibonacci ELF/seed preprocess/prove/verify completed, and an independent wrapping
integer recurrence checked output aa50760bc547a336; proof478396B. This is a small
mandatory validation scenario, not another baseline resource profile. The actual
host is Intel i9-9900K, affinity0-15, eight-CPU quota,16GiB cgroup. Exact compiler,
native binaries, input, command, source and host receipts are in provenance.json,
fresh-baseline/honest-report.json and the per-case registration files.

For a repaired candidate, first build/check the exact source and generate its
own honest native fixture. Do not pair an old proof with the new verifier:

```bash
cargo build --release --offline --locked
bash scripts/selfcheck.sh
python3 artifacts/prover-rate/early-commitment-validation/make-honest.py --source-ref CANDIDATE --out artifacts/prover-rate/early-commitment-validation/candidate-honest
python3 artifacts/prover-rate/early-commitment-validation/probe.py --mode candidate --source-ref CANDIDATE --bundle artifacts/prover-rate/early-commitment-validation/candidate-honest --verifier target/release/magnetar-verify --out artifacts/prover-rate/early-commitment-validation/candidate-probes --sweep
```

Every source-ref must resolve, and the working production paths must match it.
The last command must exit0 with CANDIDATE_NATIVE_PHASE_PASS, honest acceptance
and full timing stages, all mutations rejecting, and every schema-preserving
prefix mutation rejecting without a completed v_verify_vs marker. Absence of the
marker alone is insufficient for cryptographic acceptance: independently review
the compiled source, its structural guards, and the marker after verify_vs.
Actual first-challenge sensitivity and source order remain required candidate
audits. Full hidden acceptance and security derivation remain root-owned.

Read-only source inspection of C3 27d3e2c and PCS d6ce20b corroborates the proposed
domain magnetar-m3-c3-early-v1, canonical VK/actual PCS geometry/input/output/header/
cm_G helper, the identical prover/replay/verifier prefix, challenge-free PCS
preparation and reuse of the prepared matrix. Those are source observations.
The C3 checkpoint is reported build-blocked on missing size-owned
memwire::build_twist_aux. No integrated repaired candidate has been tested here;
ask the lead to announce the exact integrated commit once that helper is present.
No production repair or global gap edits were made by this validator.

c309bb08b9af remains unresolved. No tuning, cross-machine speedup, complete
soundness result or root acceptance submission is claimed.
