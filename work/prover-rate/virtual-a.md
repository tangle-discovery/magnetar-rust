---
kind: evidence
---
# Virtual consumer discharge — checked partial construction

virtual_discharge=UNKNOWN; reason=consumer audit pending

Source premise EXISTS in Magnetar revised2026-10-15 §§4.4,5.3–5.5. Construction
repair is required: active C3 still commits every nonpadding witness subcube and
does not feed the VS instances into its consumers. No120bit or performance gain
is claimed. Established security_bits remains0. Dispute c309bb08b9af is open;
two doublings remain two. Knowledge tools were absent during initial work and
became available at this check-in. Publication is now in progress; earlier exact
failed calls remain evidence of that interval, not a current service outage.

Actual sandbox `sandbox-f22a43e3f3f5`, independently confirmed by `tangle sandbox
get`; host546583d83e7f, AMD EPYC-Genoa/KVM,8CPU quota,16GiB, Rust1.90.0,
release opt3/thinLTO/4codegenunits. Branch
`runs/magnetar-rust-sandbox-20261101a/sandbox-f22a43e3f3f5` pushes only to the
configured `refs/disco/magnetar-rust-sandbox-20261101a/sandbox-f22a43e3f3f5`.
Started e27d918, descendant of07ebbc0. The CLI reports a bare sandbox with no
materialized profile. Effective model/provider/subscription route UNKNOWN;
mounted example configuration is not execution evidence. Initial skill/source
hashes are in [first check-in](../../artifacts/prover-rate/virtual-a/first-checkin.md)
and [provenance](../../artifacts/prover-rate/virtual-a/provenance-initial.json.md).

Observed Runtime actor is magnetar-rust-sandbox-20261101a:s0:s1. Parent admission
profile digest3a0a395769689fac042969a39aa36eac1c3995ec71510cd9802ca63f30cf143d
declares codex/openai/gpt-6.1-sol/xhigh/subscription; actual model/seat routing
remains UNKNOWN. The restored live ledger, lead integration contract and peer
totalpcs-a page were read before publication. Peer checked commit02f274e exposes
`pcs::total::reduce_witness(prepared, vs, stages, tr)` but still has the baseline
all-segment/first-match mapping. Our exact located residual interface below is
the required extension; no peer agreement or integrated repair is invented.

The two SIMD relations share the same bit-valued W. Binary coefficients are F2,
packing coefficients F128, while current VS and the new consumer arguments use
canonical F256 arithmetic and challenges. Both outer round messages precede the
shared instance draw; constraint-row draws are separate; six terminal values
precede alpha, then one shared inner sumcheck yields per-segment claims. Input VS
point order is `[instance, local-column]`. Consumers prove that exact point and
value, then return residual claims in each existing component's own order.

Actual coupled VS/consumer parameters (requested RV64I ceiling4096, not a claim
that the padded trace has4096rows):

|Guest|a_rom|logT|T|log_m|segment subcubes|reduction field|
|---|---:|---:|---:|---:|---:|---|
|Fibonacci|6|7|128|13|48|F256|
|hot-cell increment|5|5|32|13|48|F256|
|64-bit immediate shifts|11|11|2048|13|47|F256|

The coupled probe executes the real guest, builds both shared SIMD relations,
verifies Virtual Spartan, then proves each of its11 virtual point/value
instances using the new consumers. All33 honest instances pass exact residual
checks against source tables; all33 changed-value instances reject. Shout,
memory and state commitments are still simulated by exact source-data checks
in this diagnostic: full C3/PCS composition remains pending. Exact argv,binary,
ELF,seed and observed parameters are in
[VS continuation provenance](../../artifacts/prover-rate/virtual-a/checked/vs-provenance.json.md).

Full modified files mirror repository paths under the owned
`artifacts/prover-rate/virtual-a/code/` prefix, including
[consumer adapters](../../artifacts/prover-rate/virtual-a/code/crates/mprove/src/virtual_discharge.rs.md),
[pullback reductions](../../artifacts/prover-rate/virtual-a/code/crates/mprove/src/virtual_pullback.rs.md)
and [actual VS probe](../../artifacts/prover-rate/virtual-a/code/crates/mprove/examples/virtual-vs-probe.rs.md).
Canonical PCS ownership remains with totalpcs-a; no shared PCS module is edited
by this worker. Its `reduce_witness` stage API must accept exact source-location
resolution, rather than selecting the first `(code, dimension)` match.

|Virtual segment|Implemented claim-taking consumer|Residual targets|
|---|---|---|
|Pc,Fetch|Shout linear lookup/address identities|existing OHF, key ROM|
|Rs1v,Rs2v,Rdv|existing Twist I2/I3/I1 at incoming point|OH components, IncRegs; effective-port obligations|
|RamR,RamWv|existing Twist at incoming point|OH components, IncRam, key RAM0; effective-address obligations|
|RamWa|27-bit word-address to aligned byte-address identity|existing write OH components|
|ShiftOut|existing RouterShift at incoming point|Rs1v and Fetch selectors, consumed by Twist/Shout|
|StateIn,StateOut|initial-state plus strict/inclusive IncState prefix identity|existing direct IncState|

CPU address-link sumchecks now bind all Twist address obligations to the
R1CS-bound Fetch/Alu/Flags expressions, including ECALL ports, temporary writes,
and LOAD/STORE effective addresses. Fetch residuals still require Shout. Shout's
OHF exact-one obligation reuses existing F256 collision/nonempty proofs. No new
consumer function creates a commitment or implements a field/hash/transcript/PCS.

The real-trace falsifier exposed a decisive interface issue: Alu has two
subcubes with the same segment code and dimension. The residual interface to
totalpcs-a is therefore canonical `mpoly::VirtualClaim` plus derived public
`WitnessLocation { start, log_columns }`, carried in `LocatedClaim`. The PCS owner
must resolve that exact location to the committed component index. Current
first-match stage mapping cannot be reused for these Alu requests. Missing,
incorrect or virtual locations reject at the new terminal boundary. Details and
the exact API are in [integration plan](../../artifacts/prover-rate/virtual-a/integration-plan.md).

Checked kit: locked offline release build; mspartan tests;87 native consumer and
boundary scenarios;3 real guest traces, each5 honest address sequences and10
mutations; native C3 honest Fibonacci,21 binding rejections and9 VS/consumer
mutations; selfcheck14/14 with0skips. Independent scorers read frozen stdout as
data and reject degraded/missing/NaN/report-only canaries. The first point adapter
used the wrong address-bit point and the first Alu adapter lost subcube identity;
both failed diagnostics are retained alongside their corrections. Harness
failures from stale JSON/framing and one missing guest path are retained too.

Native C3 checks run the incumbent assembly: they do not establish virtual
discharge. Every new consumer remains conditional on root integration and final
PCS authentication. The focused [c3 patch](../../artifacts/prover-rate/virtual-a/c3-value-points.patch.md)
passes `git apply --check`, is intentionally unapplied, and is only an intermediate
point-wiring step. Root alone must install the full proof queue, reject every
virtual component in the actual early G builder, use the located residuals, retain
compact key/program-free verification and statement binding, and combine all
remaining openings through totalpcs-a's one total evaluation argument.

Rerun from repo root:

```sh
python3 artifacts/prover-rate/virtual-a/run_checks.py
python3 artifacts/prover-rate/virtual-a/run_vs_checks.py
```

The final source/binary/ELF/seed/argv/hardware/quota capsule is
[checked/provenance.json](../../artifacts/prover-rate/virtual-a/checked/provenance.json.md);
per-command exits,CPU,wall and kernel peakRSS are in
[commands.json](../../artifacts/prover-rate/virtual-a/checked/commands.json.md).
This is a diagnostic, not a benchmark or end-to-end soundness certificate.
Conditional error charges and the remaining proof-composition obligations are
explicit in the integration plan. Required gaps continue to gate tuning.

All native output bytes (including proofs,keys,seeds and failed probe routes) are
frozen in [native-output-capsule.tar.xz](../../artifacts/prover-rate/virtual-a/native-output-capsule.tar.xz.md)
with a [per-file hash manifest](../../artifacts/prover-rate/virtual-a/native-output-capsule-manifest.json.md).
`python3 artifacts/prover-rate/virtual-a/recheck_frozen.py` extracts inert data,
checks every byte digest and independently recomputes the consumer,real-trace,
C3 and selfcheck verdicts. The [frozen verdict](../../artifacts/prover-rate/virtual-a/frozen-verdict.json.md)
does not run any delivered proof or report as code. Full modified Rust and
scripts plus evidence pages are staged by `stage_knowledge_pages.py` under the
workspace's `knowledge-proposals/`; restored Knowledge calls have acknowledged the initial130 pages.

The earlier80-case consumer snapshot and its157 checked source files match immutable code
commit `b5348a3f7fe9bfa0079f92300e95832b37042682`, as recorded by
[commit binding](../../artifacts/prover-rate/virtual-a/checked-commit-binding.json.md).
That initial VS continuation changed only its native probe/checker and evidence.
The new direct-geometry helper follow-up is source-bound by the refreshed checked capsule.

The current follow-up adds deterministic direct-only witness geometry and an
exact resolved-claim seam, without editing canonical PCS modules:

```rust
direct_witness_subcubes(&Layout) -> Vec<marith::layout::Subcube>;
direct_witness_geometry(&Layout) -> Vec<CommittedGeometry>;
partition_vs_claims(&Layout, &[VirtualClaim])
    -> Result<(Vec<LocatedClaim>, Vec<VirtualClaim>), String>;
resolve_final_residuals(&Layout, &[LocatedClaim], &[CommittedGeometry])
    -> Result<Vec<(usize, Vec<F256>, F256)>, String>;
```

The final tuple is the canonical Mosaic input. It rejects a duplicated
component identity, preserves original public source locations for direct VS
claims, and rejects virtual components in the committed inventory even when
no claim targets them. All87 native consumer/boundary cases pass. The actual VS
probe now also resolves and checks every direct subcube against its source data
on all3 real guests. Totalpcs-a/root must route these tuples into the canonical
batch/ring-switch reduction and use the selector in the actual G builder.
The first130 evidence/code pages were acknowledged by Knowledge; updated helper
code and this interface follow-up are being published with fresh digest checks.
