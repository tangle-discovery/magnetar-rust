# Root-only integration requirements

Candidate is a joint authenticated-fold extension under review. Full-system
security stays0, target120; tests do not establish adaptive extraction or FS
security. c309bb08b9af remains unresolved. No tuning follows from this repair.

Apply lower modules from the worker commit, then inspect c3-integration.patch.
It is generated from the exact original c3.rs hash in c3-patch-source.json.
Only upstream root applies/compiles it; this sandbox has never edited c3.rs.
The patch context check passes. It is not a tested C3 integration.

The patch replaces the three independent terminal openings with total::open,
and the complete three-opening decode/verify suffix with total::from_bytes /
total::verify. All witness/ROM/RAM0 reduction messages remain, without their
independent terminal proofs. One joint sum-check and one canonical Ligerito
terminal authenticate all three original roots. The new internal fold root is
committed before all row queries and is not a new independent witness oracle.
C3 cm_G stays the first32 section bytes; the new marker follows it. Prefix v3
binds the joint format and the actual shared terminal schedule before VS draws.
Use the new actual top-oracle-plus-terminal conditional query-union gate.

VK remains155bytes, with program_sha256/cm_ROM/cm_RAM0/geometry unchanged.
Preprocess now returns the exact packed vectors committed in that key: column-
major ROM bits and two initial RAM words per K. Historical returned views were
different polynomials and unused by C3. Preprocessing still accepts only Program.
Verification takes only Vk, public input/output/budget, proof; it receives no
program or static tables. Roots must be taken from Vk, never the proof.

Virtual-a dependency: current lower witness mapping still includes every real
segment as baseline did. Its owner must filter to direct segments and consume
virtual claims via source-faithful arguments. Carry only its residual committed
claims into reduce_witness / total::open; preserve unique component identities
and shared layout on both sides. No virtual claim is silently discarded here.
Root must merge virtual-a with these helper refactors, not run two pcs.rs forks.

After applying: cargo build --release --offline --locked; cargo test --release
--offline --locked -p mpcs; cargo test --release --offline --locked -p mprove;
bash scripts/selfcheck.sh. Run native.py and assess-native.py against the rebuilt
integrated binaries, including byte flip, wrong output, cross-program, stale
ROM/RAM0 roots. It denies reading the actual guest ELF, producer binary and
repo source with Landlock; the verifier directory contains no program and no
prover/preprocessor binary. The existing CWD-only selfcheck is a weaker control.
Run current-binding native relation falsifier and complete-prefix tests again
because the C3 transcript version changes. Rebind old proof-offset scripts to
new section framing; do not count an offset-parser failure as a rejection proof.

Outside review must settle the multi-oracle authenticated-fold extraction,
alpha/lambda/gamma isolation, query/proximity premise in the actual fields,
per-table batch/ring losses, one terminal Ligerito error, hash binding and full
ROM/QROM Fiat-Shamir theorem. Parameter-only union arithmetic is not that review.
