---
kind: result
evidence_artifacts: ["pages/magnetar-rust-sandbox/benches/ecout-field-ledger.rs.md", "pages/magnetar-rust-sandbox/benches/ecout-field-ledger.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/ecout-field-ledger/knowledge-rerun.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/ecout-field-ledger/mounts/inputs/claims.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/ecout-field-ledger/receipt.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/ecout-field-ledger/knowledge-replay.stdout.md"]
rerun_command: ["python3", "-c", "from pathlib import Path; p=Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/ecout-field-ledger/knowledge-rerun.py.md'); s=p.read_text().split('```python\\n',1)[1].rsplit('```',1)[0]; exec(compile(s,str(p),'exec'),{'__name__':'__main__','__file__':str(p)})"]
rerun_expect: "KNOWLEDGE_ECOUT_NATIVE_PASS bits64 rows4326 regs43 G43 geometries9; required_authentication=REJECT; full_system=0/120"
---
# Executable ECOUT authentication and conditional error gate

The delivered bench extracts current FULL verifier matrices and rejects a required-authentication claim. ECOUT's full a1 prestate read and unsigned range 1..8 remain construction gaps. All 64 EC_A1 columns have deterministic committed Alu placements, but only bits 0..3 occur in the matrices, through four `tape.len` rows; s2 references none. Commitment to Alu supplies no register 11 equality. Every missing path is explicit in `a1-paths.json`.

The actual native guest retires 73 instructions, uses 74 virtual cycles before padding and 128 trace rows, and emits 84 bytes. It exercises six input reads at offsets8,0,31,32,u64::MAX,8 and all eight legal output lengths. The extracted FULL system has 4296 s1 and 30 s2 rows; 553728 local matrix checks pass. These are host/local diagnostics, and cannot pass the cryptographic gate. Ten semantic scenarios cover random access, the exact retired ceiling, invalid full-width lengths, nonzero exit and unknown ECALL. Twelve degraded-evidence controls reject missing fields/rows/leaves or wrong arithmetic. The p3 parameter control rejects `unsupported Twist geometry`; it is not an accepted false-proof demonstration.

The p2 register verifier produces 43 leaf occurrences and 43 exact current-G mappings. Its 21 sumchecks have total permitted degree 663 at n7. Honest coefficient lengths sum 645; the ledger uses 663. Exact extracted verifier constructors and `round_degree` establish the caps. Fresh weighting/cycle/batch charges add147/q and collision-address charges54/(q-2), giving the conditional register subtotal810/q+54/(q-2), q=2^256. Fixed-before-challenge and knowledge-composition premises remain named. All 192 CPU column placements (a1 plus Tape128) are recorded separately from these 43 register leaves.

Thirty whole source files match retained source2b2a908759c1c9e8cad31d8b4a48e024160504ca. Nine native exported C3/PCS geometry cases reproduce the retained joint alpha-powers, lambda, gamma, sumcheck and single-terminal terms, including actual query clamps and shared terminal schedules. At n20,h20,a_rom6,logWordsRAM7 the accounted local bound remains8625/q+240/(q-2)+1/(q-1), with three partial query levels. This includes the existing Tape; it is not the proposed publicIO consumer's price. Per-round149/rho1/8, composed interactive error and concrete-adversary NI scenarios remain distinct.

Fixed-n p3 is hypothetical:43->57 stage claims, plus the prior `(29n+67)/q+18/(q-2)` register extrapolation. The125-predicate/137-unrolled-leaf local proposal and its `(4n+1)/q` conditional charge are also DESIGN. Actual expansion with p2 needs its own row/ROM/CPU/bridge/G/PCS reconstruction; no p3 delta is added to it. No new Consumer8 repair receipt was delivered here; inspected endpoint fc8ca547 remains the prior endpoint bench. Root owns shared integration, and Consumer8 owns the repair.

The gate preserves full Tape69/alloc128 consumption, same-point A-final affine reconstruction, unsigned offset-before-add, existing off-read ECIN, sequential counters and all adapter/local residual obligations in `required-links.json`. Tape309/q, nine-SC1652/q and Scan748/q+6/(q-2) remain excluded subtotals at the frozen n20,h20 comparator; lookup-only338 is obsolete. All exact q-fold files retain immutable eeab4e3 identities. Tape61bb34e1/b776cd79 and root7a3b293b's957404B e16 proof remain inherited unchanged-polynomial evidence, without a new timing or byte claim.

Run `python3 benches/ecout-field-ledger.py` for extraction; adding `--require-authentication` returns2. The fenced-page rerun rebuilds native code in a fresh RC5 worktree and checks both outcomes. Source/compiler/native ELF/rlib/guest/seed/hardware/quota receipts are retained. No full VM proof, e16/e20 proving/profile, kernel-operation timing claim or production source edit ran here.

All 14 affected required claims, including correctness-stream-copy, remain open. Full-system0/target120; c309bb08b9af, multi-oracle extraction, NI/compiler and ABI32vsproof30 stay open. RC5 b8dc4a93 remains NOT SOLVED: Keccak4096 did not halt at retired4096/virtualcap16777216; metrics unmeasured. Git publication status is reported separately in `git-push-state.json`; a rejected push is never described as published.

Runnable evidence:

- [native Rust bench](../../../benches/ecout-field-ledger.rs.md)
- [source-bound driver](../../../benches/ecout-field-ledger.py.md)
- [fenced-page rerun](knowledge-rerun.py.md)
- [canonical claims](mounts/inputs/claims.json.md)
- [receipt](receipt.json.md)
- [fresh rerun output](knowledge-replay.stdout.md)

Checked executable/source step `b18f897dd29a38b53dea0f52e1845bbdb118308e` was pushed successfully to `refs/disco/magnetar-rust-sandbox-20261101d/sandbox-c32710018e4f`; an exact read-only remote check matched it. The earlier2844c175 push rejection remains retained. The final receipt-only commit is reported in settlement.
