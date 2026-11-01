```json
[
  {
    "id": "cr-only-merkle-framing",
    "claims": [
      "outside-soundness-review"
    ],
    "evidence": "Historical ledger framing discussion below; its complete120bit assertion is superseded by magnetar.json security_bits0 and required gaps, not a current certificate. docs/SOUNDNESS.md row 15 and crates/mpcs/src/params.rs derive the full-proof 120-bit bound with the Merkle-binding step in the declared ROM/QROM framing (union over digest equations <= 2^-244.7; ledger target is knowledge error <= 2^-120 in the QROM, Fiat-Shamir via SHA-256). Under that declared model the row-15 union at the envelope corner is 9*((1+rho)/2)^149 = 2^-120.48 and the deployed worst shape is 2^-120.70, both clearing 2^-120. The strictly weaker CR-only framing ((opened rows)*2^-128) would give ~455*2^-128 = 2^-119.82 for multi-level proofs and clear 2^-120 only for single-partial-level proofs (fibonacci 169*2^-128 = 2^-120.58).  ENVELOPE EXTENSION (s9, 2026-10-21, docs/SOUNDNESS.md): the window is now n<=36 (R<=3 admitted at 34..=36, frozen R<=2 below); the row-15 union at the extended corner is 10*((1+rho)/2)^149 = 200.9*2^-128 = 2^-120.36 (still clearing 2^-120 with 0.36 bits of margin, S=149/rate 1/8 unchanged); the digest-equation union recomputed exactly is 149*(102+69+69) = 35,760 draws = 2^-240.9 (the earlier 2^-244.7 exponent was an arithmetic slip, same conclusion); under the CR-only framing the widened multi-level union at the corner is ~124k opened rows = 2^-111.1 \u2014 the declared gap GROWS with the extension; the ROM/QROM framing (the ledger's declared model) carries the claim unchanged. The framing choice is exactly what an outside soundness reviewer weighs, so it is declared here against outside-soundness-review (non-required, anchor proposed); the computed security-bits claim is parameter-level (S=149, rate=1/8 -> 123.68 bits/level by the section 6.1 unique-decoding bound) and unaffected.",
    "state": "open"
  },
  {
    "id": "paper-scale-prover-memory",
    "claims": [
      "rate-table3",
      "proof-verify-table2",
      "rate-opt-table8"
    ],
    "evidence": "UPDATED 2026-10-27 at rc12: THE 2^22 RUNG IS GREEN IN-BAND (the previously-open item): fibonacci-scale 2^22 true-trace 1,113.3 s / 13.925 GiB / 1,025,124 B / 50 ms verify (gate 1793093178) \u2014 was three in-band timeouts at rc5-class code; keccak-f1600 2^21 12.930 GiB (the 16 GiB class bar crossed with 3.1 GiB margin, gate 1793092385); fib 2^21 1,055.6 s / 13.77 GiB; stream-copy 2^21 1,289.2 s / 13.78 GiB. The memory program is complete through DIET#19 (all byte-identical; batteries green). What this gap still names is now only the ANCHOR-PROVISIONALITY of the Table-2/3/8 claims: the reference machine is undecided (commission: 'a number measured on a reference machine is provisional until Drew names that machine'), and our rates at the largest green rungs (1,046-2,082 cyc/s) remain 3,600-6,900x below the paper's anchors with the structural program on record (content-parity complete at 6,944 bits/row-equiv; kernel-parity K5 landed at rc11; round-count slimming unowned). Honest model finding (recorded, ledger-handed-off): the paper's ~6 GiB RSS at 2^22 is NOT reachable in the current representation (packed table g ~4.29 GiB at 2^21-row-equiv + digest tree ~2 GiB + one 12n scratch floor the open leg near 11-12 GiB at e22); going lower needs a witness/commitment representation change (root-level scope). Proof bytes flat in T (+2-7% per doubling) \u2014 succinctness never in question. Historical record: rc103-era every-2^20+-OOM (superseded 2026-10-26); rc10-era 2^22-three-timeouts (superseded this entry). Run d new inherited-source 2^20 diagnostic 2df1439 (production identical to root fcb98c5), independently rechecked at c0e6e04: 569.852846s elapsed,1965.432099s CPU,6846388KiB kernel peakRSS,905332B proof,155B key,732652 retired/1048576 rows. Full stage accounting/source/input/binary/hardware retained. This predates442edfa terminal repair; repaired release2^20 and matched growth remain unknown. No hardware normalization or paper-bar claim. Run e current c69-source jointPCS2^20 is now independently byte-accounted1189212B/key155B,732652retired/1048576rows,633.661728s wall/2211.919253CPU/6842396KiBpeak on proof-size lead i7-8700. It predates rootA1 activation and is separate from exactrootfd909ff e16stageprofile. CurrentrootA1 e20/e22 unknown; paperbarstillopen. Current main8158e5b memory e16:72.794832304s wall,182.762298CPU,1970080KiBpeak,1010164B proof. Exact current e20/e22 remainUNKNOWN; prior e20 evidence is not this build.",
    "state": "open"
  },
  {
    "id": "external-reference-evidence",
    "claims": [
      "reference-rv64i"
    ],
    "evidence": "Official QEMU10.0.13 evidence175921e now covers15 unchanged ELFs/105 rows plus55 generated programs/385 rows, with6 invalid-report canaries rejected. Root independently repeated all cases with3 new random seeds plus4 boundary seeds; docs/sources/reference-rv64i-root/receipt.json binds all hashes. Frozen local Python referee fails91/105; corrected owned artifact matches QEMU/models. Shared referee left unchanged. Private check interpreter agreement and claims-auditor acceptance remain UNKNOWN; real-EVM and second-zkVM evidence remain pending. Run j: official Geth1.17.10 agrees with the delivered EVM guest on72 exact bytecode/calldata/storage outputs (37success,35exceptional), with5degraded-report canaries rejected; docs/reference-evm-j.md and artifacts/root-j/evm/run/receipt.json. This closes missing real-EVM execution evidence for these cases; external claims review remains pending. Second-zkVM evidence and ISA-auditor acceptance remain open. Jolt tracer at the paper baseline7a052796e37311205cfc0add809bc012c44baa02, with explicit commission ELF/memory/ECALL ABI adapter and unchanged instruction operations, agrees with all15 unchanged guest ELFs on7 seeds/105 outputs AND retired counts; repeated by scripts/reference-jolt.py with5degraded-report canaries. docs/reference-jolt-j.md and artifacts/root-j/jolt/rerun/receipt.json. Required comparison is outputs only, not Jolt proofs. Independent audit remains pending.",
    "state": "open"
  },
  {
    "id": "cycle-budget-binding",
    "claims": [
      "correctness-keccak-f1600",
      "correctness-sha256-merkle-path"
    ],
    "evidence": "Strict requested-cycle binding was repaired and independently reproduced in run j: under-budget programs reject; exact halting boundary accepts; altered flags or jointly changed encoded request+flag reject cryptographically. Root truth table23commands/6cases plus current-binding controls and merged native14check gate pass. The remaining workload gap is different: existing delivered keccak and SHA256-Merkle guests exceed4096 retired instructions on known inputs; no faithful instruction-ceiling bypass is used. Optimize those guest implementations or obtain a proven check dispute; their mandated check-length fits remain open. Current run rc1/6539be1 independently failed the withheld check2026-11-01T05:10:25.859Z atKeccak4096. Guest semantics and fixed ceiling remain unchanged.",
    "state": "open"
  },
  {
    "id": "active-field-ledger-mismatch",
    "claims": [
      "security-bits",
      "twist-registers",
      "twist-ram",
      "router-shifts",
      "router-subword-stores",
      "shout-bytecode"
    ],
    "evidence": "Root52c1519 integrates the tape F256 point/weight/equality/direct-check/codec repair after563workspace tests and native14/current-binding/FIPS34, including full-width high-limb verification controls. Source audit now prices the inherited weighting/direct-check sub-budget as309/2^256 atlogT20/logOutput20/tapeAlloc7, conditional on fixed committed residuals and downstream binding. Old309/2^128 atf1b9fcf is historical. Exact full-system reduction/PCS/noninteractive accounting and consumer composition remain open; establishedsecurity stays0. Native matched control proof grows by16bytes in Tape, key155unchanged. artifacts/root-b/tape-byte-ledger.json and tape-source-audit.json.",
    "state": "open"
  },
  {
    "id": "virtual-segment-discharge",
    "claims": [
      "virtual-spartan",
      "mosaic-pcs"
    ],
    "evidence": "Algebra source audit finds all real witness segment subcubes committed and VS claims mapped to PCS, with memory checks using fresh priors. The required construction does not commit virtual segments; descriptive consumer labels do not establish that reduction.",
    "state": "open"
  },
  {
    "id": "shout-one-hotness-refinement",
    "claims": [
      "shout-bytecode"
    ],
    "evidence": "Run j reproduced an invalid3hot source-relation witness passing all6oldsumchecks and dischargedtableclaims, then integrated the source cubic collision identity and directPC/Fetch/OHF/ROM lookup (a942afb,b435054). Root independently passed77library+4Twist+3state/router tests and merged native14/binding/FIPS34. Exact-one argument now conditional on Boolean committedOHF and all commonPCS claims; interaction with forthcoming uncommittedvirtual consumers and final whole-system extraction still requires composition review. No full120bit claim follows.",
    "state": "open"
  },
  {
    "id": "noninteractive-soundness-loss",
    "claims": [
      "security-bits",
      "fiat-shamir-standard-hash"
    ],
    "evidence": "Historical SOUNDNESS.md350-360 multiplies rows1-15 byN_ch, later D6/extended notes exempt query/binding row15 using unnamed additive QROM treatment. Exact theorem/adversary regime and all loss terms remain unestablished; parameter arithmetic alone is not an end-to-end certificate. Run a exact ledger distinguishes DFM multi-round inversion and CMS intermediate database bounds from a whole-system knowledge theorem. Root reproduced19negative calibration rejections and --require-full exit1; no extractor/adversary/interface certificate follows. Continuation s5 resumes the existing security session toward a constructive theorem/interface repair. Run d adds a native conditional near-oracle successor distance lemma and injective fixed ring-switch coordinate mapping (24+64cases). It does not establish far-oracle tensor proximity, full prefix knowledge/Merkle extraction or compiler applicability; full-system bits remain0. Readable author Ligerito May2025PDF is separately pinned, and its printed query-base sign discrepancy is retained rather than imported. docs/noninteractive-security-d.md and artifacts/root-d/fold-receipt.json.",
    "state": "open"
  },
  {
    "id": "single-evaluation-argument",
    "claims": [
      "mosaic-pcs",
      "ligerito-evaluation"
    ],
    "evidence": "Historical three-opening mismatch is superseded by c69deb1 joint totalPCS: witness/ROM/RAM0 share one authenticated folding/evaluation construction and one terminal argument. Root keeps this blocker open for complete preprocessing, multi-oracle extraction and sound composition at120bits; the literal count is not the remaining deficit. A1 integration95603f8 preserves the same single argument and adds only existing-component claims.",
    "state": "open"
  },
  {
    "id": "terminal-oracle-binding",
    "claims": [
      "security-bits",
      "mosaic-pcs",
      "ligerito-evaluation"
    ],
    "evidence": "Run d source inspection found evalarg::verify used a terminal scalar supplied after all challenges without an independent oracle evaluation. Root implements the paper bottom-vector disclosure before final row queries and genuine terminal MLE check, with versioned C3 domain. Local PCS125tests plus conditional/terminal integration scenarios pass; full merged native release controls, exact byte accounting and independent review remain pending. This is a new required premise, not a parameter deficit; full-system established bits stay0. docs/noninteractive-security-d.md and crates/mpcs/tests/terminal_binding_d.rs. Run e native full merged control suite and complete byte accounting pass:589base/592A1workspace, honest+fourrejections, exact e16 profile. These close pending development checks, not the independent extraction/composition premise or whole-system120bitclaim. Main8158 memory construction additionally passes595workspace and all native controls; complete composition remains unestablished.",
    "state": "open"
  },
  {
    "id": "check-dispute-c309bb08b9af",
    "state": "open",
    "evidence": "Inherited ratio interval spans two doublings; no new referee ruling."
  },
  {
    "id": "outside-success-check-unaccepted",
    "state": "open",
    "evidence": "Outside RC7/33d3221 checked2026-11-01T17:54:59.235Z remains NOT SOLVED: Keccak4096 does not halt and produces no regular proof/public. Strict ceiling unchanged. Fifteen required claims remain open, including the newly explicit rv64i-harvard premise. Main8158 memory component gates are narrower evidence, not an outside pass."
  },
  {
    "id": "runtime-team-recovery",
    "state": "open",
    "evidence": "Root Runtime observations on2026-11-01 show all three gap leads active with3/3/4 working descendants. Earlier original nodes settled and retained-lineage successors are admitted; some successor drivers still lack physical sandbox receipts in the root census. NI s4 and communicator s5 remain queued and do not count as live boxes. Actual physical identities and graph status are recorded separately; full requested topology remains unverified. Latest root observation2026-11-01T19:00:37.861248+00:00:prover3working/0down, proof-size0working/4done/4down andstalled, verifier4working/0down. Two authorized steers and coordinator re-probe return runtime-has-no-inbox for existing s2. User forbids replacing running/settled nodes. Existing source/refs preserved; no healthy-three-team claim. Cross-box CLI liveness queries unavailable; exact physical count UNKNOWN."
  },
  {
    "id": "memory-address-trace-binding",
    "state": "open",
    "claims": [
      "twist-registers",
      "twist-ram",
      "virtual-spartan",
      "reference-rv64i",
      "rv64i-harvard"
    ],
    "evidence": "Main8158e5b activates the full-width register/RAM source consumers, exact-component claim identities, sparse initial memory and complete RGA1/MEM4 composition. Root independently evaluates returned source claims; 595 workspace tests, six focused scenarios, 31-address native controls and all release gates pass. This closes the pending implementation/gate work. Architectural fault coverage, Virtual Spartan discharge and complete extraction/composition remain open; full-system security stays0. docs/memory-construction-e.md."
  },
  {
    "id": "architectural-fault-constraints",
    "state": "open",
    "claims": [
      "reference-rv64i",
      "rv64i-harvard",
      "virtual-spartan",
      "router-subword-stores"
    ],
    "evidence": "Natural load/store alignment and rejection of stores into instruction memory lack a complete proof-source coverage argument. Interpreter rejection does not prove circuit rejection. Full-width cell authentication is integrated and checked separately. Existing RAM constructor owns this constructive audit/repair; no accepted-invalid proof claimed; established security0."
  }
]
```
