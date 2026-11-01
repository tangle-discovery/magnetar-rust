```json
[
  {
    "id": "cr-only-merkle-framing",
    "claims": [
      "outside-soundness-review"
    ],
    "evidence": "docs/SOUNDNESS.md row 15 and crates/mpcs/src/params.rs derive the full-proof 120-bit bound with the Merkle-binding step in the declared ROM/QROM framing (union over digest equations <= 2^-244.7; ledger target is knowledge error <= 2^-120 in the QROM, Fiat-Shamir via SHA-256). Under that declared model the row-15 union at the envelope corner is 9*((1+rho)/2)^149 = 2^-120.48 and the deployed worst shape is 2^-120.70, both clearing 2^-120. The strictly weaker CR-only framing ((opened rows)*2^-128) would give ~455*2^-128 = 2^-119.82 for multi-level proofs and clear 2^-120 only for single-partial-level proofs (fibonacci 169*2^-128 = 2^-120.58).  ENVELOPE EXTENSION (s9, 2026-10-21, docs/SOUNDNESS.md): the window is now n<=36 (R<=3 admitted at 34..=36, frozen R<=2 below); the row-15 union at the extended corner is 10*((1+rho)/2)^149 = 200.9*2^-128 = 2^-120.36 (still clearing 2^-120 with 0.36 bits of margin, S=149/rate 1/8 unchanged); the digest-equation union recomputed exactly is 149*(102+69+69) = 35,760 draws = 2^-240.9 (the earlier 2^-244.7 exponent was an arithmetic slip, same conclusion); under the CR-only framing the widened multi-level union at the corner is ~124k opened rows = 2^-111.1 \u2014 the declared gap GROWS with the extension; the ROM/QROM framing (the ledger's declared model) carries the claim unchanged. The framing choice is exactly what an outside soundness reviewer weighs, so it is declared here against outside-soundness-review (non-required, anchor proposed); the computed security-bits claim is parameter-level (S=149, rate=1/8 -> 123.68 bits/level by the section 6.1 unique-decoding bound) and unaffected.",
    "state": "open"
  },
  {
    "id": "paper-scale-prover-memory",
    "claims": [
      "rate-table3",
      "proof-verify-table2",
      "rate-opt-table8"
    ],
    "evidence": "Historical evidence follows; none is a new measurement of the current release. UPDATED 2026-10-27 at rc12: THE 2^22 RUNG IS GREEN IN-BAND (the previously-open item): fibonacci-scale 2^22 true-trace 1,113.3 s / 13.925 GiB / 1,025,124 B / 50 ms verify (gate 1793093178) \u2014 was three in-band timeouts at rc5-class code; keccak-f1600 2^21 12.930 GiB (the 16 GiB class bar crossed with 3.1 GiB margin, gate 1793092385); fib 2^21 1,055.6 s / 13.77 GiB; stream-copy 2^21 1,289.2 s / 13.78 GiB. The memory program is complete through DIET#19 (all byte-identical; batteries green). What this gap still names is now only the ANCHOR-PROVISIONALITY of the Table-2/3/8 claims: the reference machine is undecided (commission: 'a number measured on a reference machine is provisional until Drew names that machine'), and our rates at the largest green rungs (1,046-2,082 cyc/s) remain 3,600-6,900x below the paper's anchors with the structural program on record (content-parity complete at 6,944 bits/row-equiv; kernel-parity K5 landed at rc11; round-count slimming unowned). Honest model finding (recorded, ledger-handed-off): the paper's ~6 GiB RSS at 2^22 is NOT reachable in the current representation (packed table g ~4.29 GiB at 2^21-row-equiv + digest tree ~2 GiB + one 12n scratch floor the open leg near 11-12 GiB at e22); going lower needs a witness/commitment representation change (root-level scope). Proof bytes flat in T (+2-7% per doubling) \u2014 succinctness never in question. Historical record: rc103-era every-2^20+-OOM (superseded 2026-10-26); rc10-era 2^22-three-timeouts (superseded this entry). New07ebbc0 byte baselinecdf39b7 is905316B including566152BMosaic at2^20 padded rows/732652retired. Root independently checks framing/codec conservation and native honest/flip rejection. Worker wall579.99s/CPU2013.564s overlapped diagnostics and has noRSS. Requested exact-release per-stage CPU/RSS/work/parallelism remains pending; no paper-bar claim.",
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
    "evidence": "Strict requested-cycle binding was repaired and independently reproduced in run j: under-budget programs reject; exact halting boundary accepts; altered flags or jointly changed encoded request+flag reject cryptographically. Root truth table23commands/6cases plus current-binding controls and merged native14check gate pass. The remaining workload gap is different: existing delivered keccak and SHA256-Merkle guests exceed4096 retired instructions on known inputs; no faithful instruction-ceiling bypass is used. Optimize those guest implementations or obtain a proven check dispute; their mandated check-length fits remain open.",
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
    "evidence": "Run j integrated fullF256 register/RAM/scan/state/router arithmetic,points,weights,codecs (7f7493c..ef4e46d), independently passing4Twist+3state/router+77library tests and native14selfcheck/binding/FIPS34. NewShout also uses fullF256. This narrows the mismatch; tape weighting/other active supports and complete per-reduction/PCS/noninteractive ledger still require audit. The prior4866/F128 charge is an inherited bound, not a current complete certificate. Manifest0 stays. Root independently reran exact security-ledger-a on bound07 crypto files:19negative controls reject. Remaining tape budget309/2^128 at logT20/logOutput20/tapeAlloc7 is119.728536972096 conditional bits, so that current conservative budget does not certify120. It is not an attack or full-system bound. FullF256 tape repair remains open.",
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
    "evidence": "Historical SOUNDNESS.md350-360 multiplies rows1-15 byN_ch, later D6/extended notes exempt query/binding row15 using unnamed additive QROM treatment. Exact theorem/adversary regime and all loss terms remain unestablished; parameter arithmetic alone is not an end-to-end certificate. Source-bound audit43c609c and root rerun artifacts/root-a/security-ledger-recheck.json distinguish DFM multi-round inversion and CMS round-by-round/strong-chain premises. Neither honest challenge counts nor parameter arithmetic is a concrete extraction theorem. AUDIT_PASS/FULL_SYSTEM_OPEN; --require-full exits1. Constructive continuation s9 active, no120-bit certificate.",
    "state": "open"
  },
  {
    "id": "single-evaluation-argument",
    "claims": [
      "mosaic-pcs",
      "ligerito-evaluation"
    ],
    "evidence": "Construction3Step7 and commission require onePCS evaluationargument. ActiveC3 calls open_prepared_pcs plus open_bit_table_claims forROM andRAM0; eachBitTableOpening owns a separateLigeritoProof. Prior wording one witness opening plus key-table openings does not settle literal total1. PCS lane assigned audit and faithful preprocessing/multi-oracle redesign preserving succinctVK and program-free verifier; native correctness alone does not close source mismatch. Experimental root integration of02f274e at isolated31042d0 passes565workspace tests, native honest plus5rejections/3read-denials, selfcheck14, current binding and FIPS34. It uses one joint authenticated fold and one terminal, but requires review of the explicit multi-oracle extension. Small matched proof grows457220->535308 bytes. Held outside production; main still uses three openings. artifacts/root-a/totalpcs/receipt.json.",
    "state": "open"
  },
  {
    "id": "check-dispute-c309bb08b9af",
    "state": "open",
    "claims": [],
    "evidence": "Inherited per-doubling ratio dispute has no new referee ruling."
  },
  {
    "id": "outside-check-verdict",
    "state": "open",
    "claims": [],
    "evidence": "Run b unchanged f1b9fcf cryptographic code plus documentation commit 81f26b8 passes native release controls (14/14, no skips), stronger binding checks and 34 hash-output cases. The withheld check has no new verdict. Prior rc2 NOT SOLVED at Keccak 4096 is retained as historical evidence. Current Keccak needs 5135 instructions; its 4096 fit remains open, alongside required construction and security gaps."
  },
  {
    "id": "reader-acceptance",
    "state": "open",
    "claims": [],
    "evidence": "Run b communicator owns the handoff and glossary from the first turn. Three fresh cold readers and an independent practitioner memo are admitted; their answers, measured stuck counts and reader pass remain pending. No prior reader pass is inherited. Render quality remains unknown until a successful audit."
  },
  {
    "id": "runtime-team-recovery",
    "state": "open",
    "claims": [],
    "evidence": "Run b census at the checkpoint: 17 in-flight descendant actors; three queued and one additional failed node. The three gap leads each admitted three workers. Latest direct observation shows the prover team has one working, one queued and one done; proof-size has two working and one preflight failure under retry; verify-growth has one working and two queued. Communicator has four transient reader/memo actors; a separate engineer owns noninteractive security. These are actor states, not a measured physical box count. Known direct lead sandbox identities are sandbox-4c201ec35071, sandbox-226ad8fdd930 and sandbox-7f32f2389808; root is sandbox-cf13d8377289. Complete child physical/action receipts and full concurrent staffing remain open. Root alone monitors; root observe on grandchildren returns unknown-worker. Storage lock contention delayed initial evidence write by about four minutes, then it succeeded. See artifacts/root-b/staffing and review/start-20261101b.md."
  },
  {
    "id": "outside-success-check-unaccepted",
    "state": "pending-outside",
    "evidence": "No exit0+SOLVED verdict for this run. Local14/14 and native falsifiers establish narrower controls only."
  }
]
```
