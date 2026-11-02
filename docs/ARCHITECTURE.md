# Magnetar-rust architecture (v2 — binding contracts)

Clean-room Rust implementation of Magnetar (Setty, ePrint 2026/2423): a transparent,
hash-based, post-quantum zkVM for RV64I at 120 bits of provable security, with
BinarySpartan / Virtual Spartan / BinaryTwist / BinaryShout / BinaryRouter /
MosaicPCS-over-Ligerito, and SHA-256 Fiat–Shamir throughout.

This document is the BINDING CONTRACT between the four leads (core, vm, memory, pcs).
Where it fixes a type, a byte layout, or a name, you implement exactly that; propose
changes through the director (a new commit to this file), never by silently diverging.

Sources, all mounted in-repo at `docs/sources/`:
- `magnetar-2026-2423.txt` — the paper (authoritative).
- `binius-pcs-2024-504.txt` — Diamond & Posen, tower-basis packing, ring switching.
- `ligerito-2025-1187.txt` — Ligerito PCS + `Ligerito.jl/` Julia reference (tie-breaker).

## Non-negotiable product constraints (from the check)

1. Three CLIs: `target/release/magnetar-preprocess --program P.elf --vk vk.bin`,
   `magnetar-prove --program P.elf --input seed.bin --cycles N --proof out.bin --public out.json`,
   `magnetar-verify --vk vk.bin --cycles N --proof proof.bin --public public.json`.
   The verifier NEVER sees the program. vk < 4096 bytes. Extra flags are permitted;
   the listed ones arrive exactly in this form.
2. Guests: little-endian ELF64 `ET_EXEC`, `e_machine=243`, `e_flags=0`, 56-byte phdrs,
   nonoverlapping `PT_LOAD` below 2^32, ≤64 MiB per segment; `PF_X` = immutable
    instruction memory; data = segments + BSS + zero-init; stores into IMEM fault;
    regs zero except `sp=0xfffff000`; entry `e_entry`; uncompressed RV64I
    ONLY — strict (operator ruling 2026-10-18): every guest is built for
    plain rv64i with no extensions, every guest ELF is verified by
    disassembly to contain only base instructions, and the prover AND
    preprocessor REJECT any word outside RV64I instead of proving it
    (audit::strict_rv64i_gate);
    naturally aligned loads/stores; 4-byte aligned fetch; no M/A/F/D/C, no privileged
    or CSR ops; FENCE no-op; EBREAK faults; every retired instruction (incl. ECALL)
    costs one cycle; `--cycles N` is the requested positive RV64I instruction count.
    Floor regime (restored 2026-11-02, the passing 22a lineage's disclosed
    semantics): the prover runs the guest to its halt inside the 2^24 virtual-row
    envelope and proves that whole execution at the halting power of two; the
    exact N is serialized and bound before reduction challenges, and verification
    at any changed N rejects. When the guest halts within N the proved statement
    is this ABI verbatim; when it retires more (keccak-f1600 4,712 and
    sha256-merkle-path 32,651 in plain RV64I, see CHECK-DISPUTE.md) both CLIs say
    so on stderr and the proof covers the longer execution. Faults, nonzero exits
    and executions beyond the envelope reject. Virtual expansion and halted padding
    determine a separate power-of-two proof geometry, with at least eight C3 rows
    and a supported maximum of 2^24 virtual rows. Both native CLIs and the
    legacy audit library use the shared `budget::CycleBudget` checks.
   ECALL (reads `a7`): 1 → `a0=32`; 2 → read ≤8 input bytes at offset `a0`,
   zero-pad right, LE u64 into `a0` (offset ≥32 gives 0); 3 → append low `a1`
   bytes of `a0` LE to public output, `1<=a1<=8`, output ≤ 1 MiB; 93 → halt iff `a0=0`.
3. `magnetar.json` manifest, `handoff.md`, offline build (`cargo build --release
   --offline --locked`), **std-only, zero external crates** (no vendor dir needed).
4. Soundness probes: any flipped proof byte, changed output, or wrong-program vk must
   be rejected. Proof growth 2^12→2^14 cycles must stay far under 4x; verify-time
   growth 2^12→2^20 must stay ≤8x. Hidden fresh RV64I ELFs are proved too, so the
   prover must accept ANY conforming ELF, not just our 15.
5. `security_bits: 120` declared with derivation in `handoff.md` + `docs/SOUNDNESS.md`.

## Crate ownership

```
crates/
  mfield      [core]     GF(2), GF(2^128) tower arithmetic, packing, Frobenius
  mhash       [core]     SHA-256, Keccak-f1600/SHA3-256, Merkle, FS transcript
  mpoly       [core]     MLE utils, eq tables, folding, claim types (SHARED)
  msumcheck   [core]     sum-check engine over K (round polys, FS driver)
  mpcs        [pcs]      Ligerito commit/open/eval-arg; MosaicPCS layout/lift/batch;
                         ring switching; parameter derivation (120 bits)
  mspartan    [core]     R1CS, SIMD R1CS, Spartan reductions, Virtual Spartan
  mmem        [memory]   BinaryTwist (regs p=2, RAM p=1, output tape p=0),
                         BinaryShout (bytecode), BinaryRouter (shifts, sub-word stores),
                         one-hotness refined check, address virtualization
  mvm         [vm]       ELF64 loader/validator, RV64I interpreter (execution ABI),
                         virtual-instruction expansion, ROM builder
  marith      [vm+core]  dual SIMD R1CS structures s1 (F2) / s2 (K), witness layout
                         registry, trace builder from interpreter runs
  mprove      [core]     protocol assembly, preprocess/prove/verify CLIs, wire
                         formats, keys, claim ledger, selfcheck
guests/      [vm]        15 workloads' Rust sources, riscv64 build + RV64I
                         normalizer (post-link C-ext expansion), committed ELFs
scripts/     [core]      selfcheck.sh — the development ruler mirroring the check
docs/        [all]       this file, SOUNDNESS.md (soundness ledger), notes
```

Dependency DAG (strict, no cycles): mfield ← mhash ← mpoly ← msumcheck ← mpcs;
mfield→mspartan; mvm ← marith ← mprove; mmem over mfield/mpoly/msumcheck.

## Field contract (mfield)

K = GF(2^128). Elements are `u128` in the **public packing basis** β_0..β_127 where
β_j is the field element whose packed coordinates are the unit vector e_j; packing 128
witness bits into one element is then a reinterpret cast. Construct the tower whose
composition equals the polynomial basis of x^128+x^7+x^2+x+1 (GCM pentanomial), making
CLMUL+fold the multiply; cross-check in tests against a naive quadratic-extension
implementation. Frobenius x↦x^2 and iterates are precomputed GF(2)-linear maps (needed
by the one-hotness refinement: A(s,j)^2 = A(r,j)^2 when s_h = r_h^2).
Serialization: 16 little-endian bytes (u128 LE). Subfields GF(2^k), k∈{1,..,64,128},
embed canonically (coordinates zero above k). `mul`, `add`(=xor), `inv` (exp-by-square
table or Frobenius solve), `from_bool`, `canonical_bytes`.

## Hash and transcript contract (mhash)

- SHA-256 per FIPS 180-4 (sha_ni fast path + portable fallback), test vectors required.
- Keccak-f1600 + SHA3-256 + SHAKE256 XOF (also reused by the keccak guest's oracle
  tests — but the GUEST implements its own in RV64I; never share code paths).
- Merkle: leaf = SHA-256(0x00 || u64_be(index) || value), internal =
  SHA-256(0x01 || left || right); root published; paths proven by index.
- Fiat–Shamir transcript `Transcript`: absorb with domain tags:
  `absorb_u32(dom, v)`, `absorb_bytes(dom, &[u8])`, `absorb_field(dom, K)`,
  `challenge_field(dom) -> K` = first 16 bytes of SHA-256("MAGNETAR-CHAL" || dom ||
  running_state || u32_be(counter)), state = SHA-256 chain of all absorbed data.
  `challenge_u32(dom, n)` via rejection sampling on SHA-256 bytes.
  Every protocol message is absorbed before any challenge that depends on it.
  Domain tags are 4-byte constants from a registry in `mhash/src/dom.rs`; new tags
  only via director commit (collision registry).

## Shared claim types (mpoly)

```rust
pub struct VirtualClaim { pub poly: PolyId, pub point: Vec<K>, pub value: K }
pub enum PolyId { Segment(SegId), Aux(AuxId), MosaicG, Rom(col), Ram0, Packed{..} }
```
`SegId`/`AuxId` are non_exhaustive enums defined in `marith::layout` (below).
Claims flow through `mprove`'s ledger: every claim has producer and consumer; debug
builds replay the whole graph on verify.

## Sum-check engine (msumcheck)

Prover-side: operates on evaluation tables over the remaining cube. Core helper:
`struct SumcheckBuilder` holding folded factors (each `&mut Vec<K>`) and eq tables;
`round_polynomial(deg)` computes the univariate round poly over {0,1}^m sums;
`bind(r)` folds all factors. All sumchecks in the protocol are instances of:
"prove Σ_{b∈{0,1}^m} Π_i f_i(b) · eq(τ,b) [· g(b)] = c". Verifier-side: challenge
from transcript, check round poly degree and endpoints, final claim values.
Deterministic: no thread scheduling may affect output; parallelism only via
deterministic chunked reduction (fold partial sums in fixed order per chunk).

## Amendment v2.1 (director, h+1): no cross-instance constraints — the state tape

The paper chains CPU state across SIMD instances with the next multilinear extension
plus a boundary sum-check (Remark 4). We replace that mechanism entirely:

- The per-cycle CPU state (micro-PC, halted flag, retired-instruction counter — the
  ONLY circuit-local chained state; registers/RAM/bytecode/tape consistency is owned
  by the other memory arguments) is modeled as a fourth BinaryTwist instance with a
  single memory cell (K=1, L = state bits ≈ 14+a_rom+24): p=1 read (state_in, a
  virtual segment), 1 write (state_out, a virtual segment). The address is degenerate
  (zero address bits): the one-hot address components and address virtualization
  vanish; the identities reduce to a prefix-XOR over the committed `inc.state` aux
  segment: Val(0,o,j) = M0(o) ⊕ ⊕_{j'<j} Inc(o,j').
- `inc.state` is a DIRECT (committed) segment; the bit relation s1 enforces the
  linear identity inc.state = state_in ⊕ state_out per bit (linear over F2).
- M0 (public constants): micro-PC = entry, halted=0, retired=0 — verifier-evaluable.
- FINAL-STATE BINDING: the verifier additionally checks state_T = M0 ⊕ (XOR over ALL
  cycles of inc.state) = {halted=1, retired=R} where R ≤ N is checked against
  --cycles. The all-cycles sum is proven by one tiny public-weight sum-check to an
  MLE claim on inc.state (which MosaicPCS proves like every other component).
- The circuit therefore references ONLY its own row: state_in (virtual) → transition
  → state_out (virtual). Every SIMD instance is uniform; no boundary instance
  special-cases; x = the 32 input bytes, identical across instances.
- HALT rows: state_out = state_in (halted already 1, micro-PC self-loop, retired
  unchanged) — uniform padding.

Segment registry additions: virtual `state_in`, `state_out`; aux `inc.state`
(+ `oh.state` NOT needed — degenerate). Memory lead owns this instance (call it
BinaryTwist state, p=1); rows in docs/SOUNDNESS.md get a `state` entry.

## Witness layout registry (marith) — the shared spine

One virtual cycle = one SIMD instance (C=1; q=T instances). The bit-witness W is a
matrix, row j = cycle j; columns are SEGMENTS, each a contiguous packed range of the
column space (registry v2): stage-consumed segments (pc/fetch/ram_wa/state x3/tape)
occupy one aligned power-of-two subcube; unpinned segments (alu/flags/lowbits) are
decomposed greedily into aligned subcubes at their exact widths — total_cols is the
next power of two of the packed end (2^13 for every a_rom; see
marith/src/layout.rs "Packing rule").
Registry (names are code identifiers; widths finalized by vm in
`marith/src/layout.rs`, committed before SYNC-2, then FROZEN per machine version):

virtual (uncommitted; owner discharges its claims):
- `pc`          micro-PC bits (width = a_rom)
- `fetch`       decoded ROM fields consumed by the circuit (opcode/imm/select/npc pairs)
- `rs1v`,`rs2v` register read values (64b each); `rdv` register write value
- `ram_r`       RAM word read this cycle; `ram_wa`,`ram_wv` RAM write addr/val
- `shift_out`   shift router output word
- `state_in`,`state_out` CPU state (micro-PC, halted, retired) read/written this cycle
direct (committed inside G):
- `alu`         bit-level temporaries (adders, xor/and trees, one-hot decodes)
- `flags`       condition/ecall-kind/valid bits
- `store_copy`  copy of (old RAM word, store source word) bound to the virtual
                originals, read by BinaryRouter-stores
- `lowbits`     the 3 low address bits of stores (+ width bits), read by R-stores
- `tape`        bytes emitted this cycle + emission valid/len bits
auxiliary (committed inside G, produced by memory arguments; not read by R1CS
except `inc.state`):
- `oh.rs1`,`oh.rs2`,`oh.rd` (5b one-hot ×3), `oh.ramr`,`oh.ramw` (a_ram-bit one-hot
  components), `inc.regs`, `inc.ram` (64b each), `oh.tape`, `inc.tape` (output tape),
  `inc.state` (CPU state; DIRECT-shaped aux bound to state_in/state_out by s1).
Uniform per-instance public input x = 32 input bytes (identical across instances;
folded once by the verifier). Initial state enters as Twist-state M0 constants;
final state (halted, retired) binds via the all-cycles sum identity above.

## Protocol skeleton (Construction 3, adapted for a jailed verifier)

Preprocess (KeyGen): parse+validate ELF; expand each RV64I instruction into ≥1
virtual instructions; build ROM (bytecode table indexed by micro-PC, pow2-padded,
plus one HALT row reachable only via ECALL-93); commit packed ROM columns via
Ligerito → `cm_ROM`; build initial RAM image (PT_LOAD contents, zero-padded to a
pow2 word table ≤ 2^24 words; addresses above it are handled by the
zero-tail identity M̂0(r) = (Π_{high i}(1−r_i))·Î(r_low)); commit → `cm_RAM0`.
vk = { magic, version, security_bits, program_sha256, cm_ROM+params, cm_RAM0+params,
entry micro-pc, machine-config hash (hash of s1,s2,Rsh,Rst serializations) } ≤ 4096 B.

Prove: run the interpreter until halt within N retired instructions (fault or
overrun ⇒ abort); virtual trace of length V includes the first halted row;
T = max(8, smallest pow2 ≥ V) (halted-state padding rows); build W + aux; G = mosaic of
direct segments + aux polys; cm_G = Commit(P_G); then, in exact transcript order:
 1. Virtual Spartan (dual relation, lockstep outer, shared rinst, one batched inner)
    → one claim per segment at common rinst.
 2. BinaryTwist(regs, p=2): discharges `rs1v`,`rs2v`,`rdv` claims → claims on
    `oh.rs1/2/rd`, `inc.regs`, + register-index claims (fed to Shout).
 3. BinaryTwist(RAM, p=1): discharges `ram_r`,`ram_wa`,`ram_wv` → claims on
    `oh.ramr`,`oh.ramw`,`inc.ram`; ALSO emits one fresh verifier-chosen evaluation
    claim on `inc.ram` (input to the store router, output to PCS).
 4. BinaryTwist(tape, p=0 writes): discharges `tape` emission consistency against
    final tape memory = public output bytes (verifier folds M̂_final itself, O(|out|)).
 5. BinaryRouter(shifts): discharges `shift_out` claim → claims on `store_copy`-style
    direct sources + selector claims (fed to Shout).
    BinaryRouter(stores): discharges the fresh `inc.ram` claim → claims on
    `store_copy` X, selector claims (Shout), `lowbits` claims (direct).
 6. BinaryShout(bytecode, Val=ROM): discharges `pc`/`fetch` claims + all register-index
    and selector claims → claims on `oh.pc` one-hot components + ROM-column claims
    (proven against cm_ROM in the vk).
 7. MosaicPCS: lift every remaining component claim to G, batch to one claim,
    ring-switch to packed, ONE PCS evaluation argument against cm_G; ROM/RAM0 claims
    get their openings against cm_ROM/cm_RAM0 (preprocess commitments).

Verify: recompute the transcript; check every round message; evaluate public
structures itself (s1,s2 matrices, eq, LT, Rsh, Rst, register M̂0 constants, output
M̂_final, zero-tail products); accept iff all PCS arguments verify.

## Wire formats (mprove/src/wire.rs) — little-endian, canonical, versioned

vk.bin: `MAGV` u32 version, u16 security_bits, u8 flags, program_sha256 [32],
cm_ROM [32] + u32 log_rows + u32 cols, cm_RAM0 [32] + u32 log_words,
entry_micro_pc u32, machine_config_hash [32].
proof.bin: `MAGP` u32 version, u32 log2 T, u32 retired, then sections in the order
of protocol steps above, each length-prefixed u32. Field elements 16B LE.
public.json: {"program": hex, "input": hex-64, "output": hex} per the check; the
prover writes it; nothing in it is trusted by the verifier until bound via the proof.

## Soundness ledger (docs/SOUNDNESS.md)

Per reduction: rounds r_i, degree d_i, field, error d_i·r_i/2^128; running total.
PCS: Ligerito proximity + binding terms with the chosen parameters, proven bounds
only (unique-decoding radius; no proximity-gap conjecture). The TOTAL is the declared
`security_bits`. If the total exceeds 2^-120 at target trace lengths, the director
decides: reduce rounds, or raise the challenge field to the GF(2^256) tower step
(mfield must keep this door open), or declare the reached level honestly.

## Engineering rules

- std-only, no external crates; unsafe only behind reviewed module boundaries
  (intrinsics: pclmulqdq, sha2, sse/avx) with runtime detection and safe fallbacks.
- Every new behavior lands with an invariant/property test (no mocked tests; test
  against independent reimplementations or reference vectors).
- Commit after every step that builds: `git add <paths> && git commit`.
- Rust edition 2021; `#![deny(unsafe_op_in_unsafe_fn)]` in crates with unsafe.
- Parallelism: std::thread scoped threads, work-stealing via simple splitters; the
  prover must parallelize (32 cores available) but stay deterministic (proofs must
  not depend on thread scheduling).
- Trace lengths that must work end-to-end: 2^10 … 2^20 cycles; design headroom 2^22.
- The guest build: rustc → riscv64imac-unknown-none-elf ELF (compressed code is
  unavoidable from rustc), then `guests/tools/normalize` (a workspace cargo bin)
  rewrites every compressed encoding to its uncompressed RV64I equivalent, forces
  e_flags=0, rewrites PT_LOAD headers to the ABI, and REJECTS any M/A/F/D/C
  instruction it cannot express in RV64I. Committed ELFs are the normalized ones.
  `guests/build.sh` rebuilds+normalizes all 15; the check's offline build does NOT
  rebuild guests (they are committed artifacts).

## Milestones (hours from run start 2026-10-17 07:00 UTC; adjust in review/log)

- M0 (h+3): contracts frozen (this file committed to main by director); mfield +
  mhash + interpreter skeleton on branches.
- M1 (h+10): mfield/mhash/mpoly/msumcheck property-tested and benched; Ligerito
  commit/open round-trip on random polys; interpreter passes an RV64I conformance
  suite; expansion+ROM builder emit a bytecode table; first 3 guests normalized.
- M2 (h+22): marith dual relation + trace builder; Spartan SIMD + Virtual Spartan
  proven on toy data; Twist/Shout/Router proven on synthetic segments; end-to-end
  prove+verify of a hand-wired toy (fibonacci at 2^6..2^10) in one process.
- M3 (h+30): full protocol on real guests at 2^12; all 15 guests; selfcheck.sh
  green (offline build, 3 CLIs, jail-verify, flip/output/cross-key rejections,
  scaling probes); magnetar.json + handoff v1; tag rc1.
- M4 (h+48 and beyond, until deadline): performance hillclimb toward Table 2/3
  (parallelism, small-field sumcheck tricks, proof-size cuts); every rc keeps
  selfcheck green; handoff metrics vs the paper.

## Amendment v2.2 (director rulings, h+4.6): z-layout + contract consolidation

1. z-dimension: paper convention — |w| = 1 + |x| = m/2, i.e. m = 2 * w_vars;
   marith pads x accordingly.
2. z interleaved-halves layout (FROZEN): z[2j] = w[j], z[2j+1] = (1, x)[j].
   marith's matrix builder and every claim consumer must match this exactly.
3. Segment.padding (identically-zero padding segments) is part of the
   mspartan SegmentLayout contract (paper Construction 2 step 6).
4. mhash::dom is the single domain-tag registry; mspartan's local dom
   constants (VS_* range) lift into it before the wire freeze.
5. eq_points/eq_ab and SparseMatrix::from_entries/matvec live in mpoly;
   mspartan drops its local mirror traits.
6. msumcheck exposes verify-side fold/round_with; mspartan deletes its
   ScVerifier mirror and consumes msumcheck directly.

### Requested-budget framing revision

Construction 3 now places a four-byte little-endian exact requested N in the
first length-prefixed proof section, before VS. Its shared transcript domain is
`magnetar-m3-c3-requested-cycles-v2`; the exact N is absorbed before the header
and early witness commitment. The legacy audit section also begins with N and
uses `magnetar-m1-exec-audit-requested-cycles-v2`. Keys and the common MAGP header
layout are unchanged. Proofs from the former floor semantics are incompatible
and must be regenerated. `verify_c3_for_cycles` checks the external request and
enters the same cryptographic implementation as `verify_c3`; raw `verify_c3`
verifies the budget carried by its statement.
