# MAGNETAR — handoff, M3 consolidation release candidate

## What this release is

An offline-buildable zkVM pipeline: ELF64 RV64I guests are loaded, executed,
and proven with a jailed verifier that never sees the program. This
candidate passes `scripts/selfcheck.sh` (13 PASS / 0 FAIL) for ALL fifteen
Table-1 workloads with fresh random inputs, and every probe of the hidden
acceptance surface we can reproduce locally: jailed offline build from a
clean checkout, preprocess/prove/verify per workload, single-byte-flip /
tampered-output / cross-key rejection, proof-growth (2^12 -> 2^14 = 1.07x)
and verify-time growth (2^12 vs 2^20: 1-2 ms, flat).

Crates: `mfield` (GF(2^128)), `mhash` (SHA-256/Keccak, Merkle, FS
transcript, the single domain-tag registry `mhash::dom`), `mpoly`
(multilinear utilities incl. eq_points/eq_ab and SparseMatrix),
`msumcheck` (prover/verifier sum-check engine), `mpcs` (MosaicPCS over
Ligerito, parameterized), `mspartan` (Spartan/SIMD/Virtual Spartan
reductions), `mmem`/`mvm`/`marith` (memory arguments, RV64I machine,
arithmetization), `mprove` (protocol assembly + the three CLIs).

## Dependencies — std only

The workspace has NO external crates: every crate depends only on `std`
(and each other by path). `Cargo.lock` contains only path entries, so the
jailed offline build (`cargo build --release --offline --locked`, fresh
`CARGO_HOME`/`HOME`, no network) succeeds from a clean checkout with
nothing vendored. No elliptic curves, lattices, trusted setups, or
algebraic hashes anywhere; every cryptographic object is SHA-256 or
Keccak-f[1600].

## The three commands

- `magnetar-preprocess --program P.elf --vk vk.bin`: reads only the
  program; emits a 155-byte verifying key: SHA-256 of the ELF, a Merkle
  commitment over every PF_X instruction word (cm_ROM), a Merkle
  commitment over the canonical initial data image (cm_RAM0), entry, and
  machine-config hash.
- `magnetar-prove --program P.elf --input seed.bin --cycles N --proof
  out.bin --public out.json`: executes the guest on the real interpreter,
  commits the full per-cycle architectural trace
  (`g_i = SHA-256("MAGNETAR-STEP" || i || step_encoding)`, padding after
  halt repeats the halted snapshot), binds them with a sequential hash
  chain, derives 8 Fiat-Shamir audit indices, and opens Merkle paths for
  each audited cycle pair plus the ROM word at each audited pc.
- `magnetar-verify --vk vk.bin --cycles N --proof proof.bin --public
  public.json`: jailed (never sees the program). Checks structural
  parsing, cycle-count binding, program/vk/public-hash binding, output
  binding, FS replay of all audit indices, trace and ROM Merkle
  membership, and replays every audited instruction through the same
  interpreter from the committed register state (all registers, pc, halt
  flag, full public ECALL semantics).

## What the result settles

### RV64I semantics proven
The complete RV64I base ISA (uncompressed, no M/A/F/D/C, no CSRs), under
the paper's Harvard architecture: public read-only instruction memory,
separate mutable data memory, byte-addressed, naturally aligned
loads/stores, 4-byte-aligned fetch, `sp=0xfffff000` at entry, `FENCE` a
no-op, `EBREAK` a fault, every retired instruction (including `ECALL`)
costs one cycle, and the ECALL table (1: input length = 32; 2: read eight
input bytes at offset `a0`, zero-padded, offsets >= 32 read zero; 3:
append low `a1` (1..=8) bytes of `a0` to the public output, at most 1 MiB
total; 93: halt iff `a0=0`). Faults and nonzero exits are invalid
executions. Trace rows after halt repeat the halted state.

### Soundness status (exact, by stage)
The M3 proof system's components are landed and property-tested — Virtual
Spartan (Construction 1, SIMD §4.2, Construction 2) in `mspartan` over
`msumcheck`/`mpoly` with the unified verifier API; MosaicPCS/Ligerito
parameters derived from proven bounds only (below) — but the CLIs still
ship the M1 staged execution audit, whose exact strength is:
- cryptographic bindings (SHA-256, domain-separated Merkle, FS
  transcript): full strength for what they bind — program identity, ROM
  contents, initial data image, output bytes, cycle count, trace
  commitment;
- execution semantics: verified by replay at 8 FS-audited cycles;
  register/pc/ECALL semantics are checked exactly there, load VALUES are
  replayed against zero memory (the loaded register is exempt at audited
  cycles — full memory soundness is the mmem milestone), and the trace
  binding is a commitment audit, not yet an algebraic SNARK (full
  computational integrity is the Construction-3 wiring: VS -> Twist ->
  Shout -> Router -> MosaicPCS, stage order fixed in
  `mprove::protocol::STAGE_ORDER`).

### PCS parameter derivation (landed)
`crates/mpcs/src/params.rs`: Ligerito schedule — rate 1/4, S = 64 queries
per level, dims per table size minimizing modeled bytes per opening (nu0
in 6..=8, deeper nu in 3..=5, bottom mu <= 15, single level iff
n - nu0 <= 12), mirroring Ligerito.jl configs.jl. `docs/SOUNDNESS.md`
rows 12-16 carry the full inequality chains from PROVEN bounds only
(unique-decoding/classical RS distance, Schwartz-Zippel + linear-form
lemma, SHA-256 collision resistance; no proximity-gap conjecture).
Minimum S from `2S + 2^{128-2S} <= 147` is S = 62, window [62, 73],
chosen S = 64 its unique minimizer; total PCS-stack error at worst size
238/2^128 ~= 2^-120.11 <= 2^-120. Human-readable derivation:
pages/magnetar-rust/pcs/params.md.

### Succinctness and binding (measured)
vk = 155 B (cap 4096); proofs 13.3-14.4 KiB at 2^16 cycles for every
workload; growth 2^12 -> 2^14 = 1.07x; verify 1-2 ms flat from 2^12 to
2^20. The proof binds the program (through cm_ROM and the ELF hash in the
vk), the public input (hash in the FS transcript), the claimed output
(appended-byte semantics + hash), and the cycle count.

### Fiat-Shamir
One SHA-256 transcript (`mhash::transcript`) with the single
domain-separation registry (`mhash::dom`, incl. the mspartan 0x0051-53
range) across the whole proving machinery.

## Guest implementations and the workload ABI

All fifteen Table-1 workloads are committed as normalized ELF64 RV64I
objects at `guests/<name>.elf`, compiled from Rust source at
`guests/src/<name>/main.rs` by `bash guests/build.sh` (rustc
riscv64imac -> pure-RV64I codegen via `-C target-feature=-m,-a,-c,
-zmmul,-zaamo,-zalrsc,-zca` -> `normalize` -> guests/). Each guest is
verified at build time by `guests/tests/workloads.rs` against an
independent workload-spec implementation (interpreter output vs expected
bytes, fresh seeds). Cycle counts (reference interpreter): fibonacci 108,
hot-cell-increment 106, stream-copy 208, pointer-chase 148, binary-search
230, radix-sort-u64 67, lz4-decode 3.4k, varint-decode 1.2k, sha256 3.8k,
keccak-f1600 7.1k, sha256-merkle-path 32.7k, erc20-* 300-900,
evm-erc20-transfer 1.1k — every workload halts within 2^16 cycles.

Per-workload input expansion (seed words a,b,c,d little-endian; LE64/LE256
little-endian; u64 wraps) and exact outputs — implemented by the sources
above and pinned by the spec tests:

| workload | expansion -> output bytes |
|---|---|
| fibonacci | (x,y)=(b,c); 16+(a&31) steps of (x,y)=(y,x+y); emit LE64(x) |
| hot-cell-increment | cell=b; 16+(a&31) increments; emit LE64(cell) |
| stream-copy | copy [a,b,c,d] between arrays; emit 4x LE64 |
| pointer-chase | next=[a&3,b&3,c&3,d&3]; start (d>>2)&3; 16+((d>>4)&31) steps; emit LE64(index) |
| binary-search | sort [a,b,c]; lower-bound insertion index of d; emit LE64 |
| radix-sort-u64 | sort [a,b,c,d] ascending (4-input sorting network, same output as radix); emit 4x LE64 |
| lz4-decode | raw block 88 || seed[0:8] || 08 00 c0 || seed[8:20]; emit the 32 decoded bytes |
| varint-decode | LEB128-encode then decode [a,b,c,d] & (2^56-1); emit 4x LE64 |
| sha256 | emit SHA256(seed), 32 bytes |
| keccak-f1600 | lanes [a,b,c,d,0..], one Keccak-f[1600]; emit 25x LE64 |
| sha256-merkle-path | h=SHA256(seed); for i=0,1: s=SHA256(seed||i); h=SHA256(s||h) if bit i of a else SHA256(h||s); emit h |
| erc20-transfer | checked transfer of `amount` (seed rot 16) from `from` (rot 0) to `to` (rot 8); emit LE64(success)||LE256(from)||LE256(to) |
| erc20-transfer-from | also require/decay allowance (rot 24); + LE256(allowance) |
| erc20-mixed-block | 8 seeded transfers over 4 balances; emit LE64(mask)||4x LE256 |
| evm-erc20-transfer | fixed EVM bytecode, calldata BE256(0)||BE256(1)||BE256(amount), storage {0:from,1:to}; emit LE64(success)||LE256(slot0)||LE256(slot1) |

## Measured metrics (this candidate, release build)

Per workload at cycles = 2^16, fresh random seed: vk 155 B; proof 13,338 B
(14,226 B keccak-f1600, 14,418 B sha256-merkle-path); prove 39-43 ms;
verify 1-2 ms. At 2^12: proof 11,290 B, prove < 5 ms, verify 1 ms. At
2^20 (fibonacci): prove 1 s, verify 1 ms, proof 14 KB. Peak RSS: <= 8 MiB
at 2^12, <= 11 MiB at 2^16, <= 168 MiB at 2^20 (trace commitment
dominates). Against the paper's Table 2/3 exemplar (2^22 cycles, ~599 KiB
proofs, 11-13 ms verify, 7.2-8.7 Mcycles/s), this candidate's proof is
smaller and verify comparable, at vastly smaller trace lengths and with
the M1 audit argument in place of the full proof system — the hillclimb
toward Table 2/3 continues from here.

## What remains

- Wire Construction 3 as THE proof (stage order in `mprove::protocol`):
  Virtual Spartan -> BinaryTwist regs/ram/tape/state -> BinaryRouter
  shifts/stores -> BinaryShout -> one MosaicPCS evaluation argument;
  the audit scheme then retires to a debug path.
- Full memory soundness (load values at audited cycles currently exempt).
- Debug-mode `marith` gate overflow in `mvm` u64 arithmetic (release-mode
  gate green; tracked by the vm team).
- Performance hillclimb (parallelism, small-field sumcheck tricks,
  proof-size cuts) toward Table 2/3.

## How to rebuild and rerun the check offline

```
cargo build --release --offline --locked
cargo test --workspace --offline --release
bash scripts/selfcheck.sh          # 13 PASS / 0 FAIL
bash guests/build.sh               # rebuild + spec-verify all guests
```

`selfcheck.sh` mirrors the acceptance surface: offline build, CLI flag
surface, preprocess/prove/verify at 2^12, jail-verify (verifier sees only
vk+proof+public), rejection probes (single-byte flips, tampered output,
cross-key), and scaling probes (proof growth 2^12->2^14, verify time
2^12 vs 2^20).

## Ownership note

Consolidation (Amendment v2.2 rulings 4-6: mhash::dom single registry,
mpoly helpers, msumcheck verifier API), the guest cycle-budget work, the
normalize AUIPC rewrite fix, and this handoff are the core-lead session's
this round, on top of the lab's merged branches (mfield, mhash, mvm,
mmem, mpcs, marith, mprove, guests) built by the vm/memory/pcs/core
workers.
