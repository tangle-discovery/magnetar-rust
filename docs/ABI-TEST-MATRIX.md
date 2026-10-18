# Magnetar guest workload — ABI test matrix (owner: vm lead)

One row per Table-1 workload. The expansions are the BINDING contract from
docs/WORKLOADS.md / inputs/commission.md; the expected-output functions live
exactly once in `guests/tests/workloads.rs` (written independently of the guest
sources) and are shared by every engine under test through the `Engine` trait.
An engine column records which execution paths the exact-output check has run
through:

- **ref** — `guests/tools/normalize` reference interpreter (independent RV64I
  semantics, second implementation)
- **interp** — `mvm::interp` (the prover's ground-truth interpreter)
- **micro** — `mvm::micro` micro-executor on the expanded program (the prover's
  witness source) — same-architectural-state cross-validation
- **gate** — marith trace builder + dual SIMD R1CS check `(A1z)◦(B1z)=C1z`,
  `(A2z)◦(B2z)=C2z` on every cycle (M2 deliverable; marks land per workload)

Seeds: 4 fixed (`seq`, `ascii`, `alt`, `ff`) + all-zero, per the harness —
plus the random-seed fuzz (`cargo test -p mvm --release --test
workloads_fuzz`, FUZZ_SEEDS random seeds, every workload's output checked
against the independent spec).

Cycle columns (re-censused 2026-10-18 at commit-level truth; the pre-c0f372d
numbers were stale): `interp` = mvm::interp architectural cycles at the `seq`
seed; `micro v_real` = true virtual cycles to the halting cycle at the
all-zero seed (what `--cycles` must bound; `cargo test -p mvm --release --test
micro_census`); `t` = padded trace length = next_pow2(v_real); `budget` = the
tight power-of-two `--cycles` the guest proves at (the deliverable's stated
per-workload cycle requirement).

| workload | seed expansion (binding) | output (binding) | interp | micro v_real | t | budget | ref | interp | micro | gate |
|---|---|---|---:|---:|---:|---:|---|---|---|---|
| fibonacci | (x,y)=(b,c); (x,y)=(y,x+y) ×(16+(a&31)) | LE64(x) | 108 | 109 | 128 | 4096 | ok | ok | ok | ok |
| hot-cell-increment | cell=b; +=1 ×(16+(a&31)) | LE64(cell) | 27 | 28 | 32 | 4096 | ok | ok | ok | ok |
| stream-copy | copy [a,b,c,d] between disjoint arrays | 4×LE64 | 49 | 50 | 64 | 4096 | ok | ok | ok | ok |
| pointer-chase | next=[a&3,b&3,c&3,d&3]; start (d>>2)&3; follow 16+((d>>4)&31) | LE64(index) | 241 | 140 | 256 | 4096 | ok | ok | ok | ok |
| binary-search | sort [a,b,c] unsigned; lower-bound idx of d | LE64(idx) | 57 | 58 | 64 | 4096 | ok | ok | ok | ok |
| radix-sort-u64 | radix-sort [a,b,c,d] ascending (4-element sorting network) | 4×LE64 | 67 | 68 | 128 | 4096 | ok | ok | ok | ok |
| lz4-decode | block 88 ‖ seed[0:8] ‖ 08 00 c0 ‖ seed[8:20] | 32 decoded bytes | 414 | 417 | 512 | 4096 | ok | ok | ok | ok |
| varint-decode | LEB128-encode each of [a,b,c,d]&(2^56−1), then decode | 4×LE64 | 638 | 159† | 256† | 4096 | ok | ok | ok | ok |
| sha256 | SHA256(seed) | 32 bytes | 3807 | 3826 | 4096 | 4096 | ok | ok | ok | ok |
| keccak-f1600 | lanes[x+5y]=[a,b,c,d,0…]; 24 raw rounds | 25×LE64 | 7038 | 7041 | 8192 | 8192 | ok | ok | ok | ok |
| sha256-merkle-path | h=SHA256(seed); s_i=SHA256(seed‖i); h=SHA256(s_i‖h) if bit i of a else SHA256(h‖s_i), i=0,1 | 32 bytes | 32651 | 32669 | 32768 | 32768 | ok | ok | ok | ok |
| erc20-transfer | from,to,amount = rotl(seed,0/8/16B); checked from≥amount ∧ to+amount<2^256 | LE64(ok)‖LE256(from)‖LE256(to) | 103 | 106 | 128 | 4096 | ok | ok | ok | ok |
| erc20-transfer-from | + allowance≥amount, decrement | LE64(ok)‖LE256(from)‖LE256(to)‖LE256(allowance) | 137 | 145 | 256 | 4096 | ok | ok | ok | ok |
| erc20-mixed-block | balances=[from,to,amount,allowance]; i=0..7 transfer seed[i] acct i%4→(i+1)%4, checked | LE64(status_mask)‖4×LE256 | 560 | 633 | 1024 | 4096 | ok | ok | ok | ok |
| evm-erc20-transfer | fixed bytecode, calldata BE256(0)‖BE256(1)‖BE256(amount), storage {0:from,1:to}; revert→restore+0 | LE64(ok)‖LE256(slot0)‖LE256(slot1) | 2490 | 2521 | 4096 | 4096 | ok | ok | ok | ok |

† varint is seed-length-dependent (LEB128 byte counts): 638 at the `seq`
seed, 159 at all-zero; worst-case seeds stay ≤ 4096 (the harness + fuzz
cover both ends).

## Why keccak-f1600 and sha256-merkle-path cannot prove at 2^12 (vm analysis, 2026-10-18)

13 of 15 workloads prove at `--cycles 4096` (full preprocess→prove→verify on
fresh random seeds). The two exceptions exceed 4096 by the algebraic floor of
their function in pure RV64I (no oracle: ARCHITECTURE.md mhash contract — "the
GUEST implements its own in RV64I; never share code paths"):

- **keccak-f1600**: one round in straight-line RV64I costs ≥ 213 instructions
  (θ 65: 20 column-xor + 20 d-compose + 25 apply; ρπ 72: 24 rotations × 3 ops,
  no rotate instruction in RV64I; χ 75: 25 × (not,and,xor), the !b term is
  never shared across outputs; ι 1). 24 rounds ≥ 5,112 + ≥ 90 I/O (4-word
  read, 25 × ≤8-byte emit) ≈ **5.2k instructions minimum** vs the measured
  7,041 (rustc opt-3, near its register-allocation ceiling with 25 lanes +
  5 parity + 5 d live). Over 4,096 by construction.
- **sha256-merkle-path**: the binding expansion forces SEVEN SHA-256 block
  compressions (1: h=SHA256(seed); 2×1: s_i=SHA256(seed‖i); 2×2: the final
  SHA256(s‖h) hashes exactly 64 bytes, which pads to two blocks). A
  fully-unrolled u32 compression costs ~3.4k RV64I instructions at rustc's
  ceiling (64 rounds × ~33 + 48 schedule extensions × ~20 + loads), measured
  3,826 total for the one-block sha256 guest. 7 × ~3.4k ≈ **23.8k minimum**
  vs the measured 32,669.

Their stated budgets are therefore 2^13 and 2^15 respectively — the tight
power-of-two bounds — and both prove+verify within them (13/15 at 2^12, 15/15
within the stated budgets). An M3 reading of "every workload at 2^12" is not
satisfiable by any faithful RV64I implementation of Table 1.

`cargo test -p mvm --release --test workloads -- --nocapture`; census via
`cargo test -p mvm --release --test micro_census -- --nocapture`; gate V via
`cargo test -p marith --release --test gate gate_all_15 -- --nocapture`. The
dual-relation check (s1 over F2, s2 over GF(2^128)) holds on EVERY virtual
cycle of every workload.
