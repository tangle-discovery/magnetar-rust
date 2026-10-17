# Magnetar guest workload — ABI test matrix (owner: vm lead)

One row per Table-1 workload. The expansions are the BINDING contract from
docs/WORKLOADS.md / inputs/commission.md; the expected-output functions live
exactly once in `guests/tests/workloads.rs` (written independently of the guest
sources) and are shared by every engine under test through the `Engine` trait.
An engine column records which execution paths the exact-output check has run
through. `gate V` = virtual cycles (incl. halted padding) at the gate budget;
`retired` = RV64I instructions:

- **ref** — `guests/tools/normalize` reference interpreter (independent RV64I
  semantics, second implementation)
- **interp** — `mvm::interp` (the prover's ground-truth interpreter)
- **micro** — `mvm::micro` micro-executor on the expanded program (the prover's
  witness source) — same-architectural-state cross-validation
- **gate** — marith trace builder + dual SIMD R1CS check `(A1z)◦(B1z)=C1z`,
  `(A2z)◦(B2z)=C2z` on every cycle (M2 deliverable; marks land per workload)

Seeds: 4 fixed (`seq`, `ascii`, `alt`, `ff`) + all-zero, per the harness.

| workload | seed expansion (binding) | output (binding) | cycles (interp)* | gate V | retired | ref | interp | micro | gate |
|---|---|---|---:|---:|---:|---|---|---|---|
| fibonacci | (x,y)=(b,c); (x,y)=(y,x+y) ×(16+(a&31)) | LE64(x) | 111 | 16384 | 241 | ok | ok | ok | ok |
| hot-cell-increment | cell=b; +=1 ×(16+(a&31)) | LE64(cell) | 28 | 16384 | 28 | ok | ok | ok | ok |
| stream-copy | copy [a,b,c,d] between disjoint arrays | 4×LE64 | 77 | 16384 | 77 | ok | ok | ok | ok |
| pointer-chase | next=[a&3,b&3,c&3,d&3]; start (d>>2)&3; follow 16+((d>>4)&31) | LE64(index) | 243 | 16384 | 321 | ok | ok | ok | ok |
| binary-search | sort [a,b,c] unsigned; lower-bound idx of d | LE64(idx) | 92 | 16384 | 100 | ok | ok | ok | ok |
| radix-sort-u64 | radix-sort [a,b,c,d] ascending | 4×LE64 | 21,742 | 65536 | 21,742 | ok | ok | ok | ok |
| lz4-decode | block 88 ‖ seed[0:8] ‖ 08 00 c0 ‖ seed[8:20] | 32 decoded bytes | 793 | 16384 | 793 | ok | ok | ok | ok |
| varint-decode | LEB128-encode each of [a,b,c,d]&(2^56−1), then decode | 4×LE64 | 705 | 16384 | 705 | ok | ok | ok | ok |
| sha256 | SHA256(seed) | 32 bytes | 22,762 | 65536 | 22,762 | ok | ok | ok | ok |
| keccak-f1600 | lanes[x+5y]=[a,b,c,d,0…]; 24 raw rounds | 25×LE64 | 98,997 | 262144 | 98,997 | ok | ok | ok | ok |
| sha256-merkle-path | h=SHA256(seed); s_i=SHA256(seed‖i); h=SHA256(s_i‖h) if bit i of a else SHA256(h‖s_i), i=0,1 | 32 bytes | 52,390 | 131072 | 52,359 | ok | ok | ok | ok |
| erc20-transfer | from,to,amount = rotl(seed,0/8/16B); checked from≥amount ∧ to+amount<2^256 | LE64(ok)‖LE256(from)‖LE256(to) | 331 | 16384 | 121 | ok | ok | ok | ok |
| erc20-transfer-from | + allowance≥amount, decrement | LE64(ok)‖LE256(from)‖LE256(to)‖LE256(allowance) | 496 | 16384 | 163 | ok | ok | ok | ok |
| erc20-mixed-block | balances=[from,to,amount,allowance]; i=0..7 transfer seed[i] acct i%4→(i+1)%4, checked | LE64(status_mask)‖4×LE256 | 2,565 | 16384 | 2,565 | ok | ok | ok | ok |
| evm-erc20-transfer | fixed bytecode, calldata BE256(0)‖BE256(1)‖BE256(amount), storage {0:from,1:to}; revert→restore+0 | LE64(ok)‖LE256(slot0)‖LE256(slot1) | 4,896 | 16384 | 2,126 | ok | ok | ok | ok |

`cargo test -p mvm --release --test workloads -- --nocapture`; gate V/retired from `cargo test -p marith --release --test gate gate_all_15 -- --nocapture` (final M3 pass, commit 0f99351). The dual-relation check (s1 over F2, s2 over GF(2^128)) holds on EVERY virtual cycle of every workload.

## Loader/ABI rejection matrix (mvm::elf, also binding)

20+ malformed ELFs rejected loudly: wrong magic, ELF32, big-endian,
e_machine≠243, e_flags≠0, e_phentsize≠56, overlapping PT_LOAD, ≥2^32 range,
>64 MiB segment, filesz>memsz, truncated, unknown ph type; entry outside X
segments faults at fetch (FetchOutsideImem). Stores into PF_X ranges fault;
loads at X-range addresses read the zero fill (director-confirmed ABI reading);
misaligned loads/stores fault per width; EBREAK faults; ECALL edges: offset
25..31 partial reads, offset ≥32 → 0, a7∉{1,2,3,93} faults, ECALL-3 a1∉[1,8]
faults, output >1 MiB faults, ECALL-93 a0≠0 faults.

## Normalizer self-checks

Every normalized ELF re-disassembles as 100% uncompressed RV64I with identical
absolute branch/jump targets; e_flags=0; phdrs 56B; PT_LOAD set per ABI.
RVC directed vectors per quadrant; M/A/F/D/C survivors rejected with pc+bytes.
