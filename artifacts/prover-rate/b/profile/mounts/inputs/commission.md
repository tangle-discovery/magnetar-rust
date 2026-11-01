# Goal

Drew, 2026-10-26: "the first move toward paper speed is to measure where a 2^20 prove spends its time, stage by stage, against the paper's own cost model. Then rebuild the stages that are orders of magnitude off. Micro-kernels come after." First publish a stage-by-stage 2^20 prover profile on the exact release build: elapsed time and CPU time, peak RSS, work units and parallelism for each stage, beside the paper's corresponding cost model, with source, inputs, command and hardware. Use that breakdown to redesign the dominant stages before tuning micro-kernels. The requester's diagnosis is that rc3 is opt-level3, its former quadratic is gone (1.92x per doubling), and it remains about1,000x off; validate those observations on the bound workload and separate them from new measurements.

Drew, 2026-10-26: run this tree on Tangle Sandbox with gpt-6.1-sol at xhigh reasoning on every node, using our Codex subscriptions. From your first turn, start three gap teams in parallel: prover rate, proof size and verify growth. Each lead starts at least three workers; keep all three teams active together, roughly 12–16 boxes including your own. Every Runtime worker and graph node gets its own sandbox; copy the mounted Codex profile with xhigh effort for each child and carry the canonical be-ambitious skill through every depth. Admit creates one at a time through the maintained box-admission path; serialized provisioning still leaves all admitted teams working concurrently. Record actual live boxes and active teams beside each release, and resolve an idle team's blocker before moving its work into a serial queue.

Drew, 2026-10-26: "I expect us to MATCH and then EXCEED THE PAPERS SPEED AND PROOF SIZES!" The correctness check is the gate; after it passes, keep climbing the paper's speed and proof-size bar. Apply skills/be-ambitious/SKILL.md before planning, and carry it to every child at every depth.

Drew, 2026-10-17: "use [free GLM 5.3 Flash] to actually build this zkvm out the most correct the most amazing ambitious thing". Build the most correct, most complete Magnetar zkVM in Rust: every component of the paper, sound end to end, at 120 bits, measured against the paper's own tables, and then better.

Drew, 2026-10-16, on Magnetar (Setty, Microsoft Research, ePrint 2026/2423): "can it build in complete rust like the most senior eng team would do https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf, implement the paper and prove it, that's the plays goal, we should run for literally as long as we can possibly do it" and "after its built we can hillclimb every metric about it, reduce proof size, reduce proving / verifying time, make it more parallelized, make ASICs and prove they're good, no fake bs, no overuse of mocked tests and unit tests."

Magnetar is the first transparent, hash-based, post-quantum zkVM for the general-purpose RV64I ISA, at 120 bits of provable security, whose security rests on standard hashes (SHA-256 or SHA-3) alone, with no trusted setup, no elliptic curves or lattices, no circuit-friendly hash, and no conjectured Reed-Solomon proximity gap. Build it in Rust from the paper and prove it works: a preprocessor that turns a program into a succinct verifying key, a prover that produces a succinct proof of an RV64I program execution on a given input, and a separate verifier that — holding only the verifying key, not the program — accepts an honest proof and rejects a dishonest one. The paper's parts are BinarySpartan (Spartan over binary fields, ePrint 2026/1656), Virtual Spartan, BinaryTwist and BinaryShout (Twist and Shout over binary fields, with the one-hotness refinement), BinaryRouter (sum-check arguments for bit routings: shifts and sub-word stores), and MosaicPCS over Ligerito (ePrint 2025/1187), with SHA-256 / SHA-3 Fiat-Shamir. No public BinarySpartan or Ligerito implementation was found, so this is a clean-room implementation from the paper; the paper text is mounted as the first source.

The brief is a starting point, not a fence, and it is not exhaustive or self-contained. Own this outcome as the most senior zkVM engineering team would. Reason from first principles about what a correct, sound, succinct implementation of this paper needs; find what the brief leaves out and fill it. The check, its bar, the deliverable and the bounds stay fixed; everything else — the architecture, the module seams, the memory layout, the arithmetization, the parallelism — is yours.

Drew, 2026-10-19: "use the most battle tested and professional libraries … to help" and "the point is one play that does everythign!" Build the way that senior team would. For every primitive a mature, audited, licence-compatible Rust crate already provides, reuse it, vendored so the offline build works. That covers binary tower and GF(2^128) field arithmetic with its SIMD backends (PCLMULQDQ, VPCLMULQDQ, GFNI, AVX-512, NEON/PMULL), SHA-256, SHA-3 and Merkle hashing, Reed-Solomon encoding and additive FFTs, multilinear polynomials, parallelism, and benchmarking. Spend the team on what no library provides: the paper's protocols, their soundness, and their speed. arkworks targets prime fields and elliptic curves, not this paper's binary tower fields, so look for libraries built for binary fields, and check each one's licence and fitness before you adopt it. Name each library choice and the alternatives you rejected in handoff.md. Code you already wrote stays only where it beats the library you measured it against.

Own the whole result, not one part of it: every component of the paper, its soundness at 120 bits, its speed, and its platforms (x86_64 and aarch64). Measure every release yourselves against the paper's Tables 2 and 3 at the paper's scale (2^20 to 2^24 cycles) with a benchmark you build, commit and re-run on every release tag, because the check proves only 4,096-cycle workloads. Put the numbers, the hardware and the trend in handoff.md.

## What the result must settle
Name each of these in your handoff, in the paper's own terms, because an expert would check them first:
- The RV64I semantics you prove: the fetch-decode-execute loop under the paper's Harvard architecture (public read-only instruction memory, separate mutable data memory), and which of the paper's virtual-instruction expansions, shifts and sub-word stores your BinaryRouter instances cover.
- The exact soundness your proof carries: the knowledge error of each reduction (Virtual Spartan, BinaryTwist, BinaryRouter, BinaryShout, the batching and ring-switching reduction, and the PCS evaluation argument), the field or ring each runs over, and the overall provable-security bit level, with the derivation. Target 120 bits; report whatever you reach.
- That the proof is succinct and binds what it claims: one MosaicPCS commitment and one evaluation argument per proof, a verifying key and a proof that each grow far slower than the trace length, a verifier whose running time grows far slower than the trace, and a proof bound to its program (through the key), its public input and its claimed public output.
- That Fiat-Shamir uses a standard hash (SHA-256 or SHA-3) across the whole proving machinery, with no algebraic hash, elliptic curve, lattice, trusted setup, or conjectured proximity gap anywhere in it.

# Use

The reader is a zkVM engineer or cryptographer — the kind of person who maintains SP1, Jolt, RISC Zero, ZisK, or leanVM, or who reviews ePrint 2026/2423 — who decides whether to adopt, extend, or recurse on a transparent post-quantum RV64I prover whose security rests on standard hashes alone. They clone the delivered Rust workspace, build it offline, preprocess, prove and verify the paper's workloads themselves, and read the handoff's account of the soundness and the measured metrics. The decision they make is whether this implementation is correct, sound, succinct, and fast enough to build on; the measured proving rate, proof size, verify time and peak RSS per workload are what they compare against Table 2/3 and against their own system.

# Deliverable

A single Rust workspace in `tangle-discovery/magnetar-rust`, committed as real files. Work in your `repo/` worktree, as inputs/repository.md says. The root integrates and pushes `runs/<runId>/main`, then tags and pushes `<runId>/rcN`. Workers commit and push their own branches. The check reads the pushed tag at the repository root. The workspace is self-contained and builds offline.

The proof system is three separate commands — preprocess, prove, verify — because a real succinct verifier does not re-run the program. **The verifier never receives the program**; it is given only a verifying key. The check enforces this: the verifier runs in a jail where the program files do not exist.

At the repository root:

- `magnetar.json` — a manifest the check reads (it is input, never the answer). One JSON object:

      {
        "security_bits": 120,
        "parameters": { "queries": 177, "rate": 0.25 },
        "build": ["cargo", "build", "--release", "--offline", "--locked"],
        "preprocess": ["target/release/magnetar-preprocess"],
        "prover": ["target/release/magnetar-prove"],
        "verifier": ["target/release/magnetar-verify"],
        "guests": {
          "fibonacci": "guests/fibonacci.elf",
          "hot-cell-increment": "guests/hot-cell-increment.elf",
          "stream-copy": "guests/stream-copy.elf",
          "pointer-chase": "guests/pointer-chase.elf",
          "binary-search": "guests/binary-search.elf",
          "radix-sort-u64": "guests/radix-sort-u64.elf",
          "lz4-decode": "guests/lz4-decode.elf",
          "varint-decode": "guests/varint-decode.elf",
          "sha256": "guests/sha256.elf",
          "keccak-f1600": "guests/keccak-f1600.elf",
          "sha256-merkle-path": "guests/sha256-merkle-path.elf",
          "erc20-transfer": "guests/erc20-transfer.elf",
          "erc20-transfer-from": "guests/erc20-transfer-from.elf",
          "erc20-mixed-block": "guests/erc20-mixed-block.elf",
          "evm-erc20-transfer": "guests/evm-erc20-transfer.elf"
        }
      }

  - `parameters`: the soundness parameters your proof actually uses: `queries`, the number of PCS proximity queries S, and `rate`, the Reed-Solomon code rate ρ. The check computes the provable bit level from them at its manifest stage, by the paper's §6.1 regime (proven proximity gaps within the unique-decoding radius only): S·(−log2((1+ρ)/2)) bits, 0.678·S at ρ = 1/4, so 120 bits needs S ≥ 177. Below 120 it refuses with a contract line naming the S that 120 needs. Without `parameters` it reads `QUERIES` and `LOG_INV_RATE` from `crates/mpcs/src/params.rs` instead. They must be the values your code uses; the claims auditor reads the code.
  - `security_bits`: the provable-security bit level you claim, a number. It is a declaration, never a pass condition: the check prints it beside the computed level and never trusts it, and a value above what `parameters` give fails "declared not computed". Declare what you reach; a level below 120 is a gap to name in `gaps.json`, and an honest one costs only the claims it touches.
  - `build`: the argv the check runs in the workspace root to build, with `cargo` as `argv[0]`. The check runs it jailed, with no network, the host's Rust toolchain under `~/.rustup` and the cargo proxies under `~/.cargo/bin` read-only, and a fresh writable `CARGO_HOME` and `HOME`. Build offline and self-contained: vendor your dependencies (a `vendor/` directory with a `.cargo/config.toml` that replaces `crates-io`) or depend only on `std`. State which in `handoff.md`. A build that needs the network, or crates not vendored, fails the check.
  - `preprocess`: the argv of the preprocessor. The check appends `--program <guest.elf> --vk <vk.bin>`. It reads **only** the program (no input) and writes a verifying key to `<vk.bin>`: a commitment to the program plus the public parameters the verifier needs. The key is **capped at 4096 bytes** — it commits to the program, it does not contain it. Exit 0 on success.
  - `prover`: the argv of the prover CLI. The check appends `--program <guest.elf> --input <seed.bin> --cycles <N> --proof <out.bin> --public <out.json>`. It runs the guest on the given input for `<N>` RV64I cycles, writes the proof bytes to `<out.bin>`, and writes the public instance to `<out.json>` as a JSON object with at least `{"program": "<hex>", "input": "<hex>", "output": "<lowercase hex of guest output bytes>"}` (the program's identity, the public input, and the claimed public output). Exit 0 on success.
  - `verifier`: the argv of the verifier CLI; `argv[0]` is a workspace-relative path to the built binary (it contains a `/`). The check appends `--vk <vk.bin> --cycles <N> --proof <proof.bin> --public <public.json>` and runs it in a jail **where the program files are absent**. It exits 0 only when the proof verifies for the program the key commits to, at that cycle count, with that public instance, and nonzero otherwise. The verifier does the real cryptographic check against the key; it does not re-execute the program (it cannot — it does not have it) and it never trusts a field in the proof that states its own validity.
  - `guests`: one RV64I ELF per workload, each the paper's Table 1 workload compiled from Rust (or C) source in this workspace to the RV64I ISA. A path may be produced by the build (for example under `target/`). The check asserts each is a 64-bit RISC-V ELF after the build and runs it in its RV64I interpreter on one public input; a file that is not a RISC-V ELF, or a guest that executes an instruction outside RV64I base, fails the check's guests stage with a contract line.

  **Command entries.** All three command `argv[0]` paths must resolve inside `target/release/` to executable native ELF binary targets built by Cargo from members of this workspace. Host commands and scripts such as `python3 x.py` are refused. Additional arguments remain permitted.

  **Guest execution ABI.** Guests are little-endian ELF64 `ET_EXEC`, `e_machine=243`, `e_flags=0`, with 56-byte program headers and nonoverlapping `PT_LOAD` segments below 2^32. Each segment is at most 64 MiB. `PF_X` segments form immutable instruction memory. Data memory is byte-addressed, initially the segment contents followed by zero-filled BSS; other data addresses below 2^32 initially read zero. Stores into instruction memory fault. All registers initially contain zero except `sp=0xfffff000`; execution starts at `e_entry`. Use uncompressed RV64I base instructions only, with naturally aligned loads/stores and 4-byte-aligned instruction fetches. No M/A/F/D/C extensions, privileged instructions or CSR calls. `FENCE` is a no-op in this single-threaded VM; `EBREAK` faults. Every retired instruction, including an `ECALL`, costs one cycle. Exit must occur within `--cycles N`; the remaining trace rows repeat the halted state without further output. A fault or nonzero exit is invalid.

  `ECALL` reads `a7` and has exactly these effects, leaving other registers unchanged:

  | a7 | Effect |
  |---|---|
  | 1 | Set `a0` to the input length, always 32. |
  | 2 | Read up to eight bytes at input byte offset `a0`, zero-pad on the right, and return their little-endian u64 in `a0`. Offsets at or beyond 32 return zero. |
  | 3 | Append the low `a1` bytes of `a0` in little-endian order to the public output. Require `1 <= a1 <= 8`; total output is at most 1 MiB. |
  | 93 | Halt successfully only if `a0=0`. |

  **Workload input and output ABI.** Each prove receives a fresh hidden 32-byte seed. The public JSON `input` is its exact lowercase hex, and `output` is the exact lowercase hex of the bytes emitted by the guest, with no prefix. `program` is a nonempty lowercase hex identity bound by the proof and verifying key. The following expansions are mandatory, not implementer-selected. Let `(a,b,c,d)` be the seed's four little-endian u64 words. `LE64` emits eight bytes; u64 arithmetic wraps modulo 2^64 unless a row says otherwise. Lists emit concatenated encodings. All hash outputs use standard digest byte order.

  | Workload | Seed expansion and exact output bytes |
  |---|---|
  | fibonacci | Start `(x,y)=(b,c)`; repeat `(x,y)=(y,x+y)` exactly `16+(a&31)` times. Emit `LE64(x)`. |
  | hot-cell-increment | Initialize a memory cell to `b`, increment it `16+(a&31)` times. Emit `LE64(cell)`. |
  | stream-copy | Copy `[a,b,c,d]` between disjoint arrays using loads and stores. Emit the destination as four `LE64` words. |
  | pointer-chase | The four-entry next table is `[a&3,b&3,c&3,d&3]`. Start at `(d>>2)&3`, follow it `16+((d>>4)&31)` times, emit `LE64(index)`. |
  | binary-search | Sort `[a,b,c]` as unsigned words. Search for the lower-bound insertion index of `d`, emit `LE64(index)`. |
  | radix-sort-u64 | Radix-sort `[a,b,c,d]` unsigned ascending, emit four `LE64` words. |
  | lz4-decode | Decode the raw LZ4 block `88 || seed[0:8] || 08 00 c0 || seed[8:20]` where constants are hex bytes. It contains eight literals, an offset-eight overlapping match of length twelve, and twelve final literals. Emit the decoded 32 bytes. |
  | varint-decode | Encode each of `[a,b,c,d] & (2^56-1)` as canonical unsigned LEB128, then decode the four values. Emit four `LE64` words. |
  | sha256 | Emit `hashlib.sha256(seed).digest()` as 32 bytes. |
  | keccak-f1600 | Initialize 25 little-endian u64 lanes, indexed `x+5*y`, to `[a,b,c,d,0,...,0]`. Apply all 24 rounds of Keccak-f[1600] once, emit all 25 lanes as `LE64`. This is the raw permutation, without SHA3 padding. |
  | sha256-merkle-path | Start `h=SHA256(seed)`. For levels `i=0,1`, let `s=SHA256(seed || byte(i))`; replace `h` by `SHA256(s || h)` if bit `i` of `a` is one, otherwise `SHA256(h || s)`. Emit the final 32-byte `h`. |
  | erc20-transfer | See token-state definitions below. Emit `LE64(success) || LE256(from) || LE256(to)` after a checked transfer of `amount` from `from` to `to`. |
  | erc20-transfer-from | Also require `allowance >= amount` and decrement it on success. Emit `LE64(success) || LE256(from) || LE256(to) || LE256(allowance)`. |
  | erc20-mixed-block | Start four balances `[from,to,amount,allowance]`. For `i=0..7` in order, transfer `seed[i]` from account `i%4` to `(i+1)%4` with the same checked rules. Emit `LE64(status_mask)` followed by four `LE256` balances; bit `i` is one exactly for a successful transfer. |
  | evm-erc20-transfer | Execute the fixed EVM bytecode below with calldata `BE256(0) || BE256(1) || BE256(amount)` and storage slots `{0:from,1:to}`. Emit `LE64(success) || LE256(slot0) || LE256(slot1)`. A revert restores storage and emits success zero. |

  Token-state definitions: `LE256` and `BE256` encode unsigned 256-bit integers as 32 bytes in the named byte order. `from`, `to`, `amount`, `allowance` are the little-endian integers of the seed rotated left by 0, 8, 16, 24 bytes respectively. Checked transfers succeed exactly when `from >= amount` and `to+amount < 2^256`; on failure all state stays unchanged. The fixed EVM bytecode is `60403560003554818110601d5781900360003555602035540160203555005b60006000fd`. It checks sender balance, subtracts the amount, adds it to the recipient with EVM's modulo-2^256 arithmetic, and reverts on insufficient balance. The guest must interpret this bytecode with EVM stack/storage semantics.

  The hidden check also supplies fresh generated RV64I ELFs under this execution ABI, with the same 32-byte input and hex output encoding. Their outputs are determined by execution, not by a workload name. Document the guest implementations and their source in `handoff.md`.

- `gaps.json` — every open gap you know of, a JSON list of `{"id": "<name>", "claims": ["<claim id from inputs/claims.json>", ...], "evidence": "<what is open and how you know>"}`; `[]` when none. A gap the check or the claims auditor finds that this file does not name fails the release ("undeclared gap"); a declared gap costs only the claims it names. A required claim with an open gap cannot be SOLVED, so close it.

- `handoff.md` — the account at the standard of ePrint 2026/2423 itself: the architecture and module seams; the four things the Goal's "What the result must settle" asks for (RV64I semantics covered, the soundness derivation and bit level, succinctness and binding, the standard-hash Fiat-Shamir); the guest input ABI per workload; how to rebuild and rerun the check offline; the measured proving rate, proof size, verifying-key size, verify time and peak RSS per workload at the check trace length and at the largest length you reached; and what remains (the parts of the paper not yet implemented, and the metrics still short of Table 2/3).

Self-check (the check is hidden because it carries soundness probes the agents must not see): build offline exactly as `build` says; preprocess each program to a key under 4096 bytes; for each workload, with a fresh random 32-byte input, run `prover` then `verifier` (given only the key) and confirm it exits 0; then confirm your verifier rejects (a) a proof with any byte flipped, (b) a public instance whose `output` was changed, and (c) a proof presented against another program's key. Confirm the proof grows far slower than the trace (prove at 2^12 and 2^14 cycles: quadrupling the cycles must not come close to quadrupling the proof). Confirm verify time grows far slower than the trace (verify at 2^12 and at 2^20 cycles: 256x the cycles must grow verify time by at most 8x — a verifier that re-executes grows roughly linearly and fails). Confirm `cargo build --release` succeeds from a clean checkout with the network off. Compute your bit level from `parameters` by the rule above; it must be at least 120. Proof time is a measured number, reported per workload against Table 3 and never a failure: a prove the check stops at its own limit reads unknown, and so does a check that does not finish in `check-minutes` (40).

# Bar

Drew, 2026-10-26: "I expect us to MATCH and then EXCEED THE PAPERS SPEED AND PROOF SIZES!"

The correctness, soundness and succinctness check remains the release gate. A passing check keeps the accepted version and continues the same run toward matching, then exceeding, the paper's measured implementation. It does not end this pursuit.

Read the canonical Table 2/3/8 targets from `bar.json`: at 2^22 cycles and 120-bit security, Table 3 reports 7.2–8.7 million cycles/s by workload; the optimized Table 8 rows report 9.5–12.8 million. Table 2 reports about 599 KiB proof size, 11–13 ms verification and 6 GiB peak RSS on 12 M4 Max performance cores. Match the published row's workload and measurement scope; compare optimized rows only where published. Primary outcome: each release's measured proving rate at 2^22 against 7.2 million cycles/s.

Every release reports proving rate, proof bytes, verifier milliseconds and prover peak RSS at BOTH 2^20 and 2^22 beside the applicable paper row. Each row names the exact commit, workload/input/trace length, command, native receipt, actual host, CPU model and core count. Report missing or timed-out measurements as UNKNOWN, retain their reason, and compare numbers per host without an invented normalization. A gain counts after independent remeasurement on the same workload, scale and host configuration.

Drew has not selected the reference machine [machine]. That decision does not block implementation, correctness checks or measurements on allocated Beelinks. Preserve every passing version while improving speed and size; make every later release satisfy the same correctness gate. ASIC claims require a measured cycle-accurate or RTL model, labeled separately from software.

# Anchors

<!-- What check v5 rests on (runner/calibration.mjs readAnchors). Drew approves this section and # Bar by their digest;
     agents propose changes and never approve them. Drafted from the anchors draft of 2026-10-19
     (~/reviews-mirror/2026-10-19-magnetar-anchors-draft.md) with Drew's calls of 2026-10-20 (~17:15Z): the 120 bits
     must be provable as the paper claims; the 300 s per-prove cap is a measured number, never a floor. The reference
     machine and the outside expert are not decided: they stand below as `proposed: awaiting Drew`, name no stage, and
     never block a press or a verdict. -->
- math [bits] (manifest): ePrint 2026/2423 §6.1: 120 bits of provable security, with only the proven Reed-Solomon proximity gap within the unique-decoding radius (its reference [5]). S queries at rate ρ each pass a far word with probability (1+ρ)/2, so they give S·(−log2((1+ρ)/2)) bits. The check computes it from magnetar.json `parameters`, else the release's `QUERIES` and `LOG_INV_RATE`, and refuses below 120: 64 queries at rate 1/4 give 43.4, and 120 needs 177. runner/play-claims.mjs computes the same formula, and a parity test holds them equal.
- reference [rv64i] (guests, hidden): The RISC-V unprivileged ISA's RV64I base: the check decodes its 52 instructions and nothing else, runs each guest on a public input at the guests stage, and at the hidden stage re-executes every delivered guest and three generated programs by the same semantics, each output compared with the workload's function the Deliverable states.
- reference [fips] (workloads, hidden): FIPS 180-4 SHA-256 through Python's hashlib gives the sha256 and sha256-merkle-path outputs; FIPS 202 Keccak-f[1600] gives keccak-f1600's.
- math [soundness] (hidden): Theorem 1's knowledge soundness, probed: a proof with any byte flipped, a changed public output, and a proof against another program's key are each rejected.
- math [succinct] (hidden): Succinctness: the proof grows at most 2x for 4x the trace, and verify time at most 8x for 256x.
- self [interpreter] (workloads): The check's own Python RV64I interpreter and small EVM implement [rv64i] and the Deliverable's workload functions: they give the other 12 workloads' expected outputs here and in the hidden stage's re-executions. No independent executor (Spike, or another zkVM on the same guests) runs beside them yet.
- measurement [tables]: Tables 2, 3 and 8 at 2^22 cycles on 12 M4 Max performance cores: proving rate, proof size, verify time and peak RSS, scored on the run page from bar.json and never a pass condition. Proof time per prove is one of these measured numbers, never a floor (the 300 s cap is reported, never failed on).
- measurement [machine]: proposed: awaiting Drew: the reference machine is undecided. The paper used 12 M4 Max performance cores; until Drew names the comparison machine, report every number per actual host, CPU and core count, provisionally and without normalization.
- reference [expert]: proposed: awaiting Drew: an outside expert, a zkVM cryptographer outside Tangle, to be named, reviews the soundness derivation in handoff.md.
- intent [drew]: Drew, 2026-10-17: "use [free GLM 5.3 Flash] to actually build this zkvm out the most correct the most amazing ambitious thing"; 2026-10-19: "the most battle tested and professional libraries" and "the point is one play that does everythign!"

Hidden stages: hidden

Goal clauses:
- correct on every workload against an independent reference [interpreter]
- at least 120 bits of soundness, computed by the paper's rule [bits]
- succinct: proof size and verify time grow far slower than the trace [succinct]
- all 16 of the paper's components implemented and probed

# Pitfalls

- No mocked or unit-test "proof." The check refuses a deliverable whose preprocess, prover and verifier do not build and run as CLIs over real RV64I ELF programs; a passing test suite is not a proof. New behavior gets an invariant, property, scenario or contract test, never a new mock unit test.
- The verifier never sees the program, so it cannot re-execute it. The check gives the verifier only the verifying key and runs it in a jail where the program files do not exist. A "proof" that is a hash of (program, input, output) checked by a verifier that re-runs the program is the fake this guards against: the key is capped at 4096 bytes so it cannot carry the program; preprocess sees no input so the key cannot precompute the output of the check's fresh hidden input; and verify time must grow far slower than the trace (2^12 vs 2^20 cycles, at most 8x), so a verifier that re-executes is caught.
- No verifier that skips the check. The check corrupts the proof, changes the claimed output, and presents a proof against another program's key; a verifier that accepts any of these fails. A verifier that always returns success fails.
- No non-succinct proof or key. A proof (or a verifying key) that is linear in the trace or embeds the program is refused: the key cap is 4096 bytes, and the proof is proved at two trace lengths and must grow far slower than the trace. A trace replay, compressed or not, grows with the trace and fails.
- No typed security. The check computes the bit level from `parameters` (else your `params.rs` constants) and refuses it below 120; a typed `security_bits` is printed beside it and never trusted, and a 4^-S style derivation that holds only for exact codewords is a weakened regime the claims auditor files against `security-bits`. Below 120, say so in `security_bits` and `gaps.json`, then raise S. Settle regimes and parameters before tuning speed.
- No copying unlicensed code. This is a clean-room implementation from the paper (CC BY 4.0) and the cited works; do not copy code under a licence that forbids it. Vendored dependencies must be licence-compatible.
- No network at build or check time. The build runs with the network off; vendor dependencies or depend only on `std`.
- The guests must be real RV64I. Each workload's program is a 64-bit RISC-V ELF compiled from source in the workspace for plain rv64i; the check reads the ELF header, runs each guest, and refuses any instruction outside RV64I base (18b's sha256 guest used Zbb's rev8).
- Phrase soundness work as verification: ask that a verifier reject a modified proof (a corrupted proof, a changed claimed output, or a proof against another program's key) and report which check catches it. The model provider's content filter refuses some security-style task wording, and refuses the same prompt again on every retry; that agent then fails at once with "refused by the model provider's content filter". Reword the task in verification terms; never resend it unchanged.

# Leads

- prover-rate: own proving throughput against the paper's 7.2M cycles/s. Begin with the exact release build's stage-by-stage2^20 profile and paper cost model, then redesign the dominant stages. Start at least three workers in parallel on independent measured causes; preserve correctness, soundness and the shared primitive interfaces.
- proof-size: own proof bytes against the paper's ~599 KiB. Build on 25b's 2^20 anatomy (~934 KiB, including twist codecs and a ~595 KB Mosaic opening), first binding that inherited measurement to its source and workload. Start at least three workers in parallel, preserve 120-bit soundness, and publish the byte accounting before and after each change.
- verify-growth: own verifier scaling against the published at-most 8x growth bar. Build on 22a's Route A tensor-basis candidate and retain its measurement caveats. Start at least three workers in parallel; compare exact source/input/hardware and keep both honest proofs and rejection probes intact.

The root integrates all three teams into `runs/<runId>/main`, owns every release tag, and keeps one implementation of each field, hash, transcript and PCS. Publish shared interfaces early, merge checked branches frequently, run `scripts/selfcheck.sh` on the merge commit, and keep the offline locked build green. All three gap teams start in the first turn and continue together; the root remains responsible for the full RV64I semantics, every paper component and 120-bit soundness across their changes.

## Success check

The requester withholds the script. A pass requires exit 0 and a stdout line starting SOLVED; UNKNOWN reaches no verdict. Limit: 40 minutes.

Repository: https://github.com/tangle-discovery/magnetar-rust; the check reads the newest pushed run release tag.

The Lab checks your newest release tag each time its previous check has ended. Stop: deadline. Check: gate. Feedback: contract.

## Claims

This play replicates Magnetar (Setty, Microsoft Research), ePrint 2026/2423, revised 2026-10-15 claim by claim. inputs/claims.json lists its 40 claims (36 required), each with its section, regime, kind and the check stage or reviewer that settles it. The Lab computes every computed claim from the parameters your release declares in magnetar.json and never trusts a typed value: a declared value above what its parameters give fails "declared not computed". Name every open gap you know of in gaps.json at the release root, a list of {"id", "claims": [claim ids], "evidence"}: a gap the check or the claims auditor finds that gaps.json does not name fails the release as "undeclared gap", while a declared gap costs only the claims it names. SOLVED needs every required claim settled, with no open gap on it. A claims-auditor on a model family other than yours recomputes each computed claim and tries to break each reviewed one, on every release. 4 claims (rate-table3, proof-verify-table2, rate-opt-table8, outside-soundness-review) rest on an anchor not yet decided ("anchor": "proposed"): they are reported as provisional and never block SOLVED.

## Sources

- plays/magnetar-rust/previous/21c-rc5/handoff.md (mounted at inputs/sources/handoff.md)
- plays/magnetar-rust/previous/21c-rc5/benches/v6-battery.md (mounted at inputs/sources/v6-battery.md)
- plays/magnetar-rust/previous/21c-rc5/gaps.json.md (mounted at inputs/sources/gaps.json.md)
- plays/magnetar-rust/previous/21c-rc5/review/open-blockers.md (mounted at inputs/sources/open-blockers.md)
- plays/magnetar-rust/previous/21c-rc5/provenance.json (mounted at inputs/sources/provenance.json)
- docs/sources/magnetar-2026-2423.txt (mounted at inputs/sources/magnetar-2026-2423.txt)
- https://eprint.iacr.org/2026/2423
- https://eprint.iacr.org/2026/2423.pdf
- https://eprint.iacr.org/2026/1656
- https://eprint.iacr.org/2025/1187
- https://eprint.iacr.org/2026/1656.pdf
- https://github.com/a16z/jolt
- https://github.com/leanEthereum/leanVM
- https://github.com/0xPolygonHermez/zisk
- https://doi.org/10.6028/NIST.FIPS.205

## Output standard

Your pages have a human reader: Drew, not a specialist in binary fields, decides what to do next from the first screen. skills/reader-quality measures them against this standard (prose.mjs, audit.mjs, coldread.mjs). They are done when three cold readers shown only the first screen say what to do, how sure it is and what would change it, stuck on about as few words as an expert's memo; a passing check does not finish them. When they pass, add the line "COLD READER PASSED: <what the readers said to do and how sure, and their stuck counts>" to review/log.md. At your first turn, beside your first research lead, spawn the communicator inputs/directors/communicator.json, adding only its task: the team's expert technical writer for this reader. It owns the reader page from the start, keeps it current at every release, asks your researchers what their pages leave unclear and climbs the cold readers' number; answer what it asks, and resume it (spawn_worker continuity: resume) after each release with what changed.

{
 "pages": [
  "handoff.md"
 ],
 "words": null,
 "exemplars": [],
 "jargon": [
  "Mode A",
  "Mode B",
  "release candidate",
  "success check",
  "checker",
  "readback",
  "hash",
  "handoff",
  "Knowledge page",
  "run id",
  "subagent"
 ],
 "glossary": null,
 "traced": true,
 "use": "Drew, not a specialist in binary fields, decides what to do next from the first screen."
}

## Bounds

The operator owns stopping; hours is an advisory expectation. Subscription seats only.

## Agent graphs

Runtime run_graph is granted to manager profiles and their examples.

## Code repository

Work in repo/, a clone of https://github.com/tangle-discovery/magnetar-rust. Local branches are runs/magnetar-rust-sandbox-20261101b/<sandbox-id>; commit and push each working step with git -C repo push (the configured refspec publishes your branch under refs/disco/magnetar-rust-sandbox-20261101b/). Never push scratch branches or tags into refs/heads or refs/tags. Keep credentials private.

The root integrates worker refs into local runs/magnetar-rust-sandbox-20261101b/main and pushes HEAD:refs/heads/runs/magnetar-rust-sandbox-20261101b. Fetch workers with git -C repo fetch origin '+refs/disco/magnetar-rust-sandbox-20261101b/*:refs/disco/magnetar-rust-sandbox-20261101b/*'. Only the root submits immutable candidates: git -C repo push origin HEAD:refs/disco/magnetar-rust-sandbox-20261101b/rc/N, replacing N with the next integer. Only checked improvements over main become record tags, GitHub Releases and promotion PRs. The keeper maintains RECORDS.md. Research notes belong in Knowledge pages.

If you can show that no faithful implementation of the Deliverable can meet a check line, dispute it instead of working around it: commit CHECK-DISPUTE.md at your worktree's root on your branch, with the headings "## Disputed line" (the line verbatim), "## Claim", "## Evidence" (committed files, one per "- " line), "## Rerun" (one command) and "## Expected" (what it prints). A referee outside this run reruns your evidence and rules, and the ruling comes back to the root as a note. Keep working while it is open; never relax or edit the check yourself.
