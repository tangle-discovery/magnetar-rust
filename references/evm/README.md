# Real EVM token reference

The delivered four token guests match pinned upstream revm on 136 published
guest/input cases (34 seeds × four workloads). Twenty fresh Magnetar proofs
also emitted the same bytes and passed the separate verifier. Native replay
repeated all 136 engine and ELF runs, reverified all 20 saved proofs, rejected
changed public output and a corrupted proof, and rejected eight damaged
evidence fixtures. These are published reference tests; fresh hidden inputs
and acceptance by the independent claims auditor remain outside this result.

## Reproduce

From the repository root, with the supplied binaries:

```sh
python3 references/evm/audit.py --reexecute --reverify --self-test
```

It prints `EVM_AUDIT_PASS cases=136 proofs=20 reexecute=True reverify=True`.
For fresh external execution, guest execution and proofs:

```sh
bash references/evm/run.sh
```

The engine is an isolated locked Cargo workspace. Its first build needs
crates.io; the production Magnetar workspace still builds offline from its
unchanged vendor directory. `run.sh` builds the engine from outside the
repository to avoid inheriting the production source replacement. No
production dependency or Rust implementation changed.

Install toolchains in writable user directories if needed:

```sh
curl --fail --location https://sh.rustup.rs -o /home/agent/tools/rustup-init.sh
env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER CARGO_HOME=/home/agent/.cargo-evm RUSTUP_HOME=/home/agent/.rustup-evm sh /home/agent/tools/rustup-init.sh -y --profile minimal --default-toolchain 1.88.0 --no-modify-path
env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER CARGO_HOME=/home/agent/.cargo-evm RUSTUP_HOME=/home/agent/.rustup-evm /home/agent/.cargo-evm/bin/rustup toolchain install 1.90.0 --profile minimal
```

Rust 1.88 builds the external engine. Magnetar needs Rust 1.90 for stable
AVX-512/vpclmulqdq intrinsics. The initial 1.88 Magnetar failure is preserved
in [magnetar-build.log](native-logs/magnetar-build.log). The initial comparison
before `rvrun` existed is preserved in
[first-comparison.log](native-logs/first-comparison.log). Both were corrected
before comparison; no observed token disagreement or proof failure was hidden.
The engine route succeeded, so no geth fallback was needed.

## Identity and state

[sources.json](sources.json) pins crate tarball checksums, VCS metadata,
licences, binary SHA-256, host and toolchains. Upstream revm 19.7.0 is MIT;
its crate reports commit `0f035fe685576410f851bf035d321a021477bc84` in
`crates/revm`. The actually linked revm-interpreter 15.2.0 and primitives
15.2.0 report `bd961b7ad0ca04cbc3005af25c7bd000f8bed6aa` in the same upstream
repository. Both identities are recorded; dependency versions/checksums
are fixed in [Cargo.lock](engine/Cargo.lock). The upstream MIT licence is
preserved in [upstream-LICENSE](upstream-LICENSE). The ABI driver uses actual
`revm::Evm::transact_commit`; it contains no opcode interpreter or transfer
arithmetic. [Upstream source](https://github.com/bluealloy/revm/tree/0f035fe685576410f851bf035d321a021477bc84).

Production source was unchanged from base `94d1d9e`; current comparison
records report reference-code checkpoint `78eda1a`. Guest identities are
SHA-256 of the exact files selected by `magnetar.json`, not a recompiled host
version. Native executables were built with offline locked Cargo release.

## ABI and contract semantics

Every seed is exactly 32 bytes. For rotations 0,8,16,24, concatenate
`seed[rotation:] || seed[:rotation]` and decode as a little-endian unsigned
256-bit integer to obtain `from,to,amount,allowance`.

For EVM requests, calldata is exactly three 32-byte big-endian words:
`BE256(from-slot) || BE256(to-slot) || BE256(amount)`. Storage keys and values
are unsigned hexadecimal words (big-endian display), without `0x`.
Ordinary transfers use slots 0/1; transfer-from also initializes slot 2 with
allowance. Mixed blocks initialize slots 0..3 with all four expanded words
and run eight transactions on one database: account `i%4` to `(i+1)%4`,
amount `seed[i]`. Status bit `i` is the actual engine success flag. The host
only expands/encodes inputs and packs results. All external-result checks,
arithmetic, storage changes and rollback execute inside revm.

The first three workloads use EVM contracts assembled by `checked_contract`
in [compare.py](compare.py). The contract loads from/to/amount into memory,
rejects `from < amount` or modulo sum `< to`, and for transfer-from rejects
`allowance < amount`; then it performs SSTORE. Rejection executes REVERT
before any writes. This exactly expresses the commission's checked-overflow
semantics in a real EVM. These contracts are executable test programs, not
claims about a deployed ERC-20 implementation. Their exact bytecode is in
every case request and the result metadata.

The fourth workload executes **the commission's exact bytes**:
`60403560003554818110601d5781900360003555602035540160203555005b60006000fd`.
Calldata is `BE256(0) || BE256(1) || BE256(amount)` and storage is `{0:from,1:to}`.
Recipient arithmetic wraps modulo 2^256. The insufficient-funds branch
targets 0x1d, where STOP lives, rather than JUMPDEST at 0x1e. Real revm reports
`InvalidJump` with all gas consumed; the delivered guest remaps to 0x1e and
executes REVERT. Both produce public success=0 and unchanged storage. This
reference closes output equality only; it does not claim equal halt reasons,
gas accounting or a general-purpose correct EVM interpreter.

The driver selects Cancun, contract address 0x100, funded caller 0x200,
1,000,000 gas per call, zero gas price, no transferred ETH and no nonce
constraint. Output packing is `LE64(success-or-mask)` followed by each
post-execution storage value as LE256, in slot order. EVM return bytes are
empty because these contracts STOP or REVERT; they are recorded separately
as `return_hex`. The packed storage bytes are compared with actual guest
stdout and the proof CLI public `output`, never substituted for either.

## Cases and receipts

[results/current/results.json](results/current/results.json) contains all
seed bytes, calldata, initial storage, exact bytecode, native result reasons,
per-call storage, expected bytes, guest bytes and packed engine bytes. Each
row's `.revm.json` contains exact stdin/argv/stdout/stderr; `.guest.json`
contains the delivered ELF invocation and retired cycles. Each `.proof/`
directory preserves seed, key, proof, public JSON, all three CLI logs and
reverification logs. [comparison.tsv](results/current/comparison.tsv)
provides compact exact-byte rows for review.

Scenarios include zero and equal values, all-ff, increasing bytes, checked
overflow versus modulo overflow, insufficient funds, allowance-only failure,
and a mixed block with status mask 254 (first transfer fails on overflow;
the next seven succeed). Twenty-four further seeds use a fixed PRNG seed
`0x4d41474e45544152`. All 20 proof cases retire within 4096 cycles (maximum
2490), so the proof comparison does not rely on the inherited CLI's cycle
floor behavior. The earlier 132-case run is preserved under `results/full`;
its former `mixed-partial` label actually had all eight transfers succeed.
The current run adds a genuinely partial seed and calls that earlier seed
`mixed-balanced`.

The complete run used about 0.28 s summed external-engine subprocess wall
time, 0.23 s summed guest-execution subprocess wall time and 53 s summed proof
CLI/reverification subprocess wall time. These are reference test costs,
not paper performance results. Host/cgroup details are in `sources.json`;
peak RSS and financial cost were not measured for this comparison.

Root alone decides integration and claim-registry changes. The exact worker
ref is `refs/disco/magnetar-rust-sandbox-20261028a/sandbox-89638de6ad13`.
