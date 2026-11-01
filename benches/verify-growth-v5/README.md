# Current-source verification measurements

Build independently without editing the root workspace manifest:

```sh
env -u RUSTC_WRAPPER cargo build --release --offline --locked --manifest-path benches/verify-growth-v5/Cargo.toml
```

`verify-growth-v5` loads all input files before timing. It emits JSON lines for
VK parsing, public JSON parsing, C3 envelope decoding, full nested proof decoding, and the public
`verify_c3_for_cycles` call. Each has one warmup and three trials, with wall
nanoseconds and process CPU nanoseconds. The process CPU clock counts every
thread. RSS covers the whole process lifetime including file input, all parsing,
warmup and trials. It is never a per-stage peak or an allocation delta.

Full parsing calls the active source's public subproof decoders, retaining the
decoded allocations until after the timer. It performs no verification and
provides no soundness verdict. Combined-state framing uses the public section
reader; no shared codec is changed. The public C3 verifier takes proof bytes and decodes them internally. Its C3
envelope decoder also leaves nested protocol sections encoded. Consequently the
helper labels its verification timer `verify_api_including_proof_decode` and
declares `decoded_core_available=false`. A fully decoded verification timer is
UNKNOWN until the root supplies a public decoded entry point. Parsing durations
are measured separately, never subtracted from verification or treated as a
speedup. Production CLI process measurements remain a separate table on the
same source, inputs, build, host and quota.

`run.py --prepare-only --source <full-root-commit>` requires the release build,
selfcheck 14/14, current binding and FIPS gates already captured in the output
directory. It checks the inherited guest ELFs with current native occupancy and
independent QEMU, freezes native binaries, and writes `e20-proposal.json` without
launching an e20 proof. It never changes security parameters or guest ceilings.
The five ladder ELFs use genuine Fibonacci iterations and at most eight halted
rows, rather than a small computation padded to the requested trace length.

`run.py --source <commit> --points 12 14 16 18` makes fresh v5 proofs. Every
verification runs with a native Landlock denial canary and wait4 resource
receipt. For each rung it runs honest acceptance and wrong proof, public output,
key, request, and old v4 proof rejection. Each case has a process warmup and
three trials plus a helper process with internal warmup and three trials.

An e20 launch additionally requires `--ownership-receipt <root-receipt.json>`
matching the proposed source, seed, ELF, binaries, retired count, halted rows and
output. An exclusive durable launch marker prevents a second launch, including
after transport loss. Existing proofs use `--verify-only`. A v4 ownership receipt
cannot authorize v5. Completed v4 proofs and timings remain frozen.

`assess.py <honest-helper.log> --calibrate` first accepts the known-good receipt,
then rejects twenty-four incomplete or degraded receipts (missing stage trials,
NaN/blank/zero timing, missing scope/RSS/verdict, and report-only output).
The ladder additionally requires real changed-proof and changed-statement
rejection; a successful parse alone never establishes proof acceptance.
