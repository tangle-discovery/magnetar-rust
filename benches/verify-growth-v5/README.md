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
declares `decoded_core_available=false`. Parsing durations
are measured separately, never subtracted from verification or treated as a
speedup. Production CLI process measurements remain a separate table on the
same source, inputs, build, host and quota.

`verify-growth-decoded` adds an isolated benchmark-private decoded call. Run
`python3 benches/verify-growth-v5/generate_decoded.py` before its offline locked
build. The generator extracts private claim-assembly glue verbatim and makes
fourteen explicit substitutions in the production verification body: function
signature, borrowed envelope, output geometry, and decoded subproof borrows.
All cryptographic, transcript and codec routines remain the existing shared
public APIs. Reversing the substitutions must recover the exact original body.
A single extra guard rejects using decoded objects with another output geometry.
No production source, shared interface or security parameter is edited.

`decoded_run.py --out <arm>` times VK/public/full-proof parsing, the production
encoded API, and the borrowed decoded core separately, each with warmup plus
three trials. The complete helper child RSS comes from external native wait4;
the internal final getrusage snapshot is retained separately. Malformed typed
inputs may reject during parsing, in which case a core timer is unavailable.
The same helper also requires agreement with the production encoded API on all
honest and rejection cases. Its checker refuses 26 degraded receipts, and the
source audit refuses a rehashed adapter with its requested-budget check removed.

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

An e20 launch additionally requires `--ownership-receipt <receipt.json>`
matching the proposed source, seed, ELF, binaries, retired count, halted rows and
output. The receipt states its actual authorization origin: the current task
assignment or a separate root decision. A task-derived receipt makes no claim
to be root-authored; existing root profile inputs must be compared to avoid a
duplicate matching prove. An exclusive durable launch marker prevents a second launch, including
after transport loss. Existing proofs use `--verify-only`. A v4 ownership receipt
cannot authorize v5. Completed v4 proofs and timings remain frozen.

`assess.py <honest-helper.log> --calibrate` first accepts the known-good receipt,
then rejects twenty-four incomplete or degraded receipts (missing stage trials,
NaN/blank/zero timing, missing scope/RSS/verdict, and report-only output).
The ladder additionally requires real changed-proof and changed-statement
rejection; a successful parse alone never establishes proof acceptance.
