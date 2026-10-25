# verdict-hunt — gate runbook (committed at 16f6eaf)

Every measurement runs at the committed HEAD of branch
runs/magnetar-rust-20261022a/supervised-manager-a021f95d5cf2 through
`beelink-gate -- <cmd>` (one heavy job at a time). Jobs, in order:

## Job A — corpus sweep of every committed ELF (mission 1)
```
cargo build --release --offline --locked \
  && ROOT=$PWD CARGO_TARGET_DIR=$PWD/target bash scripts/crash-hunt.sh --small
```
`--small` skips .eK.elf K>=17 (the prove-scale lead owns those rungs and
the v6 battery owns the output-heavy axis); tapeflood-scale.* is skipped
inside the script by design. Expected: `crash hunt done: ... CRASH=0`.

## Job B — fresh corpus + tamper depth (missions 2+3)
```
bash scripts/verdict-hunt/sweep.sh --cycles-floor-check \
  && python3 scripts/verdict-hunt/tamper_depth.py fibonacci \
  && python3 scripts/verdict-hunt/tamper_depth.py tape-flood
```
82 corpus cases (classifications per sweep.sh header) + ~100 tamper
mutants x2 guests + the cycles acceptance region. FINDING lines are the
deliverable triggers. tape-flood prove costs ~30-150 s.

## Job C — v6 smoke + odd-class output-heavy (mission 1/2 boundary)
```
bash scripts/v6-battery.sh --smoke \
  && bash scripts/v6-battery.sh --classes "13 15" --shapes "tapeflood-scale" --skip-build
```
Classes 13/15 output-heavy (5,600 B / 12,288 B) were never run by the
mirror battery (its default classes are 12/14/16).

## Job D — output-heavy MAX draws (uncovered cells)
```
bash scripts/verdict-hunt/tf_max.sh
```
tapeflood-max at e14 11,600 B / e15 23,200 B / e16 46,400 B (the
per-class ABI maxima at ~11 retired/word; the battery drew 8/12/16 KiB).
Proves serialized, 3600 s cap each, peak RSS + wall + verify recorded.
OOM-kill/panic = FINDING; TIMEOUT recorded honestly as TIMEOUT.

## Bookkeeping
- gate logs land in state/beelink/<id>.log (find via the request id).
- every finding: reproduce, minimize, commit under benches/verdict-hunt/,
  record a result page with rerun_command.
- no cargo/rustc/magnetar-* runs on THIS host, ever.
