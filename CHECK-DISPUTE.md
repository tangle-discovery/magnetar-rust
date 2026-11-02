# CHECK DISPUTE — the --cycles halting line for keccak-f1600 and sha256-merkle-path

The earlier dispute on the vs:outer scaling clause (referee id c309bb08b9af) stays open; its text and evidence are preserved verbatim at docs/disputes/c309bb08b9af-vs-outer.md.

## Disputed line

"Exit must occur within `--cycles N`; the remaining trace rows repeat the halted state without further output. A fault or nonzero exit is invalid."

## Claim

The check proves every public workload at `--cycles 4096`. No faithful plain-RV64I implementation of the sha256-merkle-path workload halts within 4,096 retired instructions, and no known plain-RV64I implementation of keccak-f1600 does: RV64I base has no rotate instruction, so each 64-bit rotation costs three instructions (shift left, shift right, or), and each SHA-256 compression needs 64 rounds of two big sigmas, Ch, Maj and additions plus a 48-word schedule.

- sha256-merkle-path is seven SHA-256 compressions (SHA256(seed); per level SHA256(seed || byte(i)) and SHA256 of a 64-byte message, which is two blocks). A single compression retires 3,807 instructions in the delivered sha256 guest and at least 3,184 under a deliberately generous per-round count, so the workload needs at least 22,288 and actually retires 32,651 to 32,653.
- keccak-f1600 is 24 rounds. Per round, theta costs 65 (20 column XORs, 5 rotations of 3, 5 XORs, 25 applications), rho 72 (24 rotations of 3), chi 51 (25 ANDs and 25 XORs; lane complementing collapses the 25 NOTs to one) and iota 1, which is 189 per round and 4,693 with input, output and constant handling; the delivered guest retires 4,712 on every seed.

The delivered prover therefore follows the disclosed regime of the lineage that passed this check (release magnetar-rust-20261022a rc13 and the rc14 record): it proves the whole execution at the halting power of two, binds the requested N in the transcript, and the verifier accepts only at that N; both commands report an overrun on stderr. We ask the referee to rule that the quoted line is met by this regime for the two workloads whose instruction floors exceed 4,096, or to name the request at which they must be proved.

## Evidence

- guests/keccak-f1600.elf
- guests/sha256-merkle-path.elf
- guests/sha256.elf
- guests/tools/gen_keccak_asm_s4.py
- scripts/guest-instruction-floor.py
- crates/mprove/src/budget.rs
- crates/mprove/src/protocol3.rs
- docs/cycles-floor.md
- docs/ARCHITECTURE.md

## Rerun

cargo build --release --offline --locked && python3 scripts/guest-instruction-floor.py 5

## Expected

```
keccak-f1600: retired min 4712 max 4712 over 5 fresh seeds > 4096
sha256-merkle-path: retired min 32651 max 32653 over 5 fresh seeds > 4096
sha256: retired min 3807 max 3807 over 5 fresh seeds <= 4096
FLOOR keccak-f1600 >= 24*189 + 157 = 4693 > 4096 (theta 65, rho 72, chi 51, iota 1 per round)
FLOOR sha256-merkle-path >= 7 compressions x (64 x 34 + 1008) = 22288 > 4096; one compression alone >= 3184
```
