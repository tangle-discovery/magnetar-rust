# Crash-hunt — reproduced classes, the fix, and the fuzz coverage map (s27)

kind: evidence
owner: s27 crash-hunt (supervised-manager-109f001673f0)
date: 2026-10-28/29

## Class 1 (THE check's crash, rc17 AND rc18): the window overlap — FIXED at rc19

Root cause (found by the root via scripts/window-overlap-probe.sh; my
independent code reading agrees): the commission's Guest execution ABI
makes data memory the FLAT 2^32-byte space with NO reserved region
("other data addresses below 2^32 initially read zero"), but repr
stage 2 faulted guest stores into the machine-reserved output window
[2^29, 2^29+1MiB) with Fault::StoreToOutput — an ABI violation. The
check's fresh-ELF generator draws arbitrary PT_LOAD layouts; its draw 0
stored there; the prover exited 1 with the fault on STDERR ONLY —
messageless to the check (which shows stdout).

Why rc16 passed and rc17/rc18 failed: the reservation arrived with
stage 2 (rc17). The identical verdict at rc17 and rc18 (same 1,024
cycles, draw 0) pins the check's draw as deterministic across runs.

THE FIX is rc19 (s26, INTEGRATE 2b76983): the ECALL-3 SHADOW — Fault::
StoreToOutput and the RAM window are gone, guest memory is flat, the
OWT re-derived as the shadow output stage, stdout fault mirror,
battery G1-G13 (G12 = the window class dead). CHECK VERDICT AT rc19
(CHECK.md, the Lab, 2026-10-28T18:45Z): "the check passed" — stage 6/6
hidden, 15/15 public workloads.

MY PARALLEL FIX, dropped deliberately: I implemented the same class
independently (P-ZERO shadow: emit rows carry ram_r=ram_wv=0,
store_en=false; the pair rides in store_copy; emit rows leave the
twist/router; the OWT rebuilt over trace rows claiming Flags/RamWa/
StoreCopy bits; store.excl deleted; bind.store_en = class[STORE]) —
compiles, unit tests green — but s26's rc19 landed first with a deeper
landing (soundness stack, byteid classification, fresh baseline,
battery). Commit 2fcf75a drops mine for rc19's; the value I kept: the
fuzz generator/reference-interpreter/driver, the exit-path audit, and
two stdout-mirror gap closures (05f17bc: magnetar-preprocess's Err
path + magnetar-prove's panic hook — both were stderr-only at rc19).

## Class 2 (latent, NOT the check's draw): the RAM0 high-data window

Reproduced by my generator's gap-highdata class: NONZERO initial data
at or above 2^28 bytes is CLEANLY rejected (preprocess: "data segment
byte ... lies above the committable initial-image window (2^25
words)"). Legal-per-commission; honest rejection (message now on
stdout too); unprovable in the current dense-RAM0 representation —
sparse RAM0 is the paper-level fix. NOT rc19-blocking (rc16 passed
with the same limit). The coverage map's largest hole.

## Class 3 (latent): the 2^27-word aliasing space

Addresses at/above 2^30 alias mod 2^30 into the twist's 2^27-word RAM
model; the c3.rs wide-fuzz guards CLEANLY REJECT any guest whose two
accesses collide in one cell from different real addresses. The stack
(sp=0xfffff000) always aliases — consistent while no partner address
is touched. My generator exercises the consistent path (high-BSS +
stack stores) and never draws colliding pairs. Full fix = RAM_A 27->30
(a layout move). Not rc19-blocking (rc16-compatible).

## The fuzz campaign (rc19 code): 1,392 draws, ZERO prover anomalies

Batches (all preprocess -> prove -> verify -> output == refint):
- pilot 96 @1024: 63 pass / 32 expected / 1 genbug / 0 crash
- m1 180 @1024: 119/59/2/0; m2 180: 128/50/2/0; m3 180: 124/54/2/0
- m4 180: 115/64/0/1 -> the ONE "crash" (fz00011139) triaged: prover
  == walker != refint — MY reference interpreter was wrong (ECALL-1/2
  results must land in a0/x10, not rd=x0; commit 690ebbf); re-run m4r
  180: 116/64/0/0 — dissolved
- m5 180 @1024: 125/55/0/0
- sweeps: s4096 100: 70/30/0/0; s256 80: 53/27/0/0; s16k 36: 17/19/0/0
TOTAL: 1,392 draws (1,212 unique seeds; m4's range re-run post-fix) at
--cycles 256/1024/4096/16384. Expected rejections all match documented
classes (RAM0 window; budget-capped nohalts). Every prove that ran
verified ACCEPT; every verified output matched the independent model.
The rc19 flat-memory + shadow-window semantics hold across the full
randomized surface: all 47 instructions, every load/store width, every
emission length 1..8 at every word phase (crossings, same-word
repeats, zero-tail ECALL-2 reads), window-region and high-address data
segments, taken/untaken branches, jal/jalr hops, bounded loops,
never-halting draws.

Honest limits: my models disagreed with each other on ~5% of draws
before the ECALL fix and ~5% (walker-side, register values only)
after — the prover agreed with the CORRECT model in every triaged
case; no draw exercised an ELF the strict gate rejects beyond the
documented classes. The gate's 2700s hold limit bounded batch sizes;
beelink1's toolchain outage made several attempts land-and-fail fast.

## Coverage map for the next pass

Covered green: window-region stores (the fixed class), all-instruction
execution mixes, all emission patterns, budget-capped guests, high-BSS
data. Known holes (clean rejections today): nonzero data above 2^28
(RAM0), cross-2^30 alias pairs, nonzero data at address 0..8 (cell 0).
The exit-path page (00) enumerates every remaining messageless-exit
candidate: none exist in the tree as of 05f17bc.

## Note on delivery

The Knowledge record tool rejected every proposal this session
(coordinator probe confirmed the failure under my identity); these
pages are committed here as the faithful fallback. They belong at
pages/magnetar-rust/work/verify-scale/crash-hunt/{00-exit-paths,
01-generator,02-reproductions}.md when the store accepts writes again.
