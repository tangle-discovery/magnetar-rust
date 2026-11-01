---
kind: process
---
# profile-a baseline check-in

Baseline protocol source: 07ebbc0c94480111f20731ffa7e6434ba0b340ff. The baseline
crates tree is 5d2d91df2d477e4d01d315a6305221d5fec6fdd4. Own artifacts/scripts
are under artifacts/prover-rate/profile-a/. Native release binaries are copied
into bin/ and made read-only; frozen.json contains their exact hashes. The local
binary copies are not in git; rerun the exact offline locked build before freeze.

Sandbox sandbox-013829f7b9bd; hostname e0245cb07ff7; branch
runs/magnetar-rust-sandbox-20261101a/sandbox-013829f7b9bd. AMD EPYC-Genoa,
x86_64 Linux, CPU quota800000/100000=8, cpuset0-15, memory17179869184B=16GiB.
MAGNETAR_THREADS=8,RAYON_NUM_THREADS=8,TIMING=1,RSS=1. Rust1.90.0
(1159e78c4; LLVM20.1.8); release opt-level3,thinLTO,4codegenunits,panicabort.
No RUSTFLAGS/encoded flags. Ambient missing sccache wrapper unset. No tuning.

Source parameters S149,rho1/8; established security_bits0. Virtual discharge,
literal one total PCS evaluation, tape field support and noninteractive loss
still gate tuning. c309bb08b9af is unresolved. A different-host result is not a
controlled speedup; inherited current-release-j is separate source/hardware.

Locked offline native build passed in1m22s. Native e12 calibration completed:
4096 rows,3141retired/active,955halted;10.983523707s wall,10.676617childCPU,
308564KiB wait4lifetime peak. Native separate verifier and internal prover
self-verification accept. Mutation, wrong-output and exact-budget mismatch
reject. Selfcheck14passed,0failed,0skipped; its short padded scaling probes are
not true-trace2^20. Calibration-canaries data and independently recomputed
verdicts are kept separately. Sampling: nominal20ms; CPU tick10ms; samples
and external marker arrivals approximate; kernel wait4 gives child lifetime
CPU/maxRSS, excludes samplerCPU. Threads present differ from busy parallelism.

2^20 wall_s=UNKNOWN; reason=run pending
2^20 cpu_s=UNKNOWN; peak_rss=UNKNOWN; reason=run pending

Canonical current skill bytes used from .codex/skills (original mounted files):
- research-director SHA25665600ed2c3ec98d3b6800102d8842f4c750fe209a4a0daa278181c520ae4edb3
- be-ambitious SHA256f08bcd57bbdcfbfef2359e9d37ee051ce37b0febc7ffbf0202ba21ec916c8b34
- profile-authoring SHA256b4866cd22532def17c05a10144049073b40156dd82a71791fa9f5a094e15e2f9
Effective profile UNKNOWN (no effective-profile file exposed). The mounted
example is not the effective profile. Materialization receipts and all mounted
file hashes are in initial-identity.json. Available/accessed/applied skills are
distinguished by the read tool calls; no archived repair-mount versions used.

Failures retained: missing Cargo; missing sccache; unavailable canonical
/home/agent skills paths (the .codex mounts are available); driver header
misread corrected from canonical wire.rs with completed native data reused.
report_blocked was invoked with exact calls/errors; coordinator replies
unknown-tool for exec_command, so no successful retry is asserted.

Rerun from repo: python3 artifacts/prover-rate/profile-a/driver.py e20
This process has no timeout and does not poll for another run. If its native
directory exists without final.json, it refuses to duplicate it. Keep the
controller alive across turns. Root owns monitoring and operator owns stopping.

Native true-trace e20 launched2026-11-01T02:39:30Z in execsession52081.
Protocol source07ebbc0, harness-source6e5ec50; no binary or c3.rs edit.
Single immutable launch-snapshot includes exactargv, childPID, hardware and
initialrawlogs; later native final receipt remains authoritative. No proof
progress polling performed. Source work independently recordsT1048576,
retired732652,halted315924,4096witnesscolumns,59Mosaiccomponents,
2^33packedbits and2^26F128slots. model-ledger.json gives every stage's paper
construction model; paper does not publish per-stage CPU/RSS stopwatches.

Configured refspec pushes confirmed for6e5ec50 and7043967. Model/historical
lines remain evidence only: rc3Cargoopt3;oldvsouter1.216->4.482sover2doublings
=1.9198581362063956perdoubling;roughly1000xunbound. No tuning or speedup claim.
The Knowledge batch with75additional data/source/model/rawlog pages is pending
at this checkpoint (functions exec cell33); no write acknowledgement inferred.
Base64 chunk pages must materialize each part to the manifest's exact byte
length (fenced code adds a display newline); part hashes and reconstructed
proof/source manifest hashes must agree before use.
