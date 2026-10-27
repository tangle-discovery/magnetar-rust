---
kind: evidence
---
# Verify-growth lead independent checkpoint

Exact execution source: a19cd9f35a8602ae5b0e06485a71b82483afcb20. Team metadata commit809c5bd does not change built source. Branch: runs/magnetar-rust-sandbox-20261027f/sandbox-11c67c771e26. This page is partial evidence; no performance gain, independent reference settlement or full-gate pass is claimed.

Executed offline build: env CARGO_HOME=/home/agent/.cargo RUSTUP_HOME=/home/agent/.rustup PATH=/home/agent/.cargo/bin:$PATH RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER= cargo build --release --offline --locked. Exit0, Cargo release build21.31s. Rust1.91.1/LLVM21.1.2, x86_64. Native log: lead-control/build.log; hashes: lead-control/binaries.sha256. Then same environment bash scripts/selfcheck.sh exited0, PASS14 FAIL0 SKIP0. This uses zero-seed fixed guest traces; 1.0x proof growth and67ms->37ms verify is not a real e12/e20 growth observation.

Hardware observed: AMD EPYC-Genoa KVM, online CPUs0–7, CPU quota8, 16GiB memory cgroup. Paper uses12 M4 Max performance cores/128GiB. Different host numbers are labelled, never normalized into a claimed gain. Actual dollar cost UNKNOWN.

## Prerequisite completeness probe

The commission permits nonoverlapping PT_LOAD segments below2^32 and data initialized from non-X segments; no exclusion for data address0 exists. Fresh generated ELF has three plain RV64I instructions at0x10000 that exit0, no data accesses, and non-X PT_LOAD at address0 containing LE64(1). It is 8,200 bytes, ELF64 ET_EXEC machine243 e_flags0, 56-byte program headers, disjoint text/data, aligned and below bounds.

Observed native rvrun output is empty, exit0, cycles3; preprocess accepts and writes a155-byte key; prove returns exit1 with exact error: `magnetar-prove: nonzero initial data at address 0..8 occupies RAM cell 0, the memory model's default port on non-memory rows (unprovable)`. This is a completeness failure in a source-declared reserved-cell restriction, not dishonest acceptance. Source: crates/mprove/src/c3.rs in prove_c3_with_records. Root owns regime assessment/remediation and global gaps. Spike/QEMU output remains UNKNOWN; this internal interpreter probe does not close reference-rv64i.

Rerun from repo root: `python3 work/verify-growth/lead-control/initial-cell-zero.py --seed-hex dbad6df2ddbb1a1d4b8c5a7179e22626de22d2b58a1a302de1f47c968bb708f5`. Decisive stdout: `OBSERVED: native execution and preprocess succeed; valid initial cell0 data is unprovable`. The script regenerates the exact ELF and public seed. Native argv, exit statuses, stdout/stderr, ELF and seed hashes are in lead-control/initial-cell-zero/receipt.json. First pilot used an incorrect rvrun argument shape and returned UNEXPECTED; corrected invocation uses seed hex and --cycles4096, and all commands above were freshly rerun. No result was credited from the incorrect pilot.

All three Runtime workers remain admitted/acquiring at latest launch receipts, local live3 queued0. Their actual sandbox IDs are still UNKNOWN to this lead. Root alone monitors. c309bb08b9af remains unresolved; positive cycle flags are ignored by the current C3 verifier; no commission relaxation is made.
