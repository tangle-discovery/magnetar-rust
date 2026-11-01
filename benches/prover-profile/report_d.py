#!/usr/bin/env python3
"""Render route-d source-bound data; preserve the diagnostic scope in every report."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT/'artifacts/prover-rate/d/profile'

MODEL = {
 'guest_exec': ('732652 retirements; 315924 halted rows', 'Execution/trace; paper §6.1 end-to-end scope'),
 'build_vs': ('T × 4096 logical witness bits', 'Dual SIMD R1CS, shared witness (§5.1)'),
 'prepare_pcs': ('59 components; 7281311808 component bits; 2^26 F128 slots', 'Pack 128 bits/slot; disjoint subcubes (§§4.3,5.2)'),
 'prove_vs': ('T=2^20; binary nnz 7454/7336/811; field nnz 68/3138/192', 'Two outer sumchecks, shared inner and per-segment claims (§5.3)'),
 'twist_regs': ('T rows; 32 registers; two reads/one write', 'BinaryTwist: linear work in T at fixed widths (§4.4)'),
 'twist_ram': ('T rows; 27 address bits; one read/one write', 'BinaryTwist memory consistency (§4.4)'),
 'tape': ('T rows; 32 input/8 output bytes', 'Explicit public I/O consistency; no separate paper stopwatch'),
 'scan': ('T rows; one-cell scan', 'Implementation I/O memory-consistency link'),
 'state': ('T rows; entry/final and adjacent-state checks', 'Next multilinear extension and continuity (§5.1 Remark 4)'),
 'shift': ('T rows; fixed word/routing dimensions', 'BinaryRouter sparse public routing; logarithmic rounds (§5.4)'),
 'store': ('T rows; four store widths', 'BinaryRouter with byte-offset claims (§5.4)'),
 'shout': ('T rows; ROM address dimension 6', 'BinaryShout lookup and exact-one refinement (§4.4)'),
 'assemble': ('10 protocol sections plus exact-request section', 'Lift and batch committed evaluations (§5.2)'),
 'pcs': ('2^26 F128 slots; dims [(20,6),(15,5)]; S149/rho1/8', 'Batching, ring switching and Ligerito (§5.2)'),
 'rom_open': ('Preprocessed ROM table', 'Additional current evaluation argument; total-one gap open'),
 'ram0_open': ('Preprocessed initial RAM table', 'Additional current evaluation argument; total-one gap open'),
 'serialize': ('Mosaic encoding; remaining encoding follows marker', 'Canonical encoding; no paper stage milliseconds'),
 'cli_tail_selfverify_io': ('Remaining encoding/framing, self-verification, writes', 'Outside an exact internal proof-generation stopwatch'),
}


def main():
    a = json.loads((OUT/'e20/assessment.json').read_text())
    assert a['status'] == 'SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID'
    s = a['stage_accounting']
    final = json.loads((OUT/'e20/native/final.json').read_text())
    freeze = json.loads((OUT/'freeze.json').read_text())
    meta = json.loads((OUT/'e20/native/meta.json').read_text())
    rows = []
    for r in s['stages']:
        work, model = MODEL[r['stage']]
        rows.append(f"|{r['stage']}|{r['wall_s_arrival']:.6f}|{r['cpu_s_sampled']:.6f}|"
                    f"{r['rss_kib_sampled_peak']/2**20:.4f}|{r['observed_cpu_parallelism']:.3f}|"
                    f"{r['threads_max_observed']}|{work}|{model}|")
    dominant = sorted(s['stages'], key=lambda x: -x['wall_s_arrival'])[:4]
    dominant_text = ', '.join(f"{x['stage']} {x['wall_s_arrival']:.2f} s" for x in dominant)
    witness_scope = sum(x['wall_s_arrival'] for x in s['stages'] if x['stage'] not in ['guest_exec','build_vs','cli_tail_selfverify_io'])
    text = f'''---
kind: evidence
---
# Current source 2^20 diagnostic

The proof completed and a separate honest verifier accepted it. CLI elapsed time was {s['wall_s_lifetime']:.6f} seconds, kernel CPU time {s['cpu_s_wait4']:.6f} seconds, kernel lifetime maxRSS {s['rss_kib_lifetime_peak_wait4']} KiB ({s['rss_kib_lifetime_peak_wait4']/2**20:.4f} GiB), proof {a['proof_bytes']} bytes and key {a['vk_bytes']} bytes. Average process CPU/wall was {s['observed_cpu_parallelism_lifetime']:.3f}. This is a diagnostic with required soundness gaps and 0 established full-system security bits.

Source {a['source']}; inherited protocol tree {freeze['crates_tree']}, unchanged from 3d17c0b. Compiler: Rust 1.90.0, opt-level 3, thin LTO, four codegen units. Prover SHA256 {a['binary_sha256']}. [Freeze](freeze.json.md), [native metadata](e20/native/meta.json.md), [kernel receipt](e20/native/final.json.md), [assessment](e20/assessment.json.md), and [work receipt](e20/trace-work.txt.md) bind the identities and numbers. Exact argv is in the native metadata and runner receipt.

Host {meta['hostname']}: AMD EPYC-Genoa, x86_64 KVM, 16 visible logical CPUs, affinity 0–15, 8-CPU cgroup quota, 16 GiB memory limit. Requested MAGNETAR_THREADS=8 and RAYON_NUM_THREADS=8; timing/RSS instrumentation enabled, default mmap policy. Selfcheck overlapped the opening part and small collector controls overlapped VS. This was one run without warmup or median; CPU quota is not a dedicated-core reservation.

The existing Fibonacci-scale ELF retires 732652 RV64I instructions, with 732652 active micro rows and 315924 halted rows: 69.8711% occupancy in 1048576 rows. The exact seed is cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2; output 7f511615282440b6. Program/seed SHA256 values are in the native metadata. This scale guest is separate from the short commission Fibonacci ABI and from the paper's calibrated operation count.

|Stage|Elapsed s|Sampled CPU s|Sampled RSS peak GiB|CPU/wall|Max threads present|Bound work units|Corresponding paper cost model|
|---|---:|---:|---:|---:|---:|---|---|
''' + '\n'.join(rows) + f'''

Stage wall and CPU sums conserve lifetime totals. The four largest intervals are {dominant_text}; together {100*sum(x['wall_s_arrival'] for x in dominant)/s['wall_s_lifetime']:.2f}% of CLI elapsed. The interval after relation/witness preparation through Mosaic serialization is {witness_scope:.6f} s. It is a labelled internal interval, not an exact replica of the paper's proving-time boundary.

Wall intervals use successive top-level marker arrivals. Nested C3 and Spartan clocks overlap; adding printed deltas misattributes work. Boundaries include pipe/scheduler delay and instrumentation between marks. Process CPU uses 20 ms sampling and 10 ms kernel ticks; very short stages may have zero sampled CPU. Stage RSS is an asynchronous sample lower bound; exact continuous stage peaks remain UNKNOWN. Kernel wait4 maxRSS is the lifetime counter, not an instantaneous stage value. Sampled lifetime RSS minus kernel maxRSS is {s['sampled_peak_minus_wait4_peak_kib']} KiB; these Linux counters can differ. Thread presence is not simultaneous execution. RSS covers the whole process within each window, including retained data. The external wall timer starts before metadata collection/spawn and ends after wait4, so launch/collection overhead is included. Process CPU excludes the external sampler ({final['sampler_cpu_s']:.6f} CPU s), and quota/throttling receipts are retained.

The [paper cost model](paper-model.md) maps source algorithms rather than inventing paper stage times. Current logical bits/nonzeros are work geometry, not measured multiplication totals. Sections 4–5 call for virtual segment discharge and one total PCS argument; both remain open in the active source, alongside field/security composition and noninteractive premises. Security parameters S149/rho1/8 give conditional arithmetic only. Repairs gate tuning.

The [paper](https://eprint.iacr.org/2026/2423) Table 3 Fibonacci rate is 7.54M cycles/s at 2^20 on 12 M4 Max performance cores and 128 GiB, with warmup then median of three, at 120 bits. This diagnostic's nominal CLI rate is {a['cli_nominal_cycles_per_s']:.3f} trace cycles/s ({a['retired_instructions_per_s']:.3f} retired instructions/s), an arithmetic rate ratio of {a['cli_nominal_cycles_per_s']/7540000:.9f} to the published Fibonacci row. Hardware, security premises, occupancy, workload and stopwatch scope differ. No hardware normalization or measured implementation speedup is claimed. Current 2^22 totals remain UNKNOWN; the commission's primary target stays 7.2M cycles/s at 2^22 with all required premises.

rc3 opt-level 3 is confirmed from historical Cargo.toml; its bound workload was not rerun here. Historical 1.92x/doubling and roughly 1000x remain unvalidated on the current bound workload. One new scale point cannot remeasure growth. Dispute c309bb08b9af remains open.

Checks: offline locked release build passed; selfcheck 14 passed/0 failed/0 skipped; current-binding passed. Synthetic accounting accepted a complete fixture and rejected 19 degraded fixtures. Native collection accepted a complete marker fixture and rejected nonzero/own-verdict fixtures. The partial current run was refused by the final assessor before final.json existed. Gate and 2^20 honest proofs both verified; assessment repeated verification without passing a program and checked that modified proof/output, a different program key and a different request reject. This working-directory isolation is not an OS file-access jail. Outside acceptance and promotion remain unassessed.

Recheck retained receipts from repo: `python3 benches/prover-profile/assess_d.py`. Expected `SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID`. Recompute accounting: `python3 benches/prover-profile/reconcile_j.py artifacts/prover-rate/d/profile/e20/native --trace artifacts/prover-rate/d/profile/e20/trace.json --source {a['source']}`. Native reruns use a fresh output directory; preserve existing receipts and frozen executables.
'''
    (OUT/'profile-report.md').write_text(text)
    print('PROFILE_REPORT_WRITTEN')


if __name__ == '__main__':
    main()
