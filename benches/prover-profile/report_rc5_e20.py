#!/usr/bin/env python3
"""Render the exact RC5 diagnostic from checked native receipts."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'artifacts/prover-rate/d/rc5-e20'
COUNTS = ROOT / 'artifacts/prover-rate/d/rc5-e20-counts'
def read(p): return json.loads(p.read_text())

def main():
    r = read(OUT / 'receipt.json'); s = read(OUT / 'run/stages.json')
    costs = read(COUNTS / 'core-costs-with-counts.json') if (COUNTS / 'receipt.json').exists() else read(OUT / 'run/core-costs.json')
    counts = read(COUNTS / 'counts-core-schema.json') if (COUNTS / 'receipt.json').exists() else None
    work = {
        'guest_exec': ('732,652 retired instructions; 315,924 halted rows', '§6.1 execution/trace belongs to end-to-end scope'),
        'build_vs': ('4,096 shared witness columns; T=1,048,576', '§5.1 two SIMD R1CS relations on one witness'),
        'prepare_pcs': ('59 components; 2^33 packed bits / 2^26 F128 slots', '§5.2 Mosaic subcubes and early commitment'),
        'prove_vs': ('binary matrix nnz 7454/7336/811; field 68/3138/192', '§5.3 shared outer reductions and segment claims'),
        'twist_regs': ('T rows; 32 registers; two reads/one write', '§4.4 BinaryTwist address and access consistency'),
        'twist_ram': ('T rows; one read/one write; 27 address bits', '§4.4 mutable-memory BinaryTwist'),
        'tape': ('T rows; input 32/output 8 bytes; contracted implementation', 'public I/O consistency; separate paper cost UNKNOWN'),
        'scan': ('T rows; one-cell scan link', 'I/O memory consistency; separate paper cost UNKNOWN'),
        'state': ('T rows; boundary and adjacent-state checks', '§5.1 / Remark4 adjacent-state extension'),
        'shift': ('T rows; fixed word/selector geometry', '§5.4 BinaryRouter shift reduction'),
        'store': ('T rows; four implemented store-width routes', '§5.4 BinaryRouter subword stores'),
        'shout': ('T rows; ROM address dimension 6', '§4.4 BinaryShout table/one-hot consistency'),
        'assemble': ('ten protocol sections plus exact request', '§5.2 lifting, batching and ring-switching seams'),
        'pcs_total': ('G/ROM/RAM0 packed logs 26/7/6; one joint argument', '§5.2 one total evaluation; terminal [(16,6),(12,4)]'),
        'serialize': ('1,189,212 proof bytes; Mosaic 850,032 bytes', 'canonical wire encoding'),
        'cli_tail_selfverify_io': ('remaining framing, self-verification and file I/O', 'CLI scope beyond internal proof stopwatch'),
    }
    m = read(OUT / 'run/native/meta.json')
    cpu_model = next(x.split(':', 1)[1].strip() for x in m['cpuinfo'].splitlines() if x.startswith('model name'))
    text = [
        '---', 'kind: evidence', '---', '# Exact RC5 prover profile at 2^20', '',
        'Continue construction repairs in Virtual Spartan, table lookup and RAM consistency. Those stages consume most of the measured CPU work. Full-system security remains unestablished, so this diagnostic supports source repair decisions while the required claim gates remain open.', '',
        f'The exact shipped release completed in **{r["native"]["elapsed_s"]:.6f} s wall** and **{r["native"]["cpu_s"]:.6f} CPU s**, with **{r["native"]["rss_kib_lifetime_peak"]:,} KiB** lifetime kernel peak RSS. Fresh honest verification and all nine rejection controls passed. The proof is **{r["proof_bytes"]:,} bytes**, and its key is **155 bytes**. [Native and control receipt](receipt.json.md)', '',
        'The trace has 1,048,576 rows: 732,652 retired RV64I instructions and 315,924 halted rows. The independently computed Fibonacci output is `7f511615282440b6`, after 146,525 calibrated iterations. [Trace/work](run/trace-work.txt.md)', '',
        '## Measured stages', '',
        'Wall windows use top-level marker arrival. CPU deltas use process samples; RSS values are sampled observations. Nested Spartan, C3 and PCS printed clocks overlap and cannot be added. Whole-process CPU/RSS comes from `wait4`. [Raw accounting](run/stages.json.md)', '',
        '|Stage|Wall s|CPU s|CPU/wall|Sampled peak MiB|Core µs/row|Relative to paper whole-row budget|',
        '|---|---:|---:|---:|---:|---:|---:|',
    ]
    for stage, cost in zip(s['stages'], costs['stages']):
        assert stage['stage'] == cost['stage']
        fields = [f'{stage["wall_s_arrival"]:.3f}', f'{stage["cpu_s_sampled"]:.3f}',
                  f'{stage["observed_cpu_parallelism"]:.2f}', f'{stage["rss_kib_sampled_peak"]/1024:.1f}',
                  f'{cost["core_us_per_trace_cycle"]:.3f}', f'{cost["ratio_to_paper_whole_cycle_core_budget"]:.1f}']
        cells = [f'[{v}](run/stages.json.md)' if i < 4 else f'[{v}](../rc5-e20-counts/core-costs-with-counts.json.md)' for i, v in enumerate(fields)]
        text.append('|' + stage['stage'] + '|' + '|'.join(cells) + '|')
    text += ['',
        f'All stages together cost **{costs["total_core_us_per_trace_cycle"]:.3f} core µs/trace row**. The paper Fibonacci rate at 2^20 is 7.54 million cycles/s on 12 M4 Max performance cores. Dividing 12 by 7.54 gives an inferred whole-proof budget of **{costs["paper_whole_proof_core_us_per_cycle"]:.6f} core µs/cycle**. Each ratio above prices this implementation stage against that entire paper budget. Actual paper CPU utilization, corresponding stage times, stage RSS and arithmetic counts are UNKNOWN.', '',
        '[Paper Table3](https://eprint.iacr.org/2026/2423.pdf#page=37); [experimental scope §6.1](https://eprint.iacr.org/2026/2423.pdf#page=35). The mounted revised 2026-10-15 text has SHA256 `96825dd7fd017cdd318bc16cf2d162020ab4cee288f03e9ed7a859c1b369be07`. The paper reports a median of three runs after warm-up, at 120-bit configuration, with proof generation separated from guest execution/trace construction. This is one CLI-inclusive diagnostic on another host with partial active occupancy and open security premises. These cost ratios establish no normalized speedup or paper-rate achievement. Current 2^22 performance is UNKNOWN.', '',
        '## Work and paper construction', '',
        '|Stage|Measured or source-bound work|Corresponding construction|', '|---|---|---|',
    ]
    for stage in s['stages']:
        units, paper = work[stage['stage']]
        evidence = 'receipt.json.md' if stage['stage'] in ['assemble', 'pcs_total', 'serialize'] else 'run/trace-work.txt.md'
        text.append(f'|{stage["stage"]}|[{units}]({evidence})|{paper}|')
    text += ['', 'Work geometry is read from the exact trace probe. Field-operation totals come only from the separate instrumentation below.', '', '## Separate arithmetic counts', '']
    if counts:
        text += ['The instrumented E20 proof is byte-identical to the release proof and passes the shipped verifier. Every counter conserves from registered threads through cumulative snapshots, stage deltas and the whole run. Counts include nested work; the columns below must be compared separately. [Full count schema](../rc5-e20-counts/counts-core-schema.json.md)', '',
                 '|Stage|F256 multiply calls|Inclusive K128 calls|K128 calls nested in F256|Generic base backend products|Nonzero, nonunit backend products|', '|---|---:|---:|---:|---:|---:|']
        for name, v in counts['stages'].items():
            values = [v[k] for k in ['f256_mul_calls', 'k_mul_calls', 'k_inside_f256_mul', 'base_backend_generic_products_inclusive', 'backend_nontrivial_products']]
            text.append('|' + name + '|' + '|'.join(f'[{x:,}](../rc5-e20-counts/counts-core-schema.json.md)' for x in values) + '|')
        v = counts['whole']
        values = [v[k] for k in ['f256_mul_calls', 'k_mul_calls', 'k_inside_f256_mul', 'base_backend_generic_products_inclusive', 'backend_nontrivial_products']]
        text.append('|Whole|' + '|'.join(f'[{x:,}](../rc5-e20-counts/counts-core-schema.json.md)' for x in values) + '|')
        text += ['', 'F256 denotes GF(2^256); K128 is the base field GF(2^128). Each F256 multiply contains three base-field multiply calls. These are dynamically measured source-path calls, including zero/unit operand classes and specialized bypass counters in the full schema. Hardware instruction retirement and corresponding paper arithmetic counts remain UNKNOWN. Count compiler Rust 1.99.1 differs from shipped release Rust 1.90.0; instrumented elapsed/CPU values remain separate from release timing.']
    else:
        text += ['IN PROGRESS: exact-source instrumented E20 run. No counts are inferred from release CPU time.']
    text += ['', '## Identity and limits', '',
        f'Sandbox `sandbox-6764ea227773`, native host `{m["hostname"]}`; CPU {cpu_model}; affinity 16 logical CPUs; quota 8 CPUs; memory cap 16 GiB. `MAGNETAR_THREADS=8` and `RAYON_NUM_THREADS=8`; up to 17 native threads were observed. Average lifetime CPU/wall was {r["native"]["average_parallelism"]:.6f}. The sampled RSS maximum exceeds the kernel peak by 396 KiB; asynchronous proc observations remain a separate ruler.', '',
        'Source `2b2a908759c1c9e8cad31d8b4a48e024160504ca`, crates tree `84fd04587be3cdffd1c8ca884e6eb4bf879865ba`, production-equivalent to immutable RC5 `b8dc4a934c62acc9bc0d963743b202cfc35027ef`. Prover SHA256 `13fcf3a19f981d22c12f3964d948ef0624b8e513be8dbc4feb755fecae855e12`. All binaries came unchanged from the transported root archive. The source helper checked 1,082 source/workload files. [Freeze](bundle/freeze.json.md)', '',
        'The release compiler receipt is Rust 1.90.0, commit `1159e78c4747b02ef996e55082b704c09b970588`, LLVM 20.1.8, x86_64-unknown-linux-gnu. A compiler executable digest and original build environment flags were not transported and remain UNKNOWN. The transported executable digests are exact.', '',
        'Root receipts on this exact source/executable retain workspace 588 pass/0 fail/2 ignored, locked release, selfcheck 14, current binding and FIPS 34. They are root gates, not locally rebuilt gates. Fresh controls invoke the shipped verifier with only key/proof/public and cycles; working-directory isolation is not an OS read-denial jail.', '',
        'The historical joint-only source 62beb812 result remains 473.069782 s wall/2027.422527 CPU s/6842068 KiB/1189212 proof bytes/155 key bytes. This current proof has identical bytes. Different source, executable and host prevent a measured timing-gain claim. The completed e928 whole counts and packed-VS E16 pair retain their original identities and cannot replace these current counts. Historical opt-level3, 1.92x/doubling and roughly 1000x readings remain separately attributed; c309bb08b9af stays OPEN.', '',
        'Established full-system security remains 0, target 120. Required construction, virtual-consumer, composition, Fiat-Shamir/extractor and other inherited claim gaps remain OPEN, including correctness-stream-copy and strict Keccak 4096 halt failure. The contracted tape and packed VS step 1/2 are present; experimental step 3 and later semantics are absent. Root owns integration/promotion and shared primitive changes.', '',
    ]
    (OUT / 'profile-report.md').write_text('\n'.join(text))
    print('RC5_E20_REPORT_RENDERED', 'WITH_COUNTS' if counts else 'COUNTS_PENDING')

if __name__ == '__main__': main()
