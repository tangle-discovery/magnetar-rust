#!/usr/bin/env python3
"""Render counts and release observations without conflating their scopes."""
import csv
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/field-accounting'

def main():
    read=lambda p:json.loads((OUT/p).read_text())
    c=read('count-complete/assessment.json');r=read('release/assessment.json')
    f=read('freeze.json');p=read('release/receipt.json');old=read('inherited/e20/stages.json')
    assert c['status']=='FIELD_COUNTS_CONSERVED'
    assert r['status']=='QUICK_E16_RELEASE_ACCOUNTING_COMPLETE'
    assert read('count-complete/receipt.json')['proof_sha256']==p['proof_sha256']==read('count/receipt.json')['proof_sha256']
    budget=12/7.54
    cpu=[]
    for s in old['stages']:
        row=dict(stage=s['stage'],CPU_s=s['cpu_s_sampled'],CPU_us_per_tracecycle=s['cpu_s_sampled']*1e6/1048576)
        row['ratio_to_paper_WHOLEcycle_budget']=row['CPU_us_per_tracecycle']/budget
        cpu.append(row)
    assert abs(sum(s['CPU_s'] for s in cpu)-old['cpu_s_wait4'])<1e-9
    cpu_report={'status':'INHERITED_E20_CPU_UNITS_CONSERVED','source':old['source'],
                'rows':1048576,'paper_WHOLEcycle_core_us_budget':budget,
                'formula':'CPU_s*1e6/1048576; ratio divides by 12/7.54=1.5915119363395225 core_us',
                'whole_CPU_us_per_tracecycle':old['cpu_s_wait4']*1e6/1048576,'stages':cpu,
                'comparison':'conditional capacity budget; paper actual CPU and per-stage budgets UNKNOWN; not measured hardware normalization/speedup'}
    (OUT/'cpu-budget-2e20.json').write_text(json.dumps(cpu_report,indent=2)+'\n')
    with (OUT/'cpu-budget-2e20.csv').open('w') as file:
        w=csv.DictWriter(file,fieldnames=list(cpu[0]));w.writeheader();w.writerows(cpu)
    lead=read('lead-cpu-budget-2e20.json')
    assert all(abs(x['CPU_us_per_tracecycle']-y['cpu_us_per_tracecycle'])<1e-9 for x,y in zip(cpu,lead['rows']))
    timings={x['stage']:x for x in r['stages']}
    counts=[]
    for stage in c['stages']:
        k=stage['counts'];t=timings[stage['stage']]
        generic=k['backend_pclmul_products']+k['backend_portable_products']+k['backend_pmull_products']+k['arith_generic_products']
        counts.append(dict(stage=stage['stage'],F256_calls=k['f256_mul_calls'],F256_zero_operand=k['f256_arg_zero'],
                           F256_unit_operand=k['f256_arg_one'],F256_both_embedded_K=k['f256_both_k'],F256_one_embedded_K=k['f256_mixed_k'],
                           F256_both_extension=k['f256_full'],K_calls_inclusive=k['k_mul_calls'],K_inside_F256=k['k_inside_f256_mul'],
                           base_generic_backend_products_inclusive=generic,K_zero_operand=k['k_arg_zero'],K_unit_operand=k['k_arg_one'],
                           release_wall_s=t['wall_s_arrival'],release_CPU_s=t['cpu_s_sampled'],release_CPU_us_per_tracecycle=t['cpu_us_per_tracecycle']))
    with (OUT/'stage-counts.csv').open('w') as file:
        w=csv.DictWriter(file,fieldnames=list(counts[0]));w.writeheader();w.writerows(counts)
    whole=c['whole']
    result={'status':'FIELD_ACCOUNTING_E16_CHECKED_DIAGNOSTIC','production_source':f['source_commit'],
            'release':r,'exact_release_receipt':p,'counts':c,'stage_rows':counts,'inherited_e20_CPU':cpu_report,
            'counts_timing_proof_sha256_equal':True,'old_counter_totals_equal_to_complete':True,
            'F256_zero_and_one_fastpaths_in_current_mul':0,'K_zero_and_one_fastpaths_in_current_mul':0,
            'remaining_required_claims':'OPEN; established bits0, target120, RAM ABI32/proof30 unresolved; c309bb08b9af OPEN',
            'full_selfcheck':'UNKNOWN; scope guard exit125 before e20 launch',
            'paper_field_multiplication_counts':'UNKNOWN','machine_retired_clmul_instructions':'UNKNOWN'}
    (OUT/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
    # These links target the sibling file pages when copied into Knowledge.
    link=lambda path:'../../artifacts/prover-rate/d/field-accounting/'+path+'.md'
    count_rows='\n'.join(f"|{x['stage']}|{x['F256_calls']:,}|{x['F256_zero_operand']:,}|{x['F256_unit_operand']:,}|{x['K_calls_inclusive']:,}|{x['base_generic_backend_products_inclusive']:,}|{x['release_wall_s']:.6f}|{x['release_CPU_s']:.6f}|" for x in counts)
    cpu_rows='\n'.join(f"|{x['stage']}|{x['CPU_s']:.6f}|{x['CPU_us_per_tracecycle']:.6f}|{x['ratio_to_paper_WHOLEcycle_budget']:.6f}|" for x in cpu)
    text=f'''---
kind: evidence
---
# Field work and quick release profile

Prioritize the sparse representation work in VS. At 2^16 rows, VS invokes F256 multiplication 850,632,030 times; 796,576,499 calls have a zero operand. Tape makes 266,658,711 calls, including 107,079,697 with a unit operand. Both operand classes enter the generic multiply body in the current field source. These are construction and representation findings, with no kernel change or predicted speedup. [Measured counts]({link('count-complete/assessment.json')}), [source overlay]({link('overlay-complete.json')}), [stage data]({link('stage-counts.csv')}).

The separate clean release run took {r['wall_s']:.6f} s elapsed and {r['cpu_s']:.6f} s CPU, peaked at {r['kernel_peak_rss_kib']:,} KiB kernel RSS, and produced {p['proof_bytes']:,} proof bytes with a {p['vk_bytes']}-byte key. Its exact proof verifies and rejects changed proof bytes, public output and requested cycles. All three count/timing proofs have the same SHA256. This remains a research diagnostic: full-system security established 0 bits, target 120; inherited required claims and dispute c309bb08b9af remain OPEN. [Release receipt]({link('release/receipt.json')}), [assessment]({link('release/assessment.json')}), [current-binding controls]({link('current-binding/receipt.json')}).

Source: current root restricted ref sandbox-4eba4ad280cd, frozen at {f['source_commit']}, crates tree {f['crates_tree']}. This source contains joint PCS and emits pcs_total. Relative to repaired production442edfa, changes are confined to the joint PCS evaluator, PCS assembly, C3 and preprocessing; the full production diff is retained. The resumed s0:s3 author is materialized on branch sandbox-cebb62e1d5cb, host49dfdd150094, distinct from predecessor hosta7dfd162253e. Provider actor/materialization receipt is unavailable in this tool set. No matched-host gain is claimed. [Identity]({link('identity.json')}), [freeze]({link('freeze.json')}), [production diff]({link('source-diff-from-repaired.patch')}).

## Exact current 2^16 run

The Fibonacci scale ELF and seed are archived. Requested cycles and trace rows are 65,536; it retires 46,057 instructions and has 19,479 halted rows. Seed cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2 produces output7debf26cd8c94bff. This is the scale guest, distinct from the short commission Fibonacci ABI and the paper's operation calibration. [Trace]({link('trace.json')}), [work geometry]({link('trace-work.txt')}).

Rust1.90.0, LLVM20.1.8; release opt-level3, thin LTO, four codegen units, panic abort. Prover SHA256 {f['release_binaries']['magnetar-prove']}. Host AMD EPYC-Genoa, x86_64 KVM, 16 visible logical CPUs and affinity0–15; cgroup8-CPU quota and16GiB memory limit; MAGNETAR_THREADS=8 and RAYON_NUM_THREADS=8. Quota is shared capacity, not dedicated cores. Clean and count builds use separate detached checkouts/target directories. Frozen executable copies were never rebuilt. No selfcheck, build or count ran during the native release interval. One run, no warmup or median. [Metadata]({link('release/native/meta.json')}), [kernel receipt]({link('release/native/final.json')}), [nonoverlap evidence]({link('nonoverlap.json')}).

Columns combine separately measured counts and release times for identical source/ELF/seed/request. Instrumented wall times are not release performance. CPU uses process-wide sampled counter deltas, including all threads; stage RSS is an asynchronous sample lower bound. Top-level intervals are successive marker-arrival windows. Nested Spartan/C3/PCS clocks overlap and must not be summed. Short intervals can have zero sampled CPU. Kernel wait4 supplies lifetime CPU/maxRSS. Pipe/scheduler delay and the external sampler affect boundaries; sampler CPU is excluded from child CPU. [Stage ruler]({link('quick_e16_assess.py')}), [raw events]({link('release/native/events.jsonl')}).

|Stage|F256 calls|F256 zero operand|F256 unit operand|Inclusive K calls|Inclusive base backend products|Release wall s|Release CPU s|
|---|---:|---:|---:|---:|---:|---:|---:|
{count_rows}

The unit class excludes zero operands. Mixed and sparse operands remain included: both embedded K, exactly one embedded K, and both extension operands form the remaining mutually exclusive F256 classes in the CSV. An operand shape records actual values, not an optimization. Existing call-site bypasses never reach F256::mul and are not fabricated as calls. No per-stage sample is a hardware-utilization guarantee. [Full schema and whole totals]({link('summary.json')}).

## Inclusive lowering and controls

Dynamic measured totals are {whole['f256_mul_calls']:,} F256::mul calls and {whole['k_mul_calls']:,} K::mul calls. The latter already contains {whole['k_inside_f256_mul']:,} calls inside F256 multiplication. Do not add these totals together. Backend invocation counts include batched FFT kernels and the first-use square table initializer that bypass K::mul: {whole['backend_pclmul_products']:,} x86 PCLMUL base products plus {whole['backend_portable_products']:,} portable products; PMULL0. The separate marith reference multiplier is instrumented and measured0 on this workload. [Counters]({link('counter-complete.rs')}), [complete coverage control]({link('count-coverage-comparison.json')}).

Exact source model: each F256 product uses three K multiplications and one mul_pow_x(121) shift/fold. It has no zero/unit fastpath. F256 square uses two base squares plus one generic MU multiplication; norm and inversion invoke additional K products. Base square uses a byte lookup table; building that table executes4,096 portable products, included above. K::mul has no zero/unit fastpath. The x86 backend performs four 64-bit carryless products and three carryless reduction products, seven intrinsic operations per base backend body. Thus7×the measured PCLMUL backend count is a source-model count, not measured machine instruction retirement: compiler folding and instruction execution remain UNKNOWN. Portable multiplication uses four clmul64 bodies plus shift/XOR reduction; its bit-loop work depends on operands. PMULL lowering is four 64-bit products plus shift reduction, with no measured PMULL products here. Nothing assumes a universal3×base cost or duplicates totals.

Specialized products remain separate: {whole['k_mul_x_calls']:,} K::mul_x and {whole['k_pow_x_calls']:,} K::mul_pow_x calls, {whole['k_square_calls']:,} K::square calls and {whole['f256_mul_small_calls']:,} F256::mul_small calls. Here every mul_small operand is in2..7 and follows shift/add lowering. Zero/unit branches in mul_small are counted separately when reached. FFT zero twiddles skipped{whole['bf_zero_twiddle_skipped_products']:,} generic products; unit tails used{whole['bf_tail_one_add_only']:,} add-only operations. Batch zero-scalar bypasses are included by explicit skipped-element counters. These operation classes are not silently added to generic products. [Hand-count controls]({link('count-controls-complete-assessed.json')}), [reference multiplier controls]({link('arith-control-assessed.json')}).

Registry snapshots include every arithmetic thread, including terminated scoped workers and the live Rayon pool; {c['registered_threads']:,} distinct arithmetic threads registered across the process, with at most17 concurrent threads observed. This count is not the worker quota. Each counter is a per-thread checked u64; totals sum in u128. Known-count controls include32 terminated workers, scalar/mixed/zero/unit cases, FFT bypasses and backend products outside K::mul. Seven degraded counter receipts reject. The explicit overflow control marks overflow and rejects a complete-count claim. Every metric conserves per-thread→snapshot→stage→whole totals; source lowering independently checks exactly3 K calls per F256 call. [Counter controls]({link('count-controls-complete-assessed.json')}), [overflow]({link('overflow-control-assessed.json')}), [complete raw count archive]({link('encoded/manifest.json')}).

Standard SHA-256/SHA-3 transcript and Merkle operations execute within these stage windows and their CPU is included. Their integer/bitwise operations are outside a field-multiplication count; a transcript challenge itself creates no field product. Any subsequent field arithmetic is included at its field entry/backend. Hash invocations, byte work and paper corresponding field-operation counts remain UNKNOWN.

## Inherited 2^20 CPU cost units

The completed repaired receipt is reused; it was not rerun. Source3b2c9373b4f8b1913701ceb8daf52e09195400cd, production442edfa, profile7094e71f and independent lead33a54907 bind521.621352779s elapsed,2074.361523CPU seconds,1,048,576 trace rows and732,652 retirements. Root calls the same receipt profile45ba178; this is a root reference, not a local Git commit. [Inherited stages]({link('inherited/e20/stages.json')}), [root supplied CPU units]({link('inherited/lead-cpu-budget-2e20.json')}).

CPU_us_per_tracecycle = CPU_s ×1,000,000 /1,048,576. The requested paper capacity budget is12 /7.54 =1.59151193634 core_microseconds per WHOLE trace cycle, from Table3 Fibonacci2^20 at7.54M cycles/s on12 M4 Max performance cores. Each ratio below divides one measured stage by that WHOLE-cycle capacity budget. These are neither paper per-stage budgets nor measured paper CPU. They are conditional comparisons across different hardware, workloads, occupancy, security and timing scope. Paper proof-generation excludes trace construction; this CLI includes it and self-verification. Paper uses120-bit configuration and median after warmup; this implementation has0 established full-system bits. The paper's per-stage CPU and multiplication counts are UNKNOWN. [Recomputed CPU units]({link('cpu-budget-2e20.json')}), [paper §6.1 and Table3](https://eprint.iacr.org/2026/2423.pdf#page=37).

|Inherited stage|CPU s|CPU_us_per_tracecycle|Ratio to paper WHOLEcycle budget|
|---|---:|---:|---:|
{cpu_rows}

Whole-process CPU cost is{cpu_report['whole_CPU_us_per_tracecycle']:.6f} core_us per trace row, {cpu_report['whole_CPU_us_per_tracecycle']/budget:.6f}×the conditional capacity budget. Per-stage CPU conserves the kernel total. No field-count scaling from2^16 to2^20 is claimed; the available dynamic counts belong only to the current2^16 source/workload.

## Source and paper mapping

VS: C3 prove_vs→mspartan/virtual.rs dual SIMD reduction, sparse_outer.rs and simd.rs; paper §§4.3,5.1,5.3 uses shared-witness binary/packed relations and virtual segment discharge. Tape: C3 prove_tape→memstages.rs→F256 memory/sumcheck adapter; input/output consistency has no separate paper stopwatch. Registers/RAM/scan: BinaryTwist and exact-one address work (§4.4), with source address dimensions recorded without asserting complete ABI32/proof30 semantics. Shift/store: BinaryRouter routing (§5.4). Shout: public bytecode lookup/exact-one (§4.4). prepare_pcs/pcs_total: disjoint packed subcubes, ring switching and the joint Ligerito argument (§5.2), rather than the predecessor's three separate top-level opening markers. [Frozen source hashes]({link('freeze.json')}), [geometry]({link('trace-work.txt')}).

These counts support the existing VS and tape owners. Root retains C3, evalarg, codec, parameters, VK and shared field/hash/transcript integration. Macro construction repairs proceed now; primitive tuning waits on required premises.

## Checks, failures and next use

The exact locked offline release build passed. Fresh current-binding controls passed an honest proof, rejected an invalid relation and a current-prefix modified reduction polynomial. Unmodified selfcheck passed its early build/native/rejection/2^14 scaling checks, then exited125 at the explicit e20 authorization guard. Full selfcheck is UNKNOWN here; root owns that launch. Existing native-j/reconciler files are unchanged; all19 degraded controls and the native full/nonzero/print-only collector controls pass. The e16 ruler also refuses seven degraded receipts. The complete count binary has the same production source and arithmetic, with feature-gated hooks and one optional diagnostic dependency; the clean production Cargo.lock is unchanged. [Check logs]({link('selfcheck.log')}), [guard]({link('selfcheck-e20-guard.sh')}), [original calibration]({link('native-j-calibration.json')}), [native controls]({link('native-collector-controls-eligible/receipt.json')}).

Failed first build (toolchain absent), unset Git identity, unavailable profile45ba178 commit lookup, two collector working-directory/output-directory failures and the corrected source probe paths are retained with commands/output. The initial36-metric count was rerun only to include marith's independent reference site; all common totals and proof bytes match. Required soundness claims and c309bb08b9af remain open. The first partial Knowledge write is confirmed by a later read with its exact page digest. Final evidence proposals and raw receipts are retained in restricted Git until delivery confirms. Rendering is UNKNOWN because Chromium is unavailable; no cold-reader pass is claimed. [Failure ledger]({link('first-failures.log')}), [publication state]({link('publication-state.json')}).

Next: root/VS owner can use the sparse zero-operand concentration to choose a representation experiment; tape owner can inspect unit/mixed-factor work. Preserve honest, statement, reduction and residual-authentication rejection controls on any construction patch. Independently remeasure only after a concrete candidate, on frozen source and matched physical host/workload/security. Root owns full2^20 profiling. The field counter overlay is a scoped diagnostic proposal for the shared-field owner, not an integrated production change.
'''
    (OUT/'field-accounting.md').write_text(text)
    print('FIELD_REPORT_GENERATED')

if __name__=='__main__':main()
