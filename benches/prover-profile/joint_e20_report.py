#!/usr/bin/env python3
"""Recheck/price a completed frozen joint-v5 e20 receipt; never run a prover."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/joint-v5-e20'
SRC=ROOT.parent/'joint-v5-e20-src'
def read(p):return json.loads(p.read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    f=read(OUT/'freeze.json');r=read(OUT/'receipt.json');d=OUT/'e20'
    native=read(d/'native/final.json');meta=read(d/'native/meta.json');stages=read(d/'stages.json')
    assert r['status']=='JOINT_V5_EXACT_E20_HONEST_DIAGNOSTIC_COMPLETE'
    assert native['complete'] is True and native['exit_code']==0
    assert meta['source']==stages['source']==f['source_commit']
    assert meta['binary']['sha256']==f['frozen_binaries']['magnetar-prove']
    assert stages['protocol']=='totalpcs-v5' and stages['trace']==f['preflight_trace']
    assert stages['trace']['records']==1048576 and stages['trace']['active_micro_rows']>524288
    for name,digest in f['frozen_binaries'].items():
        assert sha(OUT/'frozen-bin'/name)==sha(d/'frozen-bin'/name)==digest
    assert read(d/'identity.json')['input_sha256']==f['input_sha256']
    assert read(d/'identity.json')['elf_sha256']==f['E20_program_sha256']
    raw=(d/'proof.bin').read_bytes();assert raw[:4]==b'MAGP'
    pos=16;parts=[]
    for name in ['requested-cycles','VS','registers','RAM','tape','scan','state','shift','store','Shout','Mosaic']:
        length,=struct.unpack_from('<I',raw,pos);pos+=4;assert pos+length<=len(raw)
        parts.append({'name':name,'offset':pos,'bytes':length});pos+=length
    assert pos==len(raw)==60+sum(x['bytes'] for x in parts)
    (OUT/'proof-anatomy.json').write_text(json.dumps({'proof_bytes':len(raw),'framing_bytes':60,'sections':parts,'sha256':sha(d/'proof.bin')},indent=2)+'\n')
    # Two further statement controls on this exact proof; no new proof run.
    public=read(d/'public.json');changed=dict(public);seed=bytearray.fromhex(changed['input']);seed[0]^=1;changed['input']=seed.hex()
    (d/'changed-input.json').write_text(json.dumps(changed)+'\n')
    for name,vk,pub in [('changed-input',d/'vk.bin',d/'changed-input.json'),('cross-program-key',OUT/'gate/vk.bin',d/'public.json')]:
        cmd=[OUT/'frozen-bin/magnetar-verify','--vk',vk,'--cycles','1048576','--proof',d/'proof.bin','--public',pub]
        with (d/(name+'.log')).open('w') as log:p=subprocess.run([str(x) for x in cmd],cwd=d/'verify-inputs',stdout=log,stderr=subprocess.STDOUT)
        assert p.returncode==1 and 'REJECT' in (d/(name+'.log')).read_text()
    spec=importlib.util.spec_from_file_location('core',SRC/'benches/prover-profile/core_costs.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    costs=m.summarize(stages);assert costs['field_count_status']=='UNKNOWN'
    (OUT/'core-costs.json').write_text(json.dumps(costs,indent=2)+'\n')
    # Every build/check/count ended before this isolated native interval.
    start=read(OUT/'once-launch.json')['start_unix'];logs=['build.log','selfcheck.log','selfcheck.exit','current-binding.log','joint-controls-build.log','trace-receipt-build.log','prepare-retry.log']
    assert all((OUT/name).stat().st_mtime<=start for name in logs)
    geometry=read(d/'geometry.json');assert geometry['protocol']=='totalpcs-v5'
    cm=next(x for x in parts if x['name']=='Mosaic');geometry['G_commitment_hex']=raw[cm['offset']:cm['offset']+32].hex()
    (OUT/'geometry.json').write_text(json.dumps(geometry,indent=2)+'\n')
    rows=[]
    for cost,stage in zip(costs['stages'],stages['stages']):
        rows.append(f"|{stage['stage']}|{cost['wall_s']:.6f}|{cost['cpu_s']:.6f}|{cost['core_us_per_trace_cycle']:.6f}|{cost['ratio_to_paper_whole_cycle_core_budget']:.6f}|{stage['rss_kib_sampled_peak']:,}|{stage['observed_cpu_parallelism']:.3f}|")
    report=f'''---
kind: evidence
---
# Frozen joint-v5 2^20 result

The exact joint-v5 proof completed and separately verified. CLI elapsed time was **{r['wall_s']:.6f}s**, kernel CPU **{r['cpu_s']:.6f}s**, lifetime kernel maxRSS **{r['kernel_peak_RSS_KiB']:,}KiB**, proof **{r['proof_bytes']:,}bytes**, and key **{r['VK_bytes']}bytes**. This is one diagnostic run, with0 established full-system security bits against target120; required claims and dispute c309bb08b9af remain OPEN. [Receipt](../../artifacts/prover-rate/d/joint-v5-e20/receipt.json.md), [native kernel data](../../artifacts/prover-rate/d/joint-v5-e20/e20/native/final.json.md).

Source{f['source_commit']}; production crates tree{f['crates_tree']}; protocol totalpcs-v5. Rust1.90.0/LLVM20.1.8, opt-level3, thin LTO, four codegen units, panic abort. Actual proverSHA256{f['frozen_binaries']['magnetar-prove']}; this differs from rootd76 and is not claimed to be that executable. Source/config/vendor hashes match the committed root joint source. [Freeze](../../artifacts/prover-rate/d/joint-v5-e20/freeze.json.md).

Fibonacci-scale E20, input{f['input_hex']};1048576 trace rows,732652 genuine retirements and315924 halted rows, output7f511615282440b6. The seed and guest lineage match root jointE16; the scale ELF and146525 calibrated iterations differ appropriately. An independent scalar Fibonacci calculation agrees. Host{meta['hostname']}, AMD EPYC-Genoa,16 visible logical CPUs,8CPU cgroup quota,16GiB limit; eight requested Rayon/Magnetar workers. CPU quota is not a dedicated-core reservation. The actual host differs from rootE16 and inherited terminal-v4 measurements, so no matched-host speedup or normalized speedup is claimed. [Trace](../../artifacts/prover-rate/d/joint-v5-e20/preflight-trace.json.md), [native metadata](../../artifacts/prover-rate/d/joint-v5-e20/e20/native/meta.json.md).

|Stage|Arrival wall s|Sampled CPU s|CPU core_us/tracecycle|Ratio to paper WHOLEcycle budget|Sampled RSS KiB|CPU/wall|
|---|---:|---:|---:|---:|---:|---:|
'''+ '\n'.join(rows)+f'''

Stage wall and CPU sums conserve the native lifetime. Root's unmodified explicit totalpcs-v5 reconciler is used. Boundaries are top-level marker arrivals, including pipe/scheduler delay; nested C3/Spartan/PCS printed clocks overlap and cannot be added. Process CPU includes all threads and is sampled at20ms with10ms kernel ticks; short intervals can have zero sampled CPU. Stage RSS is an asynchronous sample lower bound, with retained data included. Kernel wait4 supplies lifetime CPU/maxRSS. No build, selfcheck or field-count run overlapped this native interval. No warmup or median. [Stage accounting](../../artifacts/prover-rate/d/joint-v5-e20/e20/stages.json.md).

CPU_us_per_tracecycle=CPU_s*1000000/1048576. The requested paper budget12/7.54=1.59151193634 core_us is inferred WHOLE-proof capacity per trace cycle from Table3 Fibonacci2^20 on12 M4 Max performance cores, not measured paper CPU or per-stage allocations. Hardware, field/security regime, occupancy, workload and stopwatch differ. This CLI includes execution, trace building and self-verification; paper proving time excludes trace construction. Paper per-stage CPU and corresponding field counts remain UNKNOWN. [Core costs](../../artifacts/prover-rate/d/joint-v5-e20/core-costs.json.md), [paper](https://eprint.iacr.org/2026/2423.pdf#page=37).

VS maps to dual SIMD R1CS/Virtual Spartan (§§4.3,5.1,5.3); registers/RAM/scan to BinaryTwist and exact-one work (§4.4), with complete RAM ABI32/proof30 semantics still separately owned; tape to explicit I/O consistency; shift/store to BinaryRouter (§5.4); Shout to authenticated bytecode lookup (§4.4); prepare_pcs/pcs_total to packed disjoint subcubes, ring switching and one joint terminal argument (§5.2). The full proof has{geometry['G_components']} G components, G_log_bits{geometry['G_log_bits']}, packed G_log_F128{geometry['G_log_packed_F128']}, joint_rounds{geometry['joint_rounds']} and terminal schedule{geometry['terminal_dims']}; source-top query counts{geometry['top_query_counts']}. [Exact geometry](../../artifacts/prover-rate/d/joint-v5-e20/geometry.json.md), [conserved bytes](../../artifacts/prover-rate/d/joint-v5-e20/proof-anatomy.json.md).

Before launch, the fresh locked offline release build, full unguarded selfcheck14PASS/0FAIL/0SKIP, current-binding controls and small native gates passed. The historical guard125 is not a passing check and is retained as history. After this exact profile, separate honest verification accepts and modified proof, output, input, requested cycles, another program's key, each G/ROM/RAM0 source opening and the shared terminal oracle reject. Source/terminal controls preserve codec shape and proof byte length. These are verification controls, not a complete soundness proof. [Gates](../../artifacts/prover-rate/d/joint-v5-e20/selfcheck.log.md), [rejection logs](../../artifacts/prover-rate/d/joint-v5-e20/e20/shared-terminal.log.md).

No field count from e928 or another cohort is substituted for this E20 run. The separate e928 exact-source16-stage adapter remains an earlier measurement; machine instruction retirement and current E20 multiplication counts are UNKNOWN. No arithmetic/kernel change was made for profiling. Root retains C3/field/hash/transcript/codec integration and extraction review. The separate packed-VS baseline/candidate count comparison ran only after this clean profile completed; its seed/transcript and stage-only scope differ.
'''
    (OUT/'report.md').write_text(report)
    (OUT/'recheck.json').write_text(json.dumps({'status':'JOINT_V5_E20_RECEIPT_RECHECK_PASS','proof_anatomy_conserved':True,'stage_CPU_wall_conserved':True,'source_input_binary_frozen':True,'no_build_selfcheck_count_overlap':True,'extra_statement_controls':['changed-input','cross-program-key'],'security':'established0 target120; claims OPEN'},indent=2)+'\n')
    print('JOINT_V5_E20_RECEIPT_RECHECK_PASS')
if __name__=='__main__':main()
