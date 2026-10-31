#!/usr/bin/env python3
"""Render measured intervals beside source-bound logical work models."""
import json
from pathlib import Path
import re
import sys

d = Path(sys.argv[1])
p = json.loads((d/'ledger.json').read_text())
geom = (d/'census-v2.log').read_text()
m = re.search(r'mosaic_log_bits=(\d+) packed_log_elements=(\d+) components=(\d+)', geom)
assert m, 'missing mosaic census'
l, n, comps = map(int, m.groups())
q = 1 << 20
g = 1 << l
packed = 1 << n
models = {
    'guest_exec': ('732652 retired; 732653 virtual halt record; T=1048576', '§6.1 end-to-end includes guest execution; CLI also preprocesses'),
    'build_vs': ('q=1048576; W=4096 bits/row; 144-byte StepRecord', '§5.1 shared witness; trace construction outside paper proving-only rate'),
    'prove_vs': ('q=1048576 m=8192; nnz(bin)=15601 nnz(fld)=3398; two 33-round outer sums + one 13-round inner', '§4.2 O(q*nnz+q*m); §5.3 two outer/one inner; GF(2^256) here'),
    'vs:outer': ('q=1048576 m=8192; nnz total=18999; 20 shared instance + 13 row rounds per relation', '§4.2 linear in q; §5.3 lockstep dual outer'),
    'vs:z_tables': ('public suffix once; W bit-packed q*4096 bits', '§4.2 witness layout, not a second trace'),
    'vs:minner_prep': ('six matrix folds; base m=8192', '§5.3 one shared inner sum-check'),
    'vs:vw': ('shared witness evaluation; W=4096 columns', '§5.3 shared inner'),
    'vs:segs': ('fixed public segment layout, local subcube claims', '§5.3 exact segment split'),
    'twist_regs': ('T=1048576 K=64 d=2 p=2 L=64; committed addresses=48*T bits; Inc=64*T bits', '§4.4 linear T; (p+1)*d*K^(1/d) address bits/cycle plus increments'),
    'twist_ram': ('T=1048576 K=2^27 d=3 p=1 L=64; committed addresses=3072*T bits; Inc=64*T bits', '§4.4 linear T; component addressing avoids full K*T history'),
    'tape': ('T=1048576; out=8 bytes; log_l2=3; EQM bit-sliced auxiliaries', '§4.4 linear T; implementation output-tape extension'),
    'scan': ('T=1048576; one-cell tape link; 64-bit increments', '§4.4 linear T; implementation tape-scan extension'),
    'state': ('T=1048576; 33-bit halted/retired telescope', '§5.1 public state binding; §5.3 Remark 4'),
    'shift': ('T=1048576; 21+20 rounds, degree <=4; 64-bit word', '§5.4 one routing sum-check O(T) for fixed widths'),
    'store': ('T=1048576; 12+20 rounds, degree <=6; 3 low address bits', '§5.4 one routing sum-check O(T) for fixed widths'),
    'shout': ('T=1048576; K=64 ROM rows; full OHF=64*T bits, sparse support T', '§4.4 linear T; O(log T+log K) rounds'),
    'assemble': (f'{comps} committed mosaic components; fixed linked claims', '§5.2 exact subcube lift, no per-component adapter sum-check'),
    'pcs:build_g': (f'G={g} bits, packed={packed} F128 elements; {comps} components', '§5.2 disjoint aligned subcubes, one polynomial'),
    'pcs:pack': ('packed G already built; no repack copy', '§4.3 128 witness bits per F128 element; §5.2'),
    'pcs:commit': (f'{packed} packed F128 inputs; initial RS encoded logical elements={packed*8}; rho=1/8', '§5.2 commit once to packed G; Ligerito instantiation §6'),
    'pcs:batch': (f'G Boolean cube=2^{l}; {l} degree-2 rounds; actual arithmetic count UNKNOWN', '§5.2 multi-point batching on G'),
    'pcs:ringswitch': (f'128 bits per F128; packed table=2^{n}; exact arithmetic count UNKNOWN', '§5.2 ring-switch reduction to packed claim'),
    'pcs': (f'PCS opening: packed n={n}; S=149 queries/level; schedule in census; exact RS op count UNKNOWN', '§5.2 one evaluation argument; §6 Ligerito'),
    'rom_open': ('public ROM preprocessing commitment opening; geometry from key', '§4.4 public bytecode authenticated by preprocess key; implementation PCS opening'),
    'ram0_open': ('public initial-RAM preprocessing commitment opening; geometry from key', '§4.4 public M0; implementation PCS opening'),
    'serialize': ('one native proof framing; bytes in final manifest', 'serialization overhead; no separate paper algebra cost'),
    'cli_tail': ('remaining CLI emission and exit', 'CLI end-to-end overhead; not a sum-check'),
}

def model(stage):
    if stage in models:
        return models[stage]
    if stage.startswith('v_'):
        return ('native CLI internal self-verification; no guest replay', 'implementation validation overhead; separate from paper proving-only rate')
    return ('UNKNOWN', 'UNKNOWN')

header = 'stage | elapsed_s | cpu_s | rss_kib | work_units | threads | paper_model'
out = [header, '--- | --- | --- | --- | --- | --- | ---']
rows = p['rows_exclusive']
for r in rows:
    w, paper = model(r['stage'])
    rss = r['rss_kib'] if r['rss_kib'] is not None else 'UNKNOWN'
    threads = f"{r['threads']} observed max" if r['threads'] is not None else 'UNKNOWN'
    out.append(f"{r['stage']} | {r['elapsed_s']:.6f} | {r['cpu_s']:.2f} | {rss} | {w} | {threads}; defaults/overrides unset | {paper}")
(d/'stage-table.md').write_text('\n'.join(out)+'\n')
nested = [header, '--- | --- | --- | --- | --- | --- | ---']
for r in p['vs_subrows_nested']:
    w, paper = model(r['stage'])
    nested.append(f"{r['stage']} | {r['elapsed_s']:.6f} | {r['cpu_s']:.2f} | {r['rss_kib']} | {w} | {r['threads']} observed max | {paper}")
(d/'vs-substages.md').write_text('\n'.join(nested)+'\n')
ranked = sorted([r for r in rows if not r['stage'].startswith('v_')], key=lambda r:r['elapsed_s'], reverse=True)
summary = {'cli_elapsed_s': p['final']['elapsed_s'], 'cli_cpu_s': p['final']['cpu_s'],
           'rss_kib_lifetime_peak': p['final']['rss_kib_lifetime_peak'],
           'trace_cycles_per_cli_s': q/p['final']['elapsed_s'],
           'retired_instructions_per_cli_s': 732652/p['final']['elapsed_s'],
           'exclusive_wall_coverage_s': p['coverage_s'],
           'top_proving_intervals': ranked[:8],
           'native_exact_stage_cpu_s': 'UNKNOWN: external CPU endpoint samples only',
           'true_stage_continuous_peak_rss': 'UNKNOWN: 20ms samples plus boundary observations; wait4 reports a separate lifetime peak counter',
           'paper_scope_comparison': 'single i9-9900K Tangle run; different CPU/field/guest fill; not median after warmup; no speedup claim'}
(d/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps(summary,indent=2))
