#!/usr/bin/env python3
"""Arithmetic cost model from mounted Magnetar paper Tables2/3.

Rates are printed/rounded paper values, not measurements on this sandbox.
No cross-hardware speedup is computed. No synthetic per-stage paper timings.
"""
from pathlib import Path
import hashlib,json
P=Path(__file__).resolve(); R=P.parents[3]; A=P.parent/'artifacts'
rows=[
 ('fibonacci','steps',1454419,1326305,[7.54,8.73,8.90,8.83]),
 ('hot-cell-increment','updates',1386435,1242999,[7.18,8.32,8.56,8.37]),
 ('stream-copy','words',1212866,1109764,[6.53,7.51,7.60,7.41]),
 ('pointer-chase','chases',2183642,1951046,[7.43,8.74,9.00,8.78]),
 ('binary-search','searches',102997,93019,[7.00,8.06,8.34,7.97]),
 ('radix-sort-u64','keys',13172,11968,[6.43,7.19,7.45,7.13]),
 ('lz4-decode','bytes',550207,499288,[6.62,7.62,7.37,7.26]),
 ('varint-decode','values',96491,88168,[6.64,7.68,7.73,7.38]),
 ('sha256','hashes',1356,1249,[6.53,7.55,7.68,7.31]),
 ('keccak-f1600','permutations',888,807,[6.36,7.33,7.34,6.92]),
 ('sha256-merkle-path','nodes',530,486,[6.45,7.31,7.40,6.94]),
 ('erc20-transfer','transactions',111236,101016,[6.86,8.01,8.06,7.64]),
 ('erc20-transfer-from','transactions',79357,72144,[6.62,7.70,7.79,7.29]),
 ('erc20-mixed-block','transactions',94416,86009,[6.70,7.66,7.66,7.29]),
 ('evm-erc20-transfer','transactions',21665,19418,[6.66,7.80,7.84,7.46])]
data=[]
for name,unit,ops,e2e,rates in rows:
    times={str(e):2**e/(rate*1e6) for e,rate in zip([20,22,23,24],rates)}
    data.append({'workload':name,'unit':unit,'table2_proving_ops_per_s_e22':ops,
      'table2_end_to_end_ops_per_s_e22':e2e,'table3_million_cycles_per_s':dict(zip(map(str,[20,22,23,24]),rates)),
      'derived_proof_generation_s':times,'derived_proving_us_per_operation':1e6/ops,
      'approx_ops_per_e22_run_from_rounded_rows':times['22']*ops})
source=R/'docs/sources/magnetar-2026-2423.txt'
assert '1,454,419' in source.read_text() and '7.54' in source.read_text()
out={'source':{'mounted_text':str(source.relative_to(R)),'sha256':hashlib.sha256(source.read_bytes()).hexdigest(),
 'public_pdf':'https://eprint.iacr.org/2026/2423.pdf','printed_pages':[35,36,37],
 'pdf_status':'UNVERIFIED: web open returned inaccessible; arithmetic binds mounted extracted text only'},
 'paper_regime':{'hardware':'12 performance cores, M4 Max MacBook Pro','memory_gib':128,'runs':'median3 after1warmup','security':'120bits claimed in paper; current sandbox0established',
 'table2_scale_log2':22,'proof_size_max_kib':599,'verify_time_max_ms':13,'verify_time_range_ms':[11,13],'peak_rss_max_gib':6},
 'formula':'proof_generation_seconds = trace_rows / (printed_million_cycles_per_second * 1000000); us/operation =1000000/Table2_ops_per_s',
 'rows':data,
 'limits':['Table2 proof/verify/RSS are maxima across workloads/runs, not a matched fibonacci row.','Table3 rate divides padded trace length by proof generation; it excludes guest execution/trace construction.','Our CLI includes preprocess, trace construction, proof generation, self-verification and file I/O; total is a distinct scope.','Fibonacci paper calibration6virtual cycles/step; our scale146525iterations retires732652instructions with69.87%trace fill.','No paper per-stage CPU/RSS/timing is printed in Tables2/3. Those values are unknown; do not infer allocation of total wall across stages.','No paper CPU-time or achieved parallelism is given;12performance cores is a hardware allocation, not measured12xCPU/wall.','Different security, machine, workload fill and run statistics preclude a measured speedup claim.','Table8 optimized rates are a separate configuration; no row substituted here.']}
(A/'paper-costs.json').write_text(json.dumps(out,indent=2)+'\n')
print('PAPER_TABLE2_3_ARITHMETIC_CHECKED')
