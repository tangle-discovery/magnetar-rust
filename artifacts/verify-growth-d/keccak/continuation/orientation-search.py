#!/usr/bin/env python3
"""Exact finite cost model for row orientation followed by explicit theta restore.

Chi commutes with a common row rotation. Before the next theta, this family
restores every lane in a row to one global orientation using ordinary 3-op
rotates. Other representations and fused theta circuits are outside this model.
"""
import json,pathlib,re
D=pathlib.Path(__file__).resolve().parent;R=D.parents[3]
s=(R/'guests/tests/workloads.rs').read_text();s=s[s.index('const KECCAK_R:'):];s=s[:s.index('\n];')]
rows=[ln.strip() for ln in s.splitlines() if ln.strip().startswith('[')]
rho=[[int(x.strip()) for x in row.split(']')[0].lstrip('[').split(',')] for row in rows]
angles=[[] for _ in range(5)]
for x in range(5):
 for y in range(5):angles[(2*x+3*y)%5].append(rho[x][y])
assert sorted(sum(angles,[]))==sorted(set(sum(angles,[]))) and 0 in sum(angles,[])
cells=[]
for next_global in range(64):
 total=0;best=[]
 for y in range(5):
  options=[3*sum((n+q)%64!=0 for n in angles[y])+15*(q!=next_global) for q in range(64)]
  v=min(options);total+=v;best.append({'row':y,'cost':v,'orientations':[q for q,c in enumerate(options) if c==v],'all_costs':options})
 cells.append({'next_global_relative_to_current':next_global,'rho_plus_next_theta_restore':total,'rows':best})
minimum=min(c['rho_plus_next_theta_restore'] for c in cells);assert minimum==72
assert all(row['orientations']==[c['next_global_relative_to_current']] for c in cells for row in c['rows'])
r={'scope':'Finite orientation cost model only. Explicit row restores and separate theta/chi phases are assumptions, not universal facts. No full Keccak/ISA instruction lower bound.','global_orientation_invariance':'Set current global orientation to0; all64 relative next orientations are enumerated.','rho_angles_by_chi_row':angles,'row_vectors_per_cell':64**5,'factorization':'Five independent row costs sum; all64 choices per row retained.','cells':cells,'minimum_instructions':minimum,'baseline_rho_instructions':72,'saving':0,'universal4096_feasibility':'UNKNOWN'}
(D/'orientation-search.json').write_text(json.dumps(r,indent=2)+'\n')
print('ORIENTATION_FAMILY_PASS minimum=72 baseline=72 saving=0 universal4096=UNKNOWN')
