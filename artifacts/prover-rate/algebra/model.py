#!/usr/bin/env python3
"""Source-bound arithmetic model. Logical visits/bytes, never hardware counters."""
import csv,hashlib,json,math,pathlib,re,subprocess
root=pathlib.Path(__file__).resolve().parents[3]
out=root/'artifacts/prover-rate/algebra'
log=(out/'audit.log').read_text()
q,m,w=map(int,re.search(r'q=(\d+) m=(\d+) w_vars=(\d+)',log).groups())
rels={}
for name,union,a,b,c in re.findall(r'rel=(Bin|Fld) union_rows=(\d+) nnz=(\d+),(\d+),(\d+)',log):
    rels[name]={'union':int(union),'nnz':sum(map(int,[a,b,c]))}
s=q.bit_length()-1;lm=m.bit_length()-1
with (out/'round-work.csv').open('w') as f:
    wr=csv.writer(f);wr.writerow(['stage','round','pairs','degree','logical_witness_read_bytes','logical_zero_write_bytes','matrix_entry_visits','union_row_pair_visits','scope'])
    for k in range(s):
        pairs=q>>(k+1)
        visits=sum(x['nnz'] for x in rels.values())*pairs*(1 if k==0 else 2)
        wr.writerow(['vs_outer_instance_fused',k,pairs,3,0 if k==0 else q*w//8,0 if k==0 else (q>>k)*w*32,visits,sum(x['union'] for x in rels.values())*pairs,'logical; read assumes nonzero eq weights; first round has indexed bit reads instead'])
    for name in rels:
        for k in range(lm):wr.writerow(['vs_outer_row_'+name,k,m>>(k+1),3,'UNKNOWN','UNKNOWN',0,'UNKNOWN','per engine; full three-table fold'])
    for k in range(lm):wr.writerow(['vs_inner',k,m>>(k+1),2,'UNKNOWN','UNKNOWN',0,0,'two F256 factors'])
    # Sparse memory address rounds scan T source rows, then fold cycle tables.
    for name,a,d,p in [('regs',6,2,2),('ram',27,3,1),('scan',1,1,1)]:
        for k in range(a):
            wr.writerow(['twist_'+name+'_I2I3_address',k,'T row visits',d+1,'UNKNOWN','UNKNOWN','R*W suffix table','UNKNOWN','p+1 identity checks; per-check R/W data dependent'])
            wr.writerow(['twist_'+name+'_I1_address',k,'T row visits',d+1,'UNKNOWN','UNKNOWN',0,'UNKNOWN','p+1 identity checks; source prefix scan, no R*W matrix'])
        for k in range(s):wr.writerow(['twist_'+name+'_identity_cycle',k,q>>(k+1),d+2,'UNKNOWN','UNKNOWN',0,'UNKNOWN','each identity; factor count specific to I1/I2/I3'])
        for k in range(s):wr.writerow(['twist_'+name+'_onehot',k,q>>(k+1),4,'UNKNOWN','UNKNOWN',0,'UNKNOWN',f'{(p+1)*d} components; n rounds plus separate random address/weight tests'])
        for k in range(a//d+s):wr.writerow(['twist_'+name+'_nonempty',k,1<<(a//d+s-k-1),1 if k<a//d else 2,'UNKNOWN','UNKNOWN',0,'UNKNOWN','dense upper bound; actual sparse source scans T for address rounds'])
        for k in range(a+s):wr.writerow(['twist_'+name+'_bitbind',k,'T row visits' if k<a else q>>(k-a+1),2 if k<a else d+1,'UNKNOWN','UNKNOWN',0,'UNKNOWN',f'{p+1} sequences'])
    for name,nv in zip(['S1v','S1c','S1t','S2n','S3n','S4b','S4c','S6','S7'],[s+5,s+10,s+12,s+7+3,s+10+3,s+9,s+13,s+9,s+6]):
        for k in range(nv):wr.writerow(['tape_'+name,k,1<<(nv-k-1),'public-position schedule','UNKNOWN','UNKNOWN',0,'UNKNOWN','dense upper bound only; sparse visits=projected_support*2^free_vars'])
    for name,nv,deg in [('state',s,1),('shift',s+21,'phase 2/4'),('store',s+12,'phase 2/4/6')]:
        for k in range(nv):wr.writerow([name,k,1<<(nv-k-1),deg,'UNKNOWN','UNKNOWN',0,'UNKNOWN','dense upper bound for router; actual sparse phase counts UNKNOWN'])
    for name,nv,deg in [('H1',s+6,3),('H2',s+6,2),('H3',s+3,2),('H4',s+6,3),('H5',s+8,2),('H6',6+8,2)]:
        for k in range(nv):wr.writerow(['shout_'+name,k,1<<(nv-k-1),2 if name=='H1' and k>=s else deg,'UNKNOWN','UNKNOWN',0,'UNKNOWN','dense upper bound; H1/H2/H4 sparse support; exact projected support UNKNOWN'])
    for k in range(33):wr.writerow(['mosaic_batch',k,1<<(32-k),2,'UNKNOWN','UNKNOWN',0,'UNKNOWN','global dense upper bound; actual per-claim support, not full G each round'])
    for k in range(25):wr.writerow(['ring_switch',k,1<<(24-k),2,'UNKNOWN','UNKNOWN',0,'UNKNOWN','F256 pair packing: l-8 rounds'])
terms={'rs_bits_per_level':-149*math.log2(9/16),'rs_bits_ten_levels':-149*math.log2(9/16)-math.log2(10),'ten_level_error':10*(9/16)**149,'merkle_digest_equations':149*(102+69+69),'merkle_rom_bits':256-math.log2(149*(102+69+69)),
 'field_units_128_documented_upper':1686+2216+588+20+164+192,
 'field_bits_128_documented_upper':128-math.log2(1686+2216+588+20+164+192),
 'warning':'Conditional algebraic union bound only; VS/compact Fiat-Shamir binding and state chaining fail/are unresolved, so not a security certificate.'}
hist={'scope':'Inherited evidence, not new timings. No cross-machine speedup.',
 'old_vsouter_e14_s':1.216,'old_vsouter_e16_s':4.482,'old_true_doubling':math.sqrt(4.482/1.216),'old_quadrupling_ratio':4.482/1.216,'old_before_true_doubling':math.sqrt(84.9/17.4),
 'inherited_e21_padded_cps':2**21/2341,'inherited_e21_retired_cps':1465017/2341,
 'rc3_22a':'112c26573e242ca91f60ab1f885e1ca956c6faac','old_scaling_log_commit':'24dc2b507741ffa4ce235cae1e444731bf6ae9fe',
 'unknowns':['Old scaling exact native binary hash and CPU receipt absent from the committed sweep directory','The 1.92x series is 2026-10-20, not an isolated measurement on 22a rc3','~1000x rc3 gap cannot be certified from an exact rc3 2^20 source/binary/input/host receipt in this packet']}
tot={'witness_packed_bytes':q*w//8,'lazy_repeat_scan_bytes':(s-1)*q*w//8,'lazy_repeat_clear_bytes':(q-2)*w*32,'instance_matrix_entry_visits':sum(x['nnz'] for x in rels.values())*(q//2+q-2),'union_row_pairs_all_instance_rounds':sum(x['union'] for x in rels.values())*(q-1),'twist_max_distinct_kernel_bytes':q*q*16,'scope':'Logical source-derived counts; cache traffic and set-bit update traffic UNKNOWN'}
(out/'derived.json').write_text(json.dumps({'security':terms,'history_arithmetic':hist,'logical_work':tot},indent=2)+'\n')
paths=['Cargo.toml','crates/mspartan/src/virtual.rs','benches/after-vsouter/stages.csv','benches/after-vsouter/summary.csv','benches/after-vsouter/logs/verify-scale.16.log','benches/c3-scale-20261020/logs/verify-scale.16.log','scripts/bench-scale.sh','guests/bench-bin/verify-scale.elf']
snap={}
for commit in [hist['rc3_22a'],hist['old_scaling_log_commit']]:
    snap[commit]={}
    for p in paths:
        r=subprocess.run(['git','show',commit+':'+p],cwd=root,capture_output=True)
        if r.returncode==0:
            snap[commit][p]={'sha256':hashlib.sha256(r.stdout).hexdigest(),'bytes':len(r.stdout)}
    snap[commit]['release_profile']=subprocess.check_output(['git','show',commit+':Cargo.toml'],cwd=root,text=True).split('[profile.release]')[1].strip()
(out/'historical-source-bindings.json').write_text(json.dumps(snap,indent=2)+'\n')
print('DERIVED_LOGICAL_WORK',json.dumps(tot,sort_keys=True))
print('DISPUTE_UNRESOLVED c309bb08b9af true_doubling='+str(hist['old_true_doubling']))
