#!/usr/bin/env python3
"""Exact structural PCS cardinalities; no timing inference or soundness certificate.

Run from repository root with the trace-bound geometry and completed component log.
Fail closed on missing completion, nonfinite timers, or inconsistent source params.
"""
import argparse
import ast
import hashlib
import json
import math
import pathlib
import re

p = argparse.ArgumentParser()
p.add_argument("geometry")
p.add_argument("component")
a = p.parse_args()
constants = pathlib.Path("benches/pcs-encode-open/constant-classes.log").read_text()
active_terms={int(k):int(t)-int(z) for k,t,z in re.findall(r"sparse k=(\d+) terms=(\d+) zero=(\d+)",constants)}
geometry = pathlib.Path(a.geometry).read_text()
component = pathlib.Path(a.component).read_text()
assert "PCS_PROBE_OK honest=true wrong_value=false changed_row=false" in component
g = geometry.splitlines()[0]
n = int(re.search(r"packed_n=(\d+)", g)[1])
dims = ast.literal_eval(re.search(r"dims=(\[.*\])", g)[1])
cn = int(re.search(r"params n=(\d+)", component)[1])
assert n == cn, "component must match bound packed geometry"
assert dims == ast.literal_eval(re.search(r"params .*dims=(\[.*\]) queries", component)[1])
params = pathlib.Path("crates/mpcs/src/params.rs").read_text()
s = int(re.search(r"pub const QUERIES: usize = (\d+)", params)[1])
e = int(re.search(r"pub const LOG_INV_RATE: u32 = (\d+)", params)[1])
assert s == 149 and e == 3
assert (1 << (4*s)) >= (10 << 120) * 9**s  # query union only, exact integers
phase = {}
for name, wall, cpu in re.findall(r"phase=(\w+) wall_s=([\d.]+) cpu_s=([\d.]+)", component):
    assert math.isfinite(float(wall)) and float(wall)>0
    assert math.isfinite(float(cpu)) and float(cpu)>=0
    phase[name] = {"wall_s":float(wall),"process_cpu_s":float(cpu)}
assert set(phase) == {"commit", "open", "verify"}
rows = []
for i,(mu,nu) in enumerate(dims):
    k=1<<mu
    cols=1<<(nu+(i>0))
    cw=k<<e
    q=min(s,cw)
    rows.append(dict(level=i,mu=mu,nu=nu,message_elements=k*cols,
        transform_messages=cols,transform_input_elements=k,transform_output_elements=cw,
        codeword_elements=cw*cols,codeword_bytes=cw*cols*16,
        merkle_leaves=cw,merkle_inner_hashes=cw-1,
        leaf_sha256_blocks=cw*((9+cols*16+9+63)//64),
        inner_sha256_blocks=2*(cw-1),
        distinct_queries=q,opened_K_elements=q*cols,authentication_hashes=q*(mu+e),
        dual_row_K_mul_invocations=q*((1<<mu)-1+mu),
        dense_dual_weight_F256_mul_invocations=q*(1<<mu),
        tensor_basis_scatter_adds_per_column=(k//2)*sum(active_terms[j] for j in range(mu)),
        equal_domain_eval_taylor_mul_invocations_per_column=(k//4)*sum(range(1,mu)),
        full_extension_taylor_mul_invocations_per_column=(1<<e)*(k//4)*sum(range(1,mu))
            + ((1<<e)-1)*(k//2)*mu,
        normalized_direct_ntt_butterflies_per_column=(cw//2)*mu,
    ))
    actual=re.search(rf"opened level={i} rows=(\d+) row_elements=(\d+) path_hashes=(\d+)",component)
    assert actual and tuple(map(int,actual.groups()))==(q,q*cols,q*(mu+e))
    assert mu+nu == (n if i==0 else dims[i-1][0])
mu0,nu0=dims[0]
out={"kind":"source-derived-work-count-with-native-component-receipt",
    "protocol_source":"a19cd9f35a8602ae5b0e06485a71b82483afcb20",
    "geometry":g,"component_input_is_synthetic":True,
    "component_is_not_whole_prover":True,"phases":phase,
    "S":s,"rate":"1/8","query_union_bits_at_10_levels":s*math.log2(16/9)-math.log2(10),
    "query_union_is_not_full_soundness_certificate":True,
    "packed_K_elements":1<<n,"level0_fold_K_mul_invocations":2*(1<<n),
    "ligerito_sumcheck_rounds":mu0,
    "ligerito_sumcheck_pairs_total":(1<<mu0)-1,
    "ligerito_round_poly_F256_mul_invocations":9*((1<<mu0)-1),
    "ligerito_bind_F256_mul_invocations":2*((1<<mu0)-1),
    "ring_switch_pair_elements":1<<(n-1),"ring_switch_rounds":n-1,
    "ring_switch_stream_rounds_default":2,
    "ring_switch_dense_gtab_evaluations_stream_and_materialize":3*(1<<(n-1)),
    "ring_switch_gtab_LUT_XORs_stream_and_materialize":96*(1<<(n-1)),
    "mosaic_batch_materialize_round_default":max(2,n+7-25),
    "mosaic_claim_weight_work":"UNKNOWN: requires actual claim list from full prover",
    "levels":rows,
    "source_sha256":{str(f):hashlib.sha256(f.read_bytes()).hexdigest() for f in
        map(pathlib.Path,["crates/mpcs/src/rs.rs","crates/mpcs/src/commit.rs",
            "crates/mpcs/src/evalarg.rs","crates/mpcs/src/ringswitch.rs",
            "crates/mpcs/src/mosaic.rs","crates/mpcs/src/params.rs"])}}
assert all(active_terms[j]>0 for j in range(mu0))
print(json.dumps(out,indent=2))
print("PCS_WORK_COUNTS_OK")
