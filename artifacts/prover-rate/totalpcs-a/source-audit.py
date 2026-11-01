#!/usr/bin/env python3
import hashlib,json,math,pathlib,re
root=pathlib.Path(__file__).resolve().parents[3]
pcs=(root/'crates/mprove/src/pcs.rs').read_text()
c3=(root/'crates/mprove/src/c3.rs').read_text()
openings={name:len(re.findall(r'(?<!fn )\b'+name+r'\s*\(',c3)) for name in ['open_prepared_pcs','open_bit_table_claims']}
# Runtime usage counts come from executable C3 prove body, before verifier/tests.
prove=c3[c3.index('pub fn prove'):c3.index('pub fn verify')]
actual={name:len(re.findall(r'\b'+name+r'\s*\(',prove)) for name in openings}
S=149;rho=1/8
paths=['crates/mprove/src/c3.rs','crates/mprove/src/pcs.rs','crates/mprove/src/preprocess.rs','crates/mpcs/src/evalarg.rs','crates/mpcs/src/ringswitch.rs','crates/mpcs/src/mosaic.rs','crates/mpcs/src/commit.rs','docs/sources/magnetar-2026-2423.txt','docs/sources/ligerito-2025-1187.txt','docs/sources/binius-pcs-2024-504.txt']
print(json.dumps(dict(baseline_source='e27d918fae675e5794d26de878e31abd314c167a',c3_prover_opening_calls=actual,total_terminal_calls=sum(actual.values()),vk_bytes=int(re.search(r'VK_SERIALIZED_LEN: usize = (\d+)',(root/'crates/mprove/src/wire.rs').read_text())[1]),S=S,rho=rho,conditional_bits_per_partial_level=-S*math.log2((1+rho)/2),ten_level_union_bits=-S*math.log2((1+rho)/2)-math.log2(10),established_full_system_bits=0,dispute='c309bb08b9af UNRESOLVED',source_sha256={p:hashlib.sha256((root/p).read_bytes()).hexdigest() for p in paths}),indent=2))
assert actual == {'open_prepared_pcs':1,'open_bit_table_claims':2}
