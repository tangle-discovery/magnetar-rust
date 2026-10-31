#!/usr/bin/env python3
"""Source-bound parameter arithmetic, explicitly conditional on protocol premises."""
import hashlib,json,math,pathlib,re,subprocess
root=pathlib.Path(__file__).resolve().parents[2]
manifest=json.loads((root/'magnetar.json').read_text())
src=(root/'crates/mpcs/src/params.rs').read_text()
def const(name):
 m=re.search(r'pub const '+name+r'\s*:\s*\w+\s*=\s*(\d+)',src)
 assert m,name
 return int(m.group(1))
q,e,levels=const('QUERIES'),const('LOG_INV_RATE'),const('MAX_PARTIAL_LEVELS')
assert q==manifest['parameters']['queries']
assert 2**(-e)==manifest['parameters']['rate']
num,den=(2**e+1)**q,2**((e+1)*q)
exact_per_level=2**120*num<=den
exact_union=2**120*levels*num<=den
bits=q*math.log2(2/(1+2**(-e)))
result={'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),'queries':q,'rate':2**(-e),'max_partial_levels':levels,'per_level_bits':bits,'union_bits':bits-math.log2(levels),'exact_per_level_ge120':exact_per_level,'exact_union_ge120':exact_union,'declared_full_system_bits':manifest['security_bits'],'target_bits':manifest['security_bits_target'],'conditional_f128_4866_charge_bits':128-math.log2(4866),'scope':'Only PCS unique-decoding parameter arithmetic and a conditional inherited field charge; binding/virtual/Shout/noninteractive premises remain OPEN. No full-system certificate.','hashes':{n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in ['magnetar.json','crates/mpcs/src/params.rs','artifacts/root-h/check-parameters.py']}}
assert exact_per_level and exact_union
(root/'artifacts/root-h/parameter-receipt.json').write_text(json.dumps(result,indent=2)+'\n')
print('PARAMETER_ARITHMETIC_PASS; FULL_SYSTEM_OPEN')
