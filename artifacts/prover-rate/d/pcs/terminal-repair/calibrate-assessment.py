#!/usr/bin/env python3
"""Require the evidence assessor to accept real observations and refuse incomplete data."""
import argparse,json,pathlib,shutil,subprocess,sys,tempfile
ap=argparse.ArgumentParser();ap.add_argument('native_directory',type=pathlib.Path);a=ap.parse_args()
src=pathlib.Path(__file__).resolve().parent; native=a.native_directory.resolve()
assessor=src/'assess-native.py'
def verdict(d):
 return subprocess.run([sys.executable,str(assessor),str(d)],stdout=subprocess.PIPE,stderr=subprocess.PIPE).returncode
assert verdict(native)==0
with tempfile.TemporaryDirectory(prefix='assessor-calibration-',dir=src) as temp:
 for variant in ['missing-honest','missing-proof','truncated-proof','nan-time','claimed-pass-without-honest']:
  d=pathlib.Path(temp)/variant;shutil.copytree(native,d)
  if variant in ['missing-honest','claimed-pass-without-honest','nan-time']:
   p=d/'observations.json';o=json.loads(p.read_text())
   if variant=='nan-time':o['commands'][0]['wall_s']=float('nan')
   else:o['commands']=[r for r in o['commands'] if r['label']!='honest']
   if variant.startswith('claimed'):o['claimed_verdict']='PASS'
   p.write_text(json.dumps(o))
  elif variant=='missing-proof':(d/'verifier/proof.bin').unlink()
  else:
   p=d/'verifier/proof.bin';p.write_bytes(p.read_bytes()[:-1])
  assert verdict(d)!=0,variant
  print('DEGRADED_EVIDENCE_REJECTED',variant)
print('ASSESSOR_CALIBRATION_PASS known_good=1 degraded_refused=5')
