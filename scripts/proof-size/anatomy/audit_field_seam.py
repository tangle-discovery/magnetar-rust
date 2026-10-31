#!/usr/bin/env python3
"""Source-bound narrowing inventory, not a proof of transcript order/security."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source',type=Path,required=True)
    ap.add_argument('--out',type=Path,required=True)
    a=ap.parse_args()
    files=['crates/mmem/src/dep/field.rs','crates/mmem/src/dep/transcript.rs',
           'crates/mmem/src/claims.rs']+['crates/mprove/src/'+n+'.rs' for n in
            ['memwire','memwire_stages','memstages','memstages_stages','c3']]
    needles=dict(low_challenge=r'\.challenge_field\(',full_challenge=r'\.challenge_field256\(',
                 low_absorb=r'\.absorb_fields?\(',full_absorb=r'\.absorb_fields?256\(',
                 narrowing=r'\.to_k\(|\.lo\.0|\btype K\s*=\s*u128')
    inventory={}
    for name in files:
        data=(a.source/name).read_bytes()
        lines=data.decode().splitlines()
        inventory[name]=dict(sha256=hashlib.sha256(data).hexdigest(),
            matches={label:[dict(line=i+1,text=s.strip()) for i,s in enumerate(lines)
                      if re.search(pattern,s) and not s.lstrip().startswith('//')]
                     for label,pattern in needles.items()})
    result=dict(source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=a.source,text=True).strip(),
                files=inventory,scope='lexical inventory only; production call graph, absorption order and theorem are not inferred')
    a.out.write_text(json.dumps(result,indent=2)+'\n')
    print('FIELD SEAM INVENTORY RECORDED')


if __name__=='__main__':
    main()
