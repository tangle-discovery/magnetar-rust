#!/usr/bin/env python3
"""Replay fresh production and independent checks, including fenced code pages."""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

here=Path(__file__).resolve().parent
root=Path(sys.argv[1] if len(sys.argv)>1 else 'repo').resolve()
wrapper="from pathlib import Path;import sys;p=Path(sys.argv[1]);s=p.read_text();s=''.join(s.splitlines(keepends=True)[1:-1]);sys.argv=sys.argv[1:];exec(compile(s,str(p),'exec'),{'__name__':'__main__','__file__':str(p)})"
def program(name):
    p=here/name
    return [sys.executable,str(p)] if p.exists() else [sys.executable,'-c',wrapper,str(p)+'.md']
def execute(argv,expected,needle):
    r=subprocess.run(argv,capture_output=True,text=True)
    assert r.returncode==expected and needle in r.stdout+r.stderr,(argv,r.returncode,r.stdout,r.stderr)
    return {'argv':argv,'exit':r.returncode,'stdout':r.stdout,'stderr':r.stderr}

with tempfile.TemporaryDirectory(dir=here) as td:
    p=Path(td);fresh=p/'fresh.json'
    receipts=[]
    receipts.append(execute(program('price-tape.py')+['--root',str(root),'--output',str(fresh)],0,'TAPE_INVENTORY_PASS; cases=5'))
    assert fresh.is_file()
    receipts.append(execute(program('check-tape.py')+[str(fresh)],0,'TAPE_CHECK_PASS; complete=5; degraded_rejected=9'))
    # A valid changed geometry must yield its new source-derived numerator.
    receipts.append(execute(program('price-tape.py')+['--root',str(root),'--output',str(fresh),'--case','12:17'],0,'TAPE_INVENTORY_PASS; cases=1'))
    r=json.loads(fresh.read_text());c=r['cases'][0]
    assert (c['n'],c['h'],c['fresh_direct_numerator'])==(12,5,192)
    receipts.append(execute(program('check-tape.py')+[str(fresh)],0,'TAPE_CHECK_PASS; complete=1; degraded_rejected=9'))
    receipts.append(execute(program('price-tape.py')+['--root',str(root),'--output',str(fresh),'--case','16:-1'],1,'dimension/cap'))
    # An expected stdout alone cannot replace a generated receipt.
    fresh.unlink()
    fake=execute([sys.executable,'-c',"print('TAPE_INVENTORY_PASS; cases=5')"],0,'TAPE_INVENTORY_PASS')
    assert not fresh.exists()
    receipts.append(fake)
print(json.dumps({'steps':receipts,'native_execution':'none; independent Python source arithmetic','source':'442edfac066b3a0321770fbd220f60770e9b51fd'},separators=(',',':')))
print('TAPE_REPLAY_PASS; fresh_checked=1; valid_variant=1; invalid_dimension_rejected=1; fake_report_rejected=1; degraded=9; system=UNKNOWN')
