#!/usr/bin/env python3
"""An independent random stream for the calibrated whole-permutation pilot."""
import hashlib,json,pathlib,sys
D=pathlib.Path(__file__).resolve().parent
source=(D/'joint-global.py').read_text();assert source.count('random.Random(0x24137)')==1
source=source.replace('random.Random(0x24137)','random.Random(0x24138)')
exec(compile(source,'global-independent-stream','exec'),{'__file__':str(D/'joint-global.py'),'__name__':'__main__'})
p=pathlib.Path(sys.argv[sys.argv.index('--out')+1]);x=json.loads(p.read_text());x['random_seed']=0x24138;x['wrapper_sha256']=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest();p.write_text(json.dumps(x,indent=2)+'\n')
