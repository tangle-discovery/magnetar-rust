#!/usr/bin/env python3
"""Apply the independent assembly ANF oracle with a one-round sparse prefix."""
import hashlib,json,pathlib,re,sys
D=pathlib.Path(__file__).resolve().parent
s=(D/'check-joint.py').read_text()
anchor='    expected=linear(seed+[ZERO]*21)'
replacement=anchor+'''
    for rnd in range(meta.get('prefix_rounds',0)):
        encoded=[inv(v) if i in BM else v for i,v in enumerate(expected)]
        expected=linear(chi_iota(encoded,rnd))'''
assert s.count(anchor)==1;s=s.replace(anchor,replacement)
s=s.replace("enumerate(meta['boundaries'])","enumerate(meta['boundaries'],start=meta.get('prefix_rounds',0))")
s=s.replace("'boundaries':23","'boundaries':len(meta['boundaries'])")
s=s.replace("a=[variable(i) for i in range(25)];regs={f'x{i}':ZERO for i in range(32)}","a=[variable(i) for i in range(25)];regs={f'x{i}':variable(25+i) for i in range(32)};regs['x0']=ZERO")
s=s.replace('23arbitrary1600-bit boundaries','arbitrary1600-bit boundaries with independently arbitrary scratch registers and the sparse first-round prefix')
s=s.replace("source.replace('xor x1, x10, x3','xor x1, x10, x12',1)","re.sub(r'(?m)^(xor x\\d+, x\\d+, )x\\d+$',r'\\g<1>x0',source,count=1)")
exec(compile(s,'sparse-source-ANF-oracle','exec'),{'__file__':str(D/'check-joint.py'),'__name__':'__main__','re':re})
output=pathlib.Path(sys.argv[sys.argv.index('--out')+1]) if '--out' in sys.argv else D/'symbolic.json'
x=json.loads(output.read_text());x['wrapper_sha256']=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest();x['scratch_registers_independently_quantified']=True
output.write_text(json.dumps(x,indent=2)+'\n')
