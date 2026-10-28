```python
#!/usr/bin/env python3
import json,subprocess
from qemu_compare import execute,seeds,ROOT,sha
from jolt_envelope import envelope

def main():
    p=ROOT/'references/rv64/work/abi-probe.elf';rows=[]
    for seed in seeds():
        r=execute(ROOT/'references/rv64/upstream/qemu/build/qemu-riscv64',p,seed,30)
        le=lambda v:v.to_bytes(8,'little')
        want=le(32)+le(0x123456789abcdef)+le(2**64-1)+le(0xfffff000)
        for offset in [0,1,7,24,25,31,32,33,2**64-1]:want+=seed[offset:offset+8].ljust(8,b'\0')
        for length in range(1,9):want+=le(0x1122334455667788)[:length]
        want+=bytes(16)  # zero RAM at address 0 and 0x3000
        argv=['target/release/magnetar-exec',str(p),seed.hex(),'1048576']
        m=json.loads(subprocess.check_output(argv,text=True,cwd=ROOT))
        assert r['output_hex']==want.hex()==m['output_hex']
        rows.append({'seed_hex':seed.hex(),'qemu_output_hex':r['output_hex'],'abi_expected_hex':want.hex(),'magnetar_output_hex':m['output_hex'],'agree':True,'qemu_argv':r['argv'],'magnetar_argv':argv})
    report={'probe_sha256':sha(p),'rows':rows,'envelope':envelope(p,ROOT/'references/rv64/work/envelopes/abi-probe.elf')}
    (ROOT/'references/rv64/evidence/abi-boundaries.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'ABI_BOUNDARIES {len(rows)}/8')
if __name__=='__main__':main()
```
