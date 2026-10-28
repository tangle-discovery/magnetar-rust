```python
#!/usr/bin/env python3
"""Pinned QEMU runs original ELFs. Python implements only debugger transport and ABI I/O."""
import argparse, hashlib, json, os, pathlib, resource, socket, struct, subprocess, time
ROOT=pathlib.Path(__file__).resolve().parents[2]
ENGINE='ccaea6b2656ec6eab966585f7b16438208f98de7'
def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def elf_info(path):
    b=pathlib.Path(path).read_bytes(); h=struct.unpack_from('<16sHHIQQQIHHHHHH',b)
    assert h[0][:6]==b'\x7fELF\x02\x01' and h[1:3]==(2,243) and h[7]==0
    ecalls=[]
    for i in range(h[10]):
        t,f,off,va,pa,fs,ms,al=struct.unpack_from('<IIQQQQQQ',b,h[5]+i*h[9])
        if t==1 and f&1:
            ecalls += [va+j for j in range(0,fs-3,4) if b[off+j:off+j+4]==b'\x73\x00\x00\x00']
    assert ecalls
    return h[4],ecalls
class Remote:
    def __init__(self,s): self.s=s
    def cmd(self,x):
        b=x.encode(); self.s.sendall(b'$'+b+b'#'+f'{sum(b)%256:02x}'.encode())
        while self.s.recv(1)!=b'$': pass
        b=bytearray()
        while True:
            c=self.s.recv(1)
            if not c: raise RuntimeError('QEMU closed debugger')
            if c==b'#': break
            b+=c
        chk=self.s.recv(2); assert int(chk,16)==sum(b)%256
        self.s.sendall(b'+'); return b.decode()
    def regs(self):
        b=bytes.fromhex(self.cmd('g')); assert len(b)>=264
        return list(struct.unpack('<33Q',b[:264])),b[264:]
    def put(self,r,extra): assert self.cmd('G'+(struct.pack('<33Q',*r)+extra).hex())=='OK'
def execute(qemu,elf,seed,timeout):
    entry,ecalls=elf_info(elf)
    # QEMU requires executable permission; preserve bytes in a private copy.
    executable=ROOT/'references/rv64/work'/elf.name
    executable.parent.mkdir(parents=True,exist_ok=True)
    executable.write_bytes(elf.read_bytes()); executable.chmod(0o700)
    assert sha(executable)==sha(elf)
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1',0)); port=reserve.getsockname()[1]
    argv=[str(qemu),'-R','8G','-B','0x1000000000','-g',str(port),str(executable)]
    start=time.monotonic()
    env=os.environ.copy();env['MAGNETAR_ZERO_MEMORY']='1'
    p=subprocess.Popen(argv,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        deadline=start+timeout
        while True:
            try: s=socket.create_connection(('127.0.0.1',port),timeout=0.5);break
            except OSError:
                if p.poll() is not None: raise RuntimeError(p.communicate()[1].decode())
                if time.monotonic()>deadline: raise TimeoutError('debugger startup')
                time.sleep(.01)
        with s:
            s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1);s.settimeout(timeout)
            d=Remote(s); d.cmd('qSupported'); r,extra=d.regs(); r=[0]*33;r[2]=0xfffff000;r[32]=entry;d.put(r,extra)
            for addr in ecalls: assert d.cmd(f'Z1,{addr:x},4')=='OK'
            output=bytearray();events=[]
            while True:
                if time.monotonic()>deadline: raise TimeoutError('execution deadline')
                stop=d.cmd('c');assert stop.startswith(('T05','S05')),stop
                r,extra=d.regs();assert r[32] in ecalls,(hex(r[32]),stop)
                original=r[:]; a7,a0,a1=r[17],r[10],r[11]
                events.append({'pc':r[32],'a7':a7,'a0':a0,'a1':a1})
                if a7==1: r[10]=32
                elif a7==2: r[10]=int.from_bytes(seed[a0:a0+8].ljust(8,b'\0'),'little') if a0<32 else 0
                elif a7==3:
                    assert 1<=a1<=8 and len(output)+a1<=1048576
                    output+=a0.to_bytes(8,'little')[:a1]
                elif a7==93:
                    assert a0==0,'nonzero guest exit';break
                else: raise RuntimeError(f'unknown ECALL {a7}')
                r[32]+=4
                assert all(r[i]==original[i] for i in range(32) if i!=10)
                if a7==3: assert r[10]==original[10]
                d.put(r,extra)
            return {'output_hex':output.hex(),'ecalls':events,'argv':argv,'wall_seconds':time.monotonic()-start}
    finally:
        p.kill(); stdout,stderr=p.communicate()
        if stderr: print('QEMU stderr:',stderr.decode(),flush=True)
def seeds():
    return [bytes(32),bytes([255])*32,bytes(range(32)),bytes(reversed(range(32))),
        b'\x00\x00\x00\x00\x00\x00\x00\x80'*4,
        b'\xff\xff\xff\xff\xff\xff\xff\x7f'*4,
        hashlib.sha256(b'magnetar rv64 external reference seed 0').digest(),
        hashlib.sha256(b'magnetar rv64 external reference seed 1').digest()]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--qemu',default='references/rv64/upstream/qemu/build/qemu-riscv64');ap.add_argument('--guest');ap.add_argument('--seed');ap.add_argument('--out',default='references/rv64/evidence/qemu-comparison.json');ap.add_argument('--timeout',type=float,default=30);a=ap.parse_args()
    qemu=(ROOT/a.qemu).resolve();manifest=json.loads((ROOT/'magnetar.json').read_text())
    guests={a.guest:manifest['guests'][a.guest]} if a.guest else manifest['guests']
    inputs=[bytes.fromhex(a.seed)] if a.seed else seeds()
    report={'engine_commit':ENGINE,'qemu_sha256':sha(qemu),'adapter_sha256':sha(__file__),'loader_patch_sha256':sha(ROOT/'references/rv64/qemu-loader.patch'),'magnetar_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'rows':[]}
    start=time.monotonic()
    for name,path in guests.items():
        for seed in inputs:
            assert len(seed)==32
            elf=ROOT/path
            run=execute(qemu,elf,seed,a.timeout)
            mag_argv=[str(ROOT/'target/release/magnetar-exec'),str(elf),seed.hex(),'1048576']
            mag=json.loads(subprocess.check_output(mag_argv,text=True))
            row={'guest':name,'guest_sha256':sha(elf),'seed_hex':seed.hex(),'engine_commit':ENGINE,**run,'magnetar_argv':mag_argv,'magnetar_output_hex':mag['output_hex'],'magnetar_cycles':mag['cycles'],'agree':run['output_hex']==mag['output_hex']}
            report['rows'].append(row)
            report['wall_seconds']=time.monotonic()-start
            (ROOT/a.out).write_text(json.dumps(report,indent=2)+'\n')
            print(f'{name} {seed.hex()[:16]} agree={row["agree"]} cycles={mag["cycles"]}',flush=True)
            assert row['agree'],row
    child=resource.getrusage(resource.RUSAGE_CHILDREN);driver=resource.getrusage(resource.RUSAGE_SELF)
    report['cost']={'wall_seconds':time.monotonic()-start,'child_user_seconds':child.ru_utime,'child_system_seconds':child.ru_stime,'driver_user_seconds':driver.ru_utime,'driver_system_seconds':driver.ru_stime,'max_child_rss_kib':child.ru_maxrss,'driver_max_rss_kib':driver.ru_maxrss,'scope':'full comparison including all QEMU and Magnetar CLI child processes; max_child_rss is largest child high-water, not a sum'}
    (ROOT/a.out).write_text(json.dumps(report,indent=2)+'\n')
    print(f'QEMU_AGREE {len(report["rows"])}/{len(guests)*len(inputs)} guests={len(guests)}',flush=True)
if __name__=='__main__':main()
```
