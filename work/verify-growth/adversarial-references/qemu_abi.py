#!/usr/bin/env python3
"""Unmodified RV64 ELF execution by QEMU; GDB stub handles only custom ECALLs.

No instruction interpreter lives here. ECALL sites are discovered in executable
PT_LOAD segments; breakpoint/resume executes every intervening instruction in
QEMU. A Linux mmap syscall at an existing ECALL site first maps the ABI stack;
all architectural GPRs and PC are then reset before guest execution.
"""
import argparse
from pathlib import Path
import socket
import shutil
import struct
import subprocess
import tempfile
import time
from capture import ART, ARM, REPO, ENV, save, sha

QEMU=ARM/'tools/qemu/usr/bin/qemu-riscv64'

def elf_info(path):
    b=Path(path).read_bytes()
    h=struct.unpack_from('<16sHHIQQQIHHHHHH',b)
    assert h[0][:7]==b'\x7fELF\x02\x01\x01' and h[2]==243 and h[7]==0
    segments=[]; ecalls=[]
    for i in range(h[10]):
        p=struct.unpack_from('<IIQQQQQQ',b,h[5]+i*h[9])
        if p[0]!=1: continue
        segments.append({'flags':p[1],'offset':p[2],'vaddr':p[3],'filesz':p[5],'memsz':p[6]})
        if p[1]&1:
            for off in range(0,p[5]-3,4):
                if b[p[2]+off:p[2]+off+4]==b'\x73\x00\x00\x00': ecalls.append(p[3]+off)
    assert ecalls
    return h[4],segments,ecalls

class Gdb:
    def __init__(self,s): self.s=s
    def cmd(self,msg):
        b=msg.encode(); self.s.sendall(b'$'+b+b'#'+f'{sum(b)%256:02x}'.encode())
        while True:
            c=self.s.recv(1)
            if c==b'$': break
            if not c: raise RuntimeError('GDB connection closed')
        data=bytearray()
        while True:
            c=self.s.recv(1)
            if c==b'#': break
            if not c: raise RuntimeError('GDB response truncated')
            data+=c
        checksum=self.s.recv(2)
        assert int(checksum,16)==sum(data)%256
        self.s.sendall(b'+')
        return data.decode()
    def regs(self):
        b=bytes.fromhex(self.cmd('g'))
        assert len(b)>=33*8
        return list(struct.unpack('<'+'Q'*(len(b)//8),b))
    def put(self,regs):
        assert self.cmd('G'+struct.pack('<'+'Q'*len(regs),*regs).hex())=='OK'
    def breakpoint(self,addr,on=True):
        assert self.cmd(('Z' if on else 'z')+f'0,{addr:x},4')=='OK'

def execute(elf,seed,receipt=None,timeout=90):
    elf=Path(elf).resolve(); seed=bytes(seed)
    assert len(seed)==32
    entry,segments,ecalls=elf_info(elf)
    start=time.monotonic(); output=bytearray(); calls=[]
    with tempfile.TemporaryDirectory(prefix='qemu-abi-') as td:
        # QEMU10's -g accepts a Unix socket path (tested operation below).
        sock=Path(td)/'debug.sock'
        executable=Path(td)/'guest.elf'
        shutil.copyfile(elf,executable); executable.chmod(0o700)
        # rv64 supports a superset of RV64I; the delivered ELF is unchanged and
        # Magnetar's independent strict-RV64I preprocessing gate checks its words.
        argv=[str(QEMU),'-cpu','rv64','-g',str(sock),str(executable)]
        proc=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV)
        conn=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); conn.settimeout(timeout)
        try:
            while not sock.exists():
                if proc.poll() is not None:
                    out,err=proc.communicate(); raise RuntimeError(f'QEMU startup exit{proc.returncode}: {err.decode()}')
                if time.monotonic()-start>timeout: raise TimeoutError('QEMU socket startup')
                time.sleep(.01)
            conn.connect(str(sock)); g=Gdb(conn)
            assert g.cmd('?').startswith('T')
            regs=g.regs()
            # Prepare stack with a Linux mmap outside the guest's execution.
            # The debugger advances an ECALL with Linux a7=222; no guest instruction
            # bytes or ELF contents are changed. Guest GPRs are reset afterwards.
            regs[32]=ecalls[0]
            regs[10:16]=[0xffe00000,0x200000,3,0x32,2**64-1,0]
            regs[17]=222; g.put(regs)
            stop=g.cmd('s'); regs=g.regs()
            assert regs[10]==0xffe00000, f'stack mmap failed: {regs[10]:x}; {stop}'
            regs[:32]=[0]*32; regs[2]=0xfffff000; regs[32]=entry; g.put(regs)
            for pc in ecalls: g.breakpoint(pc)
            while True:
                if time.monotonic()-start>timeout: raise TimeoutError('custom ABI execution')
                stop=g.cmd('c')
                if not stop.startswith('T05'): raise RuntimeError(f'guest stopped unexpectedly: {stop}')
                regs=g.regs(); pc=regs[32]; assert pc in ecalls, hex(pc)
                kind,a0,a1=regs[17],regs[10],regs[11]
                calls.append({'pc':pc,'a7':kind,'a0':a0,'a1':a1})
                if kind==1: regs[10]=32
                elif kind==2: regs[10]=int.from_bytes(seed[a0:a0+8].ljust(8,b'\0'),'little') if a0<32 else 0
                elif kind==3:
                    assert 1<=a1<=8
                    output+=a0.to_bytes(8,'little')[:a1]; assert len(output)<=2**20
                elif kind==93:
                    assert a0==0, f'nonzero exit {a0}'
                    break
                else: raise RuntimeError(f'unsupported custom ecall {kind}')
                regs[32]+=4; g.put(regs)
        finally:
            conn.close(); proc.terminate()
            try: stdout,stderr=proc.communicate(timeout=3)
            except subprocess.TimeoutExpired: proc.kill(); stdout,stderr=proc.communicate()
    result={'instrument':'QEMU rv64 user 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)',
            'argv':argv,'elf':sha(elf),'seed_hex':seed.hex(),'seed_sha256':__import__('hashlib').sha256(seed).hexdigest(),
            'output_hex':output.hex(),'output_sha256':__import__('hashlib').sha256(output).hexdigest(),
            'elapsed_s':time.monotonic()-start,'ecalls':calls,'ecall_sites':ecalls,'entry':entry,'segments':segments,
            'initialization':'mmap 2MiB stack at0xffe00000; zero all GPRs, sp=0xfffff000, pc=e_entry',
            'adapter_scope':'delivered ELF code unmodified; custom ECALLs and initial state only; no retired count measured',
            'stderr':stderr.decode(errors='replace')}
    if receipt: save(receipt,result)
    return bytes(output), result

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('elf'); p.add_argument('seed_hex'); p.add_argument('--receipt')
    a=p.parse_args(); out,_=execute(a.elf,bytes.fromhex(a.seed_hex),a.receipt); print(out.hex())
