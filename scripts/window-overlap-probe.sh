#!/bin/bash
# probe: guests with data segments ABOVE the output-window base (2^29) — do they still prove?
set -u
cd "$(git rev-parse --show-toplevel)"
export CARGO_TARGET_DIR=$PWD/target
cargo build --release --offline --locked >/dev/null 2>&1
P=target/release/magnetar-prove
V=target/release/magnetar-verify
PR=target/release/magnetar-preprocess
F=0
python3 - <<'PY'
import struct, os
def mkelf(name, vaddr, store_first=True):
    # tiny rv64i program: lui/addi a pointer to vaddr; sw a value; lw back; ecall-emit 8 bytes; ecall-halt
    # encoding via raw instruction words
    def lui(rd, imm20): return (imm20<<12)|rd|(0x37)
    def addi(rd,rs1,imm): return ((imm&0xfff)<<20)|(rs1<<15)|(0<<12)|rd|0x13
    def sw(rs2,rs1,imm): return ((imm&0xfff)<<20)|(rs1<<15)|0x2000|(rs2<<20>>20&0x1f)<<0 | 0x23 if False else (((imm&0xfff)<<20)|(rs1<<15)|(0b010<<12)|((rs2&0x1f)<<7)|0x23)
    def lw(rd,rs1,imm): return (((imm&0xfff)<<20)|(rs1<<15)|(0b010<<12)|(rd<<7)|0x03)
    def ecall(): return 0x00000073
    hi=(vaddr+0x800)>>12; lo=((vaddr+0x800)&0xfff)
    code=[]
    code.append(lui(10, hi & 0xfffff))          # a0 = ptr_hi
    code.append(addi(10,10, lo if lo<0x800 else lo-0x1000))  # rough adjust; keep simple segment vaddr page-aligned with +0x800 offset handled below
    # simpler: write at a0 directly
    code.append(addi(11,0,0x5a))                 # a1 = 0x5a
    code.append(sw(11,10,0))                     # *a0 = a1
    code.append(lw(12,10,0))                     # a2 = *a0
    code.append(addi(10,0,0))                    # a0 = 0 (offset in input)
    code.append(addi(11,12,8))                   # a1 = 8 bytes
    code.append(ecall())                         # emit low 8 bytes of a2 (== 0x5a)
    code.append(addi(10,0,0))                    # a0=0
    code.append(ecall())                         # halt
    insns=b''.join(struct.pack('<I',w&0xffffffff) for w in code)
    # ELF64 ET_EXEC e_machine=243, one PF_X segment at 0x1000 (code), one PF_W|PF_R data segment at vaddr
    eh=struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01'+b'\x00'*9, 2, 243, 1, 0x1000, 64, 0, 64, 56, 1, 0, 0, 0)
    def ph(flags, off, vaddr, filesz, memsz):
        return struct.pack('<IIQQQQQQ', 1, flags, off, vaddr, vaddr, filesz, memsz, 0x1000)
    data=b'\x00'*16
    off1=64+56
    off2=off1+len(insns)
    phs=ph(5, off1, 0x1000, len(insns), len(insns))+ph(6, off2, vaddr, len(data), len(data))
    img=eh+phs+insns+data
    open(name,'wb').write(img)
os.makedirs('/tmp/probe', exist_ok=True)
mkelf('/tmp/probe/high-seg.elf', 0xF0000000)   # way above 2^29
mkelf('/tmp/probe/mid-seg.elf', 0x20000100)    # just above the window base
mkelf('/tmp/probe/in-win.elf',  0x20000040)    # inside the window
mkelf('/tmp/probe/low-seg.elf', 0x10000)       # control
print("built")
PY
for g in high-seg mid-seg in-win low-seg; do
  rm -rf /tmp/pr && mkdir -p /tmp/pr
  head -c 32 /dev/urandom > /tmp/pr/in.bin
  timeout 300 $PR --program /tmp/probe/$g.elf --vk /tmp/pr/vk.bin >/tmp/pr/pre.txt 2>&1; rc0=$?
  timeout 300 $P --program /tmp/probe/$g.elf --input /tmp/pr/in.bin --cycles 1024 --proof /tmp/pr/p.bin --public /tmp/pr/pub.json >/tmp/pr/o.txt 2>/tmp/pr/e.txt; rc1=$?
  echo "PROBE $g pre-rc=$rc0 prove-rc=$rc1 err=[$(head -c 160 /tmp/pr/e.txt)] out=[$(head -c 80 /tmp/pr/o.txt)]"
done
echo "PROBE-DONE"
