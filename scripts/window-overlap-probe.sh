#!/bin/bash
# probe: guests with data segments ABOVE/INSIDE the output-window base (2^29) — do they still prove?
set -u
cd "$(git rev-parse --show-toplevel)"
export CARGO_TARGET_DIR=$PWD/target
cargo build --release --offline --locked >/dev/null 2>&1
P=target/release/magnetar-prove
PR=target/release/magnetar-preprocess
mkdir -p /tmp/probe
python3 - <<'PY'
import struct, os
def mkelf(path, vaddr):
    def lui(rd, imm20): return ((imm20 & 0xfffff) << 12) | (rd << 7) | 0x37
    def addi(rd, rs1, imm): return (((imm & 0xfff) << 20) | (rs1 << 15) | (rd << 7) | 0x13)
    def sw(rs2, rs1, imm): return (((imm & 0x1f) << 7) | (rs2 << 20) | (rs1 << 15) | (0b010 << 12) | 0x23)
    def lw(rd, rs1, imm): return (((imm & 0xfff) << 20) | (rs1 << 15) | (0b010 << 12) | (rd << 7) | 0x03)
    def ecall(): return 0x00000073
    assert (vaddr & 0xfff) < 0x800, "keep low 12 bits small for addi"
    code = [
        lui(10, vaddr >> 12),
        addi(10, 10, vaddr & 0xfff),
        addi(11, 0, 0x5a),
        sw(11, 10, 0),
        lw(12, 10, 0),
        addi(10, 0, 0),
        addi(11, 12, 8),
        ecall(),
        addi(10, 0, 0),
        ecall(),
    ]
    insns = b''.join(struct.pack('<I', w & 0xffffffff) for w in code)
    ident = b'\x7fELF\x02\x01\x01' + b'\x00' * 9
    eh = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 243, 1, 0x1000, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    def ph(flags, off, vaddr, filesz, memsz):
        return struct.pack('<IIQQQQQQ', 1, flags, off, vaddr, vaddr, filesz, memsz, 0x1000)
    data = b'\x00' * 16
    off1 = 64 + 2 * 56
    off2 = off1 + len(insns)
    phs = ph(5, off1, 0x1000, len(insns), len(insns)) + ph(6, off2, vaddr, len(data), len(data))
    open(path, 'wb').write(eh + phs + insns + data)
mkelf('/tmp/probe/high-seg.elf', 0xF0000000)
mkelf('/tmp/probe/mid-seg.elf', 0x20000100)
mkelf('/tmp/probe/in-win.elf', 0x20000040)
mkelf('/tmp/probe/low-seg.elf', 0x10000)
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
