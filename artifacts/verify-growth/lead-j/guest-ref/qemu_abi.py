#!/usr/bin/env python3
"""Unmodified ELF on official QEMU rv64i; GDB RSP supplies commission ECALLs.

No instruction semantics or expected outputs occur in this adapter. Z1 hardware
breakpoints stop *before* ECALL, without patching guest code. Only a0 (services
1/2) and pc (skip the serviced ECALL) are changed after initial register setup.
Every RSP request/reply and every ABI action is retained for audit.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def elf(path):
    b = Path(path).read_bytes()
    assert b[:7] == b'\x7fELF\x02\x01\x01'
    assert struct.unpack_from('<HH', b, 16) == (2, 243)
    assert struct.unpack_from('<I', b, 48)[0] == 0
    entry, phoff = struct.unpack_from('<QQ', b, 24)
    phsize, phnum = struct.unpack_from('<HH', b, 54)
    assert phsize == 56
    segs = []
    for i in range(phnum):
        typ, flags, off, v, p, n, m, align = struct.unpack_from('<IIQQQQQQ', b, phoff + i * 56)
        if typ != 1:
            continue
        assert v == p and n <= m <= 64 << 20 and v + m <= 1 << 32
        assert len(b[off:off+n]) == n
        segs.append((v, flags, b[off:off+n], m))
    assert segs and all(a + m <= v or v + n <= a
                        for i, (a, _, _, m) in enumerate(segs)
                        for v, _, _, n in segs[i+1:])
    return b, entry, segs


class RSP:
    def __init__(self, sock, log):
        self.sock, self.log = sock, log

    def event(self, obj):
        self.log.write(json.dumps(obj, sort_keys=True) + '\n')
        self.log.flush()

    def cmd(self, text):
        b = text.encode()
        self.sock.sendall(b'$' + b + b'#' + f'{sum(b) % 256:02x}'.encode())
        while True:
            c = self.sock.recv(1)
            if not c:
                raise RuntimeError('QEMU GDB socket closed')
            if c == b'$':
                break
            assert c == b'+', c
        raw = bytearray()
        while True:
            c = self.sock.recv(1)
            if not c:
                raise RuntimeError('truncated RSP')
            if c == b'#':
                break
            raw += c
        checksum = b''
        while len(checksum) < 2:
            checksum += self.sock.recv(2 - len(checksum))
        assert int(checksum, 16) == sum(raw) % 256
        self.sock.sendall(b'+')
        out = bytearray()
        i = 0
        while i < len(raw):
            c = raw[i]
            i += 1
            if c == 125:  # escaped byte
                out.append(raw[i] ^ 32)
                i += 1
            elif c == 42:  # RSP run-length encoding
                out.extend([out[-1]] * (raw[i] - 29))
                i += 1
            else:
                out.append(c)
        reply = out.decode()
        self.event({'request': text, 'reply': reply})
        if reply.startswith('E'):
            raise RuntimeError(f'RSP {text[:60]}: {reply}')
        return reply

    def regs(self):
        b = bytes.fromhex(self.cmd('g'))
        assert len(b) == 33 * 8, len(b)
        return list(struct.unpack('<33Q', b))

    def put(self, n, value):
        assert self.cmd(f'P{n:x}=' + struct.pack('<Q', value).hex()) == 'OK'

    def memory(self, address, n):
        return b''.join(bytes.fromhex(self.cmd(f'm{address+i:x},{min(1024,n-i):x}'))
                        for i in range(0, n, 1024))


def engine_env():
    e = os.environ.copy()
    lib = str(HERE / 'tools/extracted/usr/lib/x86_64-linux-gnu')
    e['LD_LIBRARY_PATH'] = lib + (':' + e['LD_LIBRARY_PATH'] if e.get('LD_LIBRARY_PATH') else '')
    return e


def engine_path():
    return Path(os.environ.get('RV64_QEMU', HERE / 'tools/extracted/usr/bin/qemu-system-riscv64')).resolve()


def execute(path, seed, log_path, timeout=30):
    assert len(seed) == 32
    path = Path(path).resolve()
    image, entry, segs = elf(path)
    ecalls = {v+i for v, f, data, m in segs if f & 1
              for i in range(0, len(data)-3, 4) if data[i:i+4] == b'\x73\0\0\0'}
    assert ecalls
    with tempfile.TemporaryDirectory(prefix='rv64-', dir=HERE / 'tools') as td:
        # Linux abstract Unix sockets avoid the 108-byte filesystem socket
        # limit when an independent reviewer materializes a deeply nested kit.
        sock_path = 'magnetar-rv64i-' + uuid.uuid4().hex
        command = [str(engine_path()), '-machine', 'none', '-cpu', 'rv64i', '-m', '4G',
                   '-accel', 'tcg,thread=single', '-display', 'none', '-monitor', 'none',
                   '-serial', 'none', '-nodefaults', '-S',
                   '-chardev', f'socket,path={sock_path},abstract=on,server=on,wait=off,id=gdb0',
                   '-gdb', 'chardev:gdb0', '-device', f'loader,file={path},cpu-num=0']
        with open(log_path, 'w') as log, open(str(log_path)+'.stderr', 'w+') as stderr:
            proc = subprocess.Popen(command, env=engine_env(), stdout=stderr, stderr=stderr)
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(timeout)
            try:
                until = time.monotonic() + timeout
                while True:
                    if proc.poll() is not None:
                        stderr.seek(0)
                        raise RuntimeError(stderr.read())
                    if time.monotonic() > until:
                        raise TimeoutError('QEMU startup')
                    try:
                        s.connect('\0'+sock_path)
                        break
                    except ConnectionRefusedError:
                        time.sleep(.01)
                r = RSP(s, log)
                r.event({'command': command, 'elf_sha256': sha(image), 'seed_hex': seed.hex()})
                r.cmd('qSupported')
                r.cmd('?')
                # Check QEMU loader against every original PT_LOAD byte and BSS.
                for v, flags, data, m in segs:
                    assert r.memory(v, len(data)) == data
                    assert r.memory(v+len(data), m-len(data)) == bytes(m-len(data))
                    r.event({'loaded_vaddr': v, 'filesz': len(data), 'memsz': m, 'sha256': sha(data)})
                initial = [0] * 33
                initial[2], initial[32] = 0xfffff000, entry
                assert r.cmd('G' + struct.pack('<33Q', *initial).hex()) == 'OK'
                assert r.regs() == initial
                for pc in sorted(ecalls):
                    assert r.cmd(f'Z1,{pc:x},4') == 'OK'
                output = bytearray()
                count = 0
                while True:
                    if time.monotonic() > until:
                        raise TimeoutError('guest elapsed budget')
                    reply = r.cmd('c')
                    assert reply.startswith(('T05', 'S05')), reply
                    regs = r.regs()
                    pc, a0, a1, a7 = regs[32], regs[10], regs[11], regs[17]
                    assert pc in ecalls, hex(pc)
                    assert r.memory(pc, 4) == b'\x73\0\0\0'
                    count += 1
                    action = {'ecall': count, 'pc': pc, 'a7': a7, 'a0': a0, 'a1': a1}
                    if a7 == 1:
                        r.put(10, 32)
                        action['return_a0'] = 32
                    elif a7 == 2:
                        value = int.from_bytes(seed[a0:a0+8].ljust(8, b'\0'), 'little') if a0 < 32 else 0
                        r.put(10, value)
                        action['return_a0'] = value
                    elif a7 == 3:
                        assert 1 <= a1 <= 8 and len(output) + a1 <= 1 << 20
                        emitted = a0.to_bytes(8, 'little')[:a1]
                        output += emitted
                        action['append_hex'] = emitted.hex()
                    elif a7 == 93:
                        assert a0 == 0, f'nonzero exit {a0}'
                        action['halt'] = True
                        r.event(action)
                        # Guest instruction memory must still match the ELF.
                        for v, f, data, m in segs:
                            if f & 1:
                                assert r.memory(v, len(data)) == data
                        r.event({'output_hex': output.hex(), 'ecalls': count, 'success': True})
                        return bytes(output), count
                    else:
                        raise RuntimeError(f'unknown ECALL {a7}')
                    r.put(32, pc + 4)
                    after = r.regs()
                    want = regs[:]
                    want[32] = pc + 4
                    if a7 in (1, 2):
                        want[10] = action['return_a0']
                    assert after == want, 'adapter modified an unrelated register'
                    r.event(action)
            finally:
                s.close()
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('elf')
    p.add_argument('seed_hex')
    p.add_argument('log')
    a = p.parse_args()
    out, n = execute(a.elf, bytes.fromhex(a.seed_hex), a.log)
    print(json.dumps({'output_hex': out.hex(), 'ecalls': n}))
