#!/usr/bin/env python3
"""Diagnostic only: single-step an original ELF against frozen incumbent rvref."""
import json
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from qemu_abi import HERE, RSP, elf, engine_env, engine_path
sys.path.insert(0, str(HERE / 'frozen'))
from rvref import VM

name = sys.argv[1]
fixture = json.loads((HERE/'fixtures.json').read_text())[name]
seed = bytes.fromhex(json.loads((HERE/'seeds.json').read_text())['zero'])
with tempfile.TemporaryDirectory(dir=HERE/'tools') as td:
    path = Path(td)/'original.elf'
    path.write_bytes(bytes.fromhex(fixture['elf_hex']))
    _, entry, segs = elf(path)
    vm = VM(segs, entry)
    vm.input = seed
    sock = str(Path(td)/'gdb')
    cmd = [str(engine_path()), '-machine','none','-cpu','rv64i','-m','4G',
           '-accel','tcg,thread=single','-display','none','-monitor','none','-serial','none',
           '-nodefaults','-S','-chardev',f'socket,path={sock},server=on,wait=off,id=g',
           '-gdb','chardev:g','-device',f'loader,file={path},cpu-num=0']
    proc = subprocess.Popen(cmd, env=engine_env(), stderr=subprocess.DEVNULL)
    try:
        while not Path(sock).exists():
            assert proc.poll() is None
            time.sleep(.01)
        with socket.socket(socket.AF_UNIX) as s, open(HERE/f'{name}.divergence-rsp.jsonl','w') as log:
            s.connect(sock)
            s.settimeout(10)
            r = RSP(s,log)
            r.cmd('qSupported')
            regs = vm.x + [vm.pc]
            assert r.cmd('G'+struct.pack('<33Q',*regs).hex()) == 'OK'
            for i in range(1 << 20):
                pc, insn = vm.pc, vm.fetch(vm.pc)
                if insn == 0x73:
                    vm.step()
                    # Diagnostic service, identical ABI effects only.
                    if regs[17] in (1,2):
                        r.put(10, vm.x[10])
                    r.put(32, vm.pc)
                else:
                    r.cmd('s')
                    try:
                        vm.step()
                    except Exception as e:
                        print(json.dumps({'guest':name,'step':i+1,'pc':hex(pc),'word':hex(insn),
                                          'python_fault':str(e),'qemu_registers':r.regs()}))
                        break
                regs = r.regs()
                diff = [{'reg':j,'python':hex(a),'qemu':hex(b)} for j,(a,b) in
                        enumerate(zip(vm.x+[vm.pc],regs)) if a!=b]
                if diff:
                    print(json.dumps({'guest':name,'step':i+1,'pc':hex(pc),'word':hex(insn),'differences':diff}))
                    break
                if vm.halted:
                    print('no divergence')
                    break
    finally:
        proc.terminate()
        proc.wait()
