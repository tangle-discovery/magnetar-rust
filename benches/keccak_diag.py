#!/usr/bin/env python3
"""Rebuild, attribute, and independently execute the faithful Keccak guest.

The reference derives rho offsets and iota's LFSR from FIPS 202 algorithms
1--7, independently of guest constants, generators, and workload models.
Phase attribution uses two numeric traces; it is diagnostic, not an algebraic
equivalence proof. The ELF VM and QEMU adapter are existing independent tools.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'artifacts/reference-rv64i'))
sys.path.insert(0, str(ROOT / 'artifacts/reference-rv64i/corrected'))
sys.path.insert(1, str(ROOT / 'artifacts/reference-rv64i/frozen'))
from qemu_abi import elf, execute, engine_env, engine_path
from rvref import VM, Fault

MASK = (1 << 64) - 1


def sha(b):
    return hashlib.sha256(b).hexdigest()


def rol(a, n):
    n %= 64
    return ((a << n) | (a >> ((64 - n) % 64))) & MASK


def constants():
    r = [0] * 25
    x, y = 1, 0
    for t in range(24):
        r[x + 5*y] = (t + 1)*(t + 2)//2 % 64
        x, y = y, (2*x + 3*y) % 5
    lfsr = 1
    rc = []
    for _ in range(24):
        c = 0
        for j in range(7):
            if lfsr & 1:
                c ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 255
        rc.append(c)
    return r, rc


R, RC = constants()


def reference(seed, stages=None):
    a = list(struct.unpack('<4Q', seed)) + [0]*21
    if stages is None:
        stages = {}
    for rnd in range(24):
        stages[rnd, 'input'] = a[:]
        c = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
        d = [c[(x-1) % 5] ^ rol(c[(x+1) % 5], 1) for x in range(5)]
        t = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0]*25
        for y in range(5):
            for x in range(5):
                b[y + 5*((2*x + 3*y) % 5)] = rol(t[x + 5*y], R[x+5*y])
        e = [b[x+5*y] ^ ((~b[(x+1) % 5 + 5*y]) & b[(x+2) % 5 + 5*y])
             for y in range(5) for x in range(5)]
        stages[rnd, 'theta_parity'] = c
        stages[rnd, 'theta_delta'] = d
        stages[rnd, 'theta_apply'] = t
        stages[rnd, 'rho_pi'] = b
        stages[rnd, 'chi'] = e
        a = e[:]
        a[0] ^= RC[rnd]
        stages[rnd, 'iota'] = [a[0]]
    return struct.pack('<25Q', *a)


def decode(w):
    op, rd, f3, rs1, rs2, f7 = w & 127, (w >> 7) & 31, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31, w >> 25
    if w == 0x73:
        return 'ecall', None, [10, 11, 17]
    if op == 0x33:
        name = {(0, 0): 'add', (32, 0): 'sub', (0, 4): 'xor',
                (0, 6): 'or', (0, 7): 'and'}.get((f7, f3), 'other')
        return name, rd, [rs1, rs2]
    if op == 0x13:
        return {0: 'addi', 1: 'slli', 4: 'xori', 5: 'srli', 6: 'ori', 7: 'andi'}.get(f3, 'other'), rd, [rs1]
    if op in (0x37, 0x17):
        return ('lui' if op == 0x37 else 'auipc'), rd, []
    if op == 3:
        return 'load', rd, [rs1]
    if op == 0x23:
        return 'store', None, [rs1, rs2]
    if op == 0x1b:
        return 'word_imm', rd, [rs1]
    return 'other', rd, [rs1, rs2]


def trace(path, seed):
    _, entry, segs = elf(path)
    vm = VM(segs, entry, max_cycles=8192)
    vm.input = seed
    rows = []
    while not vm.halted:
        w = vm.fetch(vm.pc)
        op, rd, reads = decode(w)
        if op == 'ecall' and vm.x[17] in (1, 2):
            rd = 10
        row = dict(pc=vm.pc, word=w, op=op, rd=rd, reads=reads,
                   before=[vm.x[r] for r in reads])
        if op in ('load', 'store'):
            if op == 'load':
                imm = w >> 20
            else:
                imm = ((w >> 25) << 5) | ((w >> 7) & 31)
            if imm & 2048:
                imm -= 4096
            row['address'] = (vm.x[reads[0]] + imm) & MASK
        vm.step()
        row['value'] = vm.x[rd] if rd is not None else None
        rows.append(row)
    return rows, bytes(vm.out)


def attribute(path):
    seeds = [hashlib.sha256(b'keccak-phase-v1'+bytes([i])).digest() for i in range(2)]
    traces, refs = [], []
    for seed in seeds:
        tr, got = trace(path, seed)
        stages = {}
        assert got == reference(seed, stages)
        traces.append(tr)
        refs.append(stages)
    assert len(traces[0]) == len(traces[1])
    # Values are identified up to complementation, as used by the guest.
    keys = defaultdict(list)
    for (rnd, phase), values in refs[0].items():
        if phase == 'input':
            continue
        for j, v in enumerate(values):
            key = (v, refs[1][rnd, phase][j])
            # Zero or all-ones from the sparse first input cannot identify an
            # intermediate. In particular srli(...,63) often produces zero.
            if key[0] == key[1]:
                continue
            keys[key].append((rnd, phase))
            keys[tuple(a ^ MASK for a in key)].append((rnd, phase))
    n = len(traces[0])
    tags = [None]*n
    parents = []
    last = {}
    last_read = max(i for i, r in enumerate(traces[0])
                    if r['op'] == 'ecall' and r['before'][-1] == 2)
    for i, row in enumerate(traces[0]):
        parents.append([last[r] for r in row['reads'] if r in last and r != 0])
        if row['rd'] is not None and row['rd'] != 0:
            last[row['rd']] = i
        if row['op'] in ('load', 'store'):
            tags[i] = (-1, 'constant_memory')
        if i <= last_read or row['op'] in ('ecall', 'addi'):
            tags[i] = (-1, 'abi_or_setup')
            continue
        vals = tuple(tr[i]['value'] for tr in traces)
        matches = keys.get(vals, [])
        if matches and row['op'] not in ('load', 'store'):
            # At lane0 theta_apply and rho_pi coincide. Count that xor in theta.
            order = {'theta_parity': 0, 'theta_delta': 1, 'theta_apply': 2,
                     'rho_pi': 3, 'chi': 4, 'iota': 5}
            tags[i] = min(matches, key=lambda p: (p[0], order[p[1]]))
        if row['op'] == 'xori' and row['word'] >> 20 == 4095 and parents[i]:
            p = tags[parents[i][0]]
            if p and p[1] == 'rho_pi':
                tags[i] = (p[0], 'chi')
    def fill(i, tag):
        for p in parents[i]:
            if tags[p] is None:
                tags[p] = tag
                fill(p, tag)
    for i in range(n - 1, -1, -1):
        if tags[i]:
            fill(i, tags[i])
    # Explicitly recognize the split-shift-OR rotate idiom, including scratch.
    rotations = []
    for i in range(2, n):
        aa, bb, cc = traces[0][i-2:i+1]
        if (aa['op'], bb['op'], cc['op']) != ('srli', 'slli', 'or'):
            continue
        if aa['reads'] != bb['reads'] or set(cc['reads']) != {aa['rd'], bb['rd']}:
            continue
        if ((aa['word'] >> 20) & 63) + ((bb['word'] >> 20) & 63) != 64:
            continue
        # The shifts are implementation pieces of the identified rotate.
        tags[i-2] = tags[i-1] = tags[i]
        rotations.append(dict(end_pc=cc['pc'], phase=tags[i], shift=(bb['word'] >> 20) & 63))
    phases = Counter((tag[1] if tag else 'unattributed') for tag in tags)
    rounds = {str(r): dict(Counter(tag[1] for tag in tags if tag and tag[0] == r)) for r in range(24)}
    return dict(retired=n, opcodes=dict(Counter(r['op'] for r in traces[0])),
                phases=dict(phases), rounds=rounds, rotations=rotations,
                memory=[{k: row[k] for k in ('pc', 'op', 'address')}
                        for row in traces[0] if row['op'] in ('load', 'store')],
                attribution_scope='two deterministic numeric traces, up to lane complements; diagnostic only')


def host():
    cpu = next((s.split(':', 1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines()
                if s.startswith('model name')), 'unknown')
    def read(p):
        q = Path(p)
        return q.read_text().strip() if q.exists() else 'unknown'
    return dict(hostname=platform.node(), cpu=cpu, affinity=sorted(os.sched_getaffinity(0)),
                cpu_max=read('/sys/fs/cgroup/cpu.max'), memory_max=read('/sys/fs/cgroup/memory.max'))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--program', type=Path, default=ROOT/'guests/keccak-f1600.elf')
    ap.add_argument('--source', type=Path, default=ROOT/'guests/src/keccak-f1600/main.rs')
    ap.add_argument('--linker', type=Path)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--qemu', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    program, source = args.program.resolve(), args.source.resolve()
    linker = args.linker.resolve() if args.linker else source.with_name('link.ld')
    if not linker.exists():
        linker = ROOT/'guests/link.ld'
    commands = []
    def run(argv):
        argv = list(map(str, argv))
        commands.append(argv)
        p = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=True)
        return p
    if args.rebuild:
        run(['rustc', '--edition', '2021', '-C', 'opt-level=3', '-C',
             'target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb',
             '-C', 'panic=abort', '-C', 'code-model=small', '--target',
             'riscv64imac-unknown-none-elf', '-C', 'link-arg=-T'+str(linker),
             '-C', 'link-arg=--build-id=none', source, '-o', out/'raw.elf'])
        run([ROOT/'target/release/normalize', out/'raw.elf', out/'rebuilt.elf'])
        assert (out/'rebuilt.elf').read_bytes() == program.read_bytes(), 'source/ELF byte identity'
    # Calibrate the independent reference on the externally published zero vector.
    v = json.loads((ROOT/'docs/sources/reference-vectors/fips.json').read_text())['keccak_f1600_zero']
    assert reference(bytes(32)).hex() == v['output_hex']
    seeds = {r['label']: r['seed_hex'] for r in json.loads(
        (ROOT/'bench-results/d/keccak4712-native-reference.json').read_text())['rows']}
    for i in range(8):
        seeds['fresh-e-'+str(i)] = hashlib.sha256(b'keccak-e-fresh-20261101:'+bytes([i])).hexdigest()
    for word in range(4):
        for bit in (0, 1, 31, 32, 62, 63):
            b = bytearray(32)
            b[word*8:word*8+8] = (1 << bit).to_bytes(8, 'little')
            seeds[f'boundary-{word}-{bit}'] = b.hex()
    rows = []
    _, entry, segs = elf(program)
    for label, seed_hex in seeds.items():
        seed = bytes.fromhex(seed_hex)
        want = reference(seed)
        vm = VM(segs, entry, max_cycles=8192)
        got = vm.run(seed)
        p = run([ROOT/'target/release/rvrun', program, seed_hex, '--cycles', '8192'])
        assert got == bytes.fromhex(p.stdout.strip()) == want, label
        row = dict(label=label, seed_hex=seed_hex, input_sha256=sha(seed), requested=8192,
                   retired=vm.cycles, output_hex=got.hex(), output_sha256=sha(got),
                   native_stderr=p.stderr.strip(), native_exit=p.returncode)
        # All retained and new cases run QEMU when requested.
        if args.qemu:
            qout, ecalls = execute(program, seed, out/(label+'.qemu.jsonl'))
            assert qout == want, label
            row.update(qemu_output_sha256=sha(qout), qemu_ecalls=ecalls)
        rows.append(row)
    # Calibration: a one-bit output error must fail equality.
    bad = bytes([want[0] ^ 1])+want[1:]
    assert bad != got
    strict = subprocess.run([str(ROOT/'target/release/rvrun'), str(program), '00'*32,
                             '--cycles', '4096'], text=True, capture_output=True)
    retired = {r['retired'] for r in rows}
    if min(retired) > 4096:
        assert strict.returncode != 0, 'strict4096 must reject over-budget guest'
    report = dict(status='CHECKED_PARTIAL' if max(retired) > 4096 else 'GUEST_FIT',
                  source_commit=run(['git', 'rev-parse', 'HEAD']).stdout.strip(),
                  source_sha256=sha(source.read_bytes()), elf_sha256=sha(program.read_bytes()),
                  linker_sha256=sha(linker.read_bytes()),
                  runner_sha256=sha((ROOT/'target/release/rvrun').read_bytes()),
                  benchmark_sha256=sha(Path(__file__).read_bytes()), host=host(), commands=commands,
                  rebuild_byte_identical=True if args.rebuild else 'UNTESTED',
                  qemu_version=run([engine_path(), '--version']).stdout.splitlines()[0] if args.qemu else 'UNTESTED',
                  reference='FIPS202 algorithms1-7, generated rho offsets and iota LFSR; zero-state XKCP calibration',
                  strict4096=dict(exit=strict.returncode, stdout=strict.stdout, stderr=strict.stderr),
                  diagnostics=attribute(program), rows=rows)
    (out/'diagnostics.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'KECCAK_DIAGNOSTICS_PASS cases={len(rows)} retired={sorted(retired)} status={report["status"]}')
    print('PHASES', json.dumps(report['diagnostics']['phases'], sort_keys=True))
    print('OPCODES', json.dumps(report['diagnostics']['opcodes'], sort_keys=True))


if __name__ == '__main__':
    main()
