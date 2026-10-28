#!/usr/bin/env python3
"""Compare delivered RV64 ELF output with actual revm transactions, never a local EVM.

Python only expands the commission ABI, assembles the checked contract, packs
status/storage bytes, and independently computes the commission oracle.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
FIXED = '60403560003554818110601d5781900360003555602035540160203555005b60006000fd'
WORKLOADS = ['erc20-transfer', 'erc20-transfer-from', 'erc20-mixed-block', 'evm-erc20-transfer']
LIMIT = 1 << 256


def checked_contract(allowance=False):
    """EVM contract implements checks, arithmetic, writes, rollback; no host checks.

    Calldata is BE256(from-slot) || BE256(to-slot) || BE256(amount).
    Allowance variant uses storage slot 2. Memory words 0/32/64/96/128
    hold amount/from/to/sum/allowance. Reject before any SSTORE.
    """
    code, fixups = bytearray(), []
    def op(*xs): code.extend(xs)
    def push(x): op(0x60, x)
    def load_mem(x): push(x); op(0x51)
    def store_mem(x): push(x); op(0x52)
    def calldata(x): push(x); op(0x35)
    def reject():
        op(0x61, 0, 0)
        fixups.append(len(code)-2)
        op(0x57)
    calldata(64); store_mem(0)
    calldata(0); op(0x54); store_mem(32)
    calldata(32); op(0x54); store_mem(64)
    load_mem(0); load_mem(32); op(0x10); reject()  # from < amount
    load_mem(0); load_mem(64); op(0x01); store_mem(96)
    load_mem(64); load_mem(96); op(0x10); reject()  # sum < to (overflow)
    if allowance:
        push(2); op(0x54); store_mem(128)
        load_mem(0); load_mem(128); op(0x10); reject()
    load_mem(0); load_mem(32); op(0x03); calldata(0); op(0x55)
    load_mem(96); calldata(32); op(0x55)
    if allowance:
        load_mem(0); load_mem(128); op(0x03); push(2); op(0x55)
    op(0x00)
    dest = len(code)
    op(0x5b); push(0); push(0); op(0xfd)
    for f in fixups: code[f:f+2] = dest.to_bytes(2, 'big')
    return code.hex()


def expanded(seed):
    return [int.from_bytes(seed[i:]+seed[:i], 'little') for i in (0, 8, 16, 24)]


def be(x): return x.to_bytes(32, 'big').hex()
def packed(status, values):
    return (status.to_bytes(8, 'little') + b''.join(v.to_bytes(32, 'little') for v in values)).hex()
def digest(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def request(name, seed):
    f, t, a, allowance = expanded(seed)
    if name == 'erc20-mixed-block':
        state = [f, t, a, allowance]
        calls = [be(i % 4)+be((i+1) % 4)+be(seed[i]) for i in range(8)]
    else:
        state = [f, t] + ([allowance] if name == 'erc20-transfer-from' else [])
        calls = [be(0)+be(1)+be(a)]
    return {'code_hex': FIXED if name == 'evm-erc20-transfer' else checked_contract(name == 'erc20-transfer-from'),
            'storage_hex': {f'{i:x}': be(v) for i, v in enumerate(state)}, 'calldata_hex': calls}


def oracle(name, seed):
    f, t, a, allowance = expanded(seed)
    state, status, reasons = [f, t], 0, []
    if name == 'erc20-mixed-block':
        state = [f, t, a, allowance]
        for i in range(8):
            x, y, n = i % 4, (i+1) % 4, seed[i]
            ok = state[x] >= n and state[y]+n < LIMIT
            reasons.append('success' if ok else 'insufficient' if state[x] < n else 'overflow')
            if ok: state[x] -= n; state[y] += n; status |= 1 << i
    else:
        enough, no_overflow, allowed = f >= a, t+a < LIMIT, allowance >= a
        ok = enough and (no_overflow or name == 'evm-erc20-transfer') and (allowed or name != 'erc20-transfer-from')
        reasons = ['insufficient' if not enough else 'overflow' if not no_overflow and name != 'evm-erc20-transfer'
                   else 'allowance' if not allowed and name == 'erc20-transfer-from' else 'success']
        status = int(ok)
        if ok: state = [f-a, (t+a) % LIMIT]
        if name == 'erc20-transfer-from': state += [allowance-a if ok else allowance]
    return packed(status, state), reasons


def seeds(count):
    m = (1 << 64)-1
    cases = [('zero', bytes(32)), ('all-ff', bytes([255])*32), ('incrementing', bytes(range(32))),
             ('mixed-balanced', bytes([0])+bytes([255])*31),
             ('mixed-partial', bytes([255])*8+bytes([254])+bytes([255])*23)]
    for label, words in [('success', [5, 1, 2, 4]), ('insufficient', [1, 9, 2, 3]),
                         ('recipient-overflow', [m, 1, 2, m]), ('allowance-only', [2, 5, 1, 9]),
                         ('equal-from-amount', [1, 2, 1, 2])]:
        cases.append((label, b''.join(w.to_bytes(8, 'little') for w in words)))
    rng = random.Random(0x4d41474e45544152)
    cases += [(f'random-{i:03}', rng.randbytes(32)) for i in range(count)]
    return cases


def command(argv, log, stdin=None, timeout=240):
    start = time.monotonic()
    try:
        p = subprocess.run([str(a) for a in argv], input=stdin, text=True, capture_output=True,
                           timeout=timeout, cwd=ROOT, env={**os.environ, 'RAYON_NUM_THREADS': '4'})
        rec = {'argv': [str(a) for a in argv], 'returncode': p.returncode, 'stdout': p.stdout,
               'stderr': p.stderr, 'elapsed_s': time.monotonic()-start}
    except subprocess.TimeoutExpired as exc:
        rec = {'argv': [str(a) for a in argv], 'timeout_s':timeout, 'stdout':str(exc.stdout),
               'stderr':str(exc.stderr), 'returncode':None}
    if stdin is not None: rec['stdin'] = stdin
    log.write_text(json.dumps(rec, indent=2)+'\n')
    return rec


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--random', type=int, default=24)
    p.add_argument('--out', type=Path, default=HERE/'results'/'comparison')
    p.add_argument('--engine', type=Path, default=HERE/'engine'/'target'/'release'/'magnetar-revm-reference')
    p.add_argument('--rvrun', type=Path, default=ROOT/'target'/'release'/'rvrun')
    p.add_argument('--prove', action='store_true')
    p.add_argument('--proof-labels', default='success,insufficient,recipient-overflow,allowance-only,mixed-partial')
    p.add_argument('--proof-timeout', type=int, default=240)
    args = p.parse_args()
    args.out = args.out.resolve(); args.out.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((ROOT/'magnetar.json').read_text())
    rows, failures, proofs = [], [], []
    metadata = {'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
                'engine_sha256':digest(args.engine), 'rvrun_sha256':digest(args.rvrun),
                'contracts':{n:request(n, bytes(32))['code_hex'] for n in WORKLOADS}}
    for label, seed in seeds(args.random):
        for name in WORKLOADS:
            stem = label+'-'+name
            guest = ROOT/manifest['guests'][name]
            req = request(name, seed)
            er = command([args.engine], args.out/(stem+'.revm.json'), json.dumps(req)+'\n')
            gr = command([args.rvrun, guest, seed.hex()], args.out/(stem+'.guest.json'))
            expected, reasons = oracle(name, seed)
            row = {'label':label,'seed_hex':seed.hex(),'workload':name,'guest':str(guest.relative_to(ROOT)),
                   'guest_sha256':digest(guest),'request':req,'expected_output_hex':expected,'scenario':reasons,
                   'guest_returncode':gr['returncode'],'guest_output_hex':gr['stdout'].strip(), 'agree':False}
            try:
                assert er['returncode'] == 0, er
                external = json.loads(er['stdout'])
                assert len(external['calls']) == len(req['calldata_hex'])
                state = external['calls'][-1]['storage_hex']
                assert state.keys() == req['storage_hex'].keys()
                status = sum(int(c['success']) << i for i,c in enumerate(external['calls']))
                encoded = packed(status, [int(state[f'{i:x}'],16) for i in range(len(state))])
                row.update(engine=external, success=status, storage_hex=state, engine_output_hex=encoded)
                assert gr['returncode'] == 0, gr
                assert len(gr['stdout'].strip()) == len(expected), 'wrong output length'
                assert encoded == expected == row['guest_output_hex'], 'byte disagreement'
                row['agree'] = True
            except (AssertionError, KeyError, TypeError, ValueError) as exc:
                row['error'] = str(exc); failures.append(stem)
            rows.append(row)
            print(f"EVM_CASE {'PASS' if row['agree'] else 'FAIL'} {stem} scenarios={','.join(reasons)}", flush=True)
            # Every proof is freshly generated; never substitute an interpreter output.
            if args.prove and label in args.proof_labels.split(','):
                work = args.out/(stem+'.proof'); work.mkdir(exist_ok=True)
                (work/'seed.bin').write_bytes(seed)
                base = ROOT/'target'/'release'
                pr = {'label':label,'workload':name,'agree':False}
                try:
                    steps = int(gr['stderr'].split('cycles: ')[1].split()[0])
                    cycles = max(4096, 1 << (steps-1).bit_length())
                    pr.update(retired=steps,cycles=cycles)
                    commands = [[base/'magnetar-preprocess','--program',guest,'--vk',work/'vk.bin'],
                        [base/'magnetar-prove','--program',guest,'--input',work/'seed.bin','--cycles',str(cycles),
                         '--proof',work/'proof.bin','--public',work/'public.json'],
                        [base/'magnetar-verify','--vk',work/'vk.bin','--cycles',str(cycles),
                         '--proof',work/'proof.bin','--public',work/'public.json']]
                    for i, argv in enumerate(commands):
                        result = command(argv,work/f'{i}.log.json',timeout=args.proof_timeout)
                        assert result['returncode'] == 0, f'CLI step {i}: {result}'
                    public = json.loads((work/'public.json').read_text())
                    assert public['input'] == seed.hex() and public['output'] == row.get('engine_output_hex') == expected
                    pr.update(agree=True, public=public, proof_sha256=digest(work/'proof.bin'),
                              proof_bytes=(work/'proof.bin').stat().st_size, vk_sha256=digest(work/'vk.bin'))
                except (AssertionError, KeyError, ValueError, IndexError) as exc:
                    pr['error'] = str(exc); failures.append(stem+'.proof')
                proofs.append(pr)
                print(f"EVM_PROOF {'PASS' if pr['agree'] else 'FAIL'} {stem}",flush=True)
            # Preserve partial results after every actual case, including failures.
            (args.out/'results.json').write_text(json.dumps({**metadata,'rows':rows,'proofs':proofs,'failures':failures},indent=2)+'\n')
    assert len(rows) == 4*len(seeds(args.random))
    print(f"EVM_REFERENCE_{'FAIL' if failures else 'PASS'} cases={len(rows)} proofs={len(proofs)} failures={len(failures)}")
    return int(bool(failures))


if __name__ == '__main__':
    sys.exit(main())
