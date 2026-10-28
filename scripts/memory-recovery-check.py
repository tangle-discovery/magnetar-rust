#!/usr/bin/env python3
"""Exercise memory coverage through real native CLIs; keep open gaps visible.

No proof bytes are printed. The report includes per-command native resource
receipts and independent rvrun output for each legal generated ELF.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/referee'))
from rvasm import asm, write_elf


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', required=True, type=Path)
    ap.add_argument('--bin-dir', type=Path, default=ROOT / 'target/release')
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    bins = args.bin_dir.resolve()
    seed = out / 'seed.bin'
    seed.write_bytes(bytes(range(32)))
    emit = [asm('addi', 'a1', 'zero', 8), asm('addi', 'a7', 'zero', 3), asm('ecall')]
    halt = [asm('addi', 'a0', 'zero', 0), asm('addi', 'a7', 'zero', 93), asm('ecall')]

    def code(words):
        return b''.join(w.to_bytes(4, 'little') for w in words)

    rows = []

    def check(name, words, expected, data=None, base=0x1000, gap=False):
        work = out / name
        work.mkdir()
        elf = work / 'guest.elf'
        segs = [{'vaddr': base, 'data': code(words), 'flags': 5, 'align': 1}]
        if data is not None:
            addr, contents = data
            segs.append({'vaddr': addr, 'data': contents, 'flags': 6, 'align': 1})
        write_elf(elf, segs, base)
        commands = []

        def call(label, argv):
            argv = [str(x) for x in argv]
            stdout = work / (label + '.stdout')
            stderr = work / (label + '.stderr')
            start = time.monotonic()
            with stdout.open('wb') as so, stderr.open('wb') as se:
                p = subprocess.Popen(argv, cwd=ROOT, stdout=so, stderr=se)
                while True:
                    pid, status, usage = os.wait4(p.pid, os.WNOHANG)
                    if pid:
                        break
                    if time.monotonic() - start > 600:
                        p.kill()
                        _, status, usage = os.wait4(p.pid, 0)
                        break
                    time.sleep(0.01)
                p.returncode = os.waitstatus_to_exitcode(status)
            receipt = {'wall_s': time.monotonic() - start, 'user_s': usage.ru_utime,
                       'system_s': usage.ru_stime, 'maxrss_kib': usage.ru_maxrss}
            (work / (label + '.resources')).write_text(json.dumps(receipt) + '\n')
            commands.append({'label': label, 'argv': argv, 'exit': p.returncode,
                             'resources': receipt})
            return subprocess.CompletedProcess(argv, p.returncode, stdout.read_text(), stderr.read_text())

        row = {'case': name, 'open_gap': gap, 'elf_sha256': sha(elf),
               'seed_sha256': sha(seed), 'expected': expected.hex(), 'commands': commands}
        ref = call('reference', [bins / 'rvrun', elf, seed.read_bytes().hex(), '--cycles', 128])
        row['reference_ok'] = ref.returncode == 0 and ref.stdout.strip() == expected.hex()
        pp = call('preprocess', [bins / 'magnetar-preprocess', '--program', elf,
                                 '--vk', work / 'vk.bin'])
        proof = work / 'proof.bin'
        public = work / 'public.json'
        pr = None
        if pp.returncode == 0:
            pr = call('prove', [bins / 'magnetar-prove', '--program', elf, '--input', seed,
                                '--cycles', 128, '--proof', proof, '--public', public])
        row['preprocess_error'] = pp.stderr.strip() if pp.returncode else None
        row['prove_error'] = pr.stderr.strip() if pr and pr.returncode else None
        row['honest_accepts'] = False
        if pr is not None and pr.returncode == 0:
            raw = proof.read_bytes()
            row.update(proof_bytes=len(raw), proof_sha256=sha(proof),
                       log2_t=int.from_bytes(raw[8:12], 'little'),
                       retired=int.from_bytes(raw[12:16], 'little'))
            row['output_ok'] = json.loads(public.read_text())['output'] == expected.hex()
            row['vk_bytes'] = (work / 'vk.bin').stat().st_size
            def verify(label, vk, pf, pub):
                return call(label, [bins / 'magnetar-verify', '--vk', vk,
                                   '--cycles', 128, '--proof', pf, '--public', pub]).returncode
            row['honest_accepts'] = verify('verify', work / 'vk.bin', proof, public) == 0
            rejects = []
            for pos in sorted({0, len(raw) // 2, len(raw) - 1}):
                bad = bytearray(raw)
                bad[pos] ^= 1
                mutant = work / 'mutant.bin'
                mutant.write_bytes(bad)
                rejects.append(verify('flip-' + str(pos), work / 'vk.bin', mutant, public) != 0)
            mutant.unlink()
            badpub = json.loads(public.read_text())
            badoutput = bytearray.fromhex(badpub['output'])
            badoutput[0] ^= 1
            badpub['output'] = badoutput.hex()
            badjson = work / 'wrong-output.json'
            badjson.write_text(json.dumps(badpub))
            row['flips_rejected'] = all(rejects)
            row['wrong_output_rejected'] = verify('wrong-output', work / 'vk.bin', proof, badjson) != 0
            other = work / 'other.elf'
            write_elf(other, [{'vaddr': 0x1000, 'data': code([asm('addi', 't0', 'zero', 7), *halt]),
                              'flags': 5, 'align': 1}], 0x1000)
            otherpp = call('other-preprocess', [bins / 'magnetar-preprocess', '--program', other,
                                               '--vk', work / 'other-vk.bin'])
            row['cross_key_rejected'] = otherpp.returncode == 0 and verify(
                'cross-key', work / 'other-vk.bin', proof, public) != 0
            row['coverage_pass'] = all([row['reference_ok'], row['output_ok'],
                                        row['honest_accepts'], row['vk_bytes'] < 4096,
                                        row['flips_rejected'], row['wrong_output_rejected'],
                                        row['cross_key_rejected']])
        else:
            row['coverage_pass'] = False
        # Open-gap cases are successful diagnostics only when the legal
        # reference succeeds and the actual native implementation refuses.
        native_refuses = pp.returncode != 0 or (pr is not None and pr.returncode != 0)
        row['diagnostic_pass'] = (row['reference_ok'] and native_refuses and
                                  'initial-image' in (row['preprocess_error'] or row['prove_error'] or '')) if gap else row['coverage_pass']
        rows.append(row)
        print('MEMORY_RECOVERY', name, 'coverage_pass=' + str(row['coverage_pass']),
              'diagnostic_pass=' + str(row['diagnostic_pass']), flush=True)
        (out / 'results.json').write_text(json.dumps({'rows': rows}, indent=2) + '\n')

    le = lambda n: n.to_bytes(8, 'little')
    # Executable bytes seed RAM even when the first word is the default port.
    check('code-at-zero', [asm('ld', 'a0', 0, 'zero'), *emit, *halt],
          code([asm('ld', 'a0', 0, 'zero'), emit[0]]), base=0)
    # A segment beginning inside word zero exercises partial-word loading.
    check('partial-initial-word-zero', [asm('ld', 'a0', 0, 'zero'), *emit, *halt],
          b'\0\0\0\x11\x22\x33\x44\0', data=(3, bytes.fromhex('11223344')))
    # Each store width must preserve untouched bytes, then reset to zero.
    initial = 0x8877665544332211
    for store, offset, width in [('sb', 7, 1), ('sh', 6, 2), ('sw', 4, 4), ('sd', 0, 8)]:
        new = bytearray(le(initial))
        new[offset:offset + width] = le(0x5a)[:width]
        words = [asm('ld', 'a0', 0, 'zero'), *emit, asm('addi', 't0', 'zero', 0x5a),
                 asm(store, 't0', offset, 'zero'), asm('addi', 't1', 'zero', 9),
                 asm('ld', 'a0', 0, 'zero'), *emit, asm('sd', 'zero', 0, 'zero'),
                 asm('ld', 'a0', 0, 'zero'), *emit, *halt]
        check('cell-zero-' + store, words, le(initial) + new + le(0), data=(0, le(initial)))
    # Nonzero cell zero must survive unrelated on-lane memory operations.
    check('other-cell-and-halted-padding', [asm('addi', 't0', 'zero', 0x200),
          asm('addi', 't1', 'zero', 7), asm('sd', 't1', 0, 't0'), asm('ld', 'a0', 0, 't0'),
          *emit, asm('ld', 'a0', 0, 'zero'), *emit, *halt], le(7) + le(initial), data=(0, le(initial)))
    # Separate diagnostic: full initial-image ABI is still unsupported.
    check('high-initial-data-gap', [asm('lui', 't0', 0x10000), asm('ld', 'a0', 0, 't0'),
          *emit, *halt], le(0x42), data=(0x10000000, le(0x42)), gap=True)
    check('high-executable-image-gap', [asm('addi', 'a0', 'zero', 0x42), *emit, *halt],
          le(0x42), base=0x10000000, gap=True)
    result = {'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'source_status': subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True),
              'binaries': {b: sha(bins / b) for b in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify', 'rvrun']},
              'seed_sha256': sha(seed), 'rows': rows,
              'diagnostic_pass': all(r['diagnostic_pass'] for r in rows),
              'full_abi_coverage': all(r['coverage_pass'] for r in rows)}
    (out / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print('MEMORY_RECOVERY_DIAGNOSTICS_PASS' if result['diagnostic_pass'] else 'MEMORY_RECOVERY_DIAGNOSTICS_FAIL')
    print('FULL_ABI_COVERAGE=' + str(result['full_abi_coverage']))
    return 0 if result['diagnostic_pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
