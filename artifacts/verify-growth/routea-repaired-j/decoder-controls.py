#!/usr/bin/env python3
"""Bounded malformed-serialization checks on an honest local proof."""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('receipts', HERE / 'native-receipts.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


def main():
    out = HERE / 'decoder'
    out.mkdir(exist_ok=False)
    exp = d.Experiment(out, 'decoder')
    exp.binaries()
    src = HERE / 'bounded-v2/e12'
    raw = (src / 'proof.bin').read_bytes()
    exp.data['honest_proof_sha256'] = d.sha(src / 'proof.bin')
    cases = {f'truncate-{n}': raw[:n] for n in [0, 1, 4, 8, 15, 16, 19, 20, 23, 24, len(raw)-1]}
    cases['trailing-byte'] = raw+b'\0'
    cases['trailing-empty-section'] = raw+bytes(4)
    for name, offset, value in [('bad-version',4,2), ('log-t-25',8,25), ('retired-zero',12,0),
                                ('budget-length-three',16,3), ('budget-length-five',16,5),
                                ('budget-length-overrun',16,0xffffffff), ('budget-zero',20,0),
                                ('vs-length-overrun',24,0xffffffff)]:
        changed = bytearray(raw)
        struct.pack_into('<I', changed, offset, value)
        cases[name] = changed
    bins = d.ROOT / 'target/release'
    honest = exp.command('honest', [bins/'magnetar-verify', '--vk', src/'vk.bin', '--cycles', '4096', '--proof', src/'proof.bin', '--public', src/'public.json'], cwd=out)
    assert 'ACCEPT' in (out/honest['log']).read_text()
    for name, data in cases.items():
        path = out / (name+'.bin')
        path.write_bytes(data)
        row = exp.command(name, [bins/'magnetar-verify', '--vk', src/'vk.bin', '--cycles', '4096', '--proof', path, '--public', src/'public.json'], cwd=out, expected='reject')
        assert 'REJECT' in (out/row['log']).read_text()
    exp.data['case_count'] = len(cases)
    exp.data['coverage'] = '21 specified framing and budget/header cases, not exhaustive decoder coverage'
    exp.data['verdict'] = 'BOUNDED_DECODER_CONTROLS_PASS'
    exp.finish()


if __name__ == '__main__':
    main()
