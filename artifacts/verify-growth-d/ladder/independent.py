#!/usr/bin/env python3
"""Compare each exact ladder ELF with strict native interpreter and QEMU rv64i.

QEMU executes original ELF bytes; the inherited RSP adapter supplies only ABI
ECALLs. Fibonacci arithmetic is a third, directly computed output reference.
"""
import importlib.util
import json
from pathlib import Path
import subprocess
from run import HERE, ROOT, BIN, SEED, measure, sha, write


def main():
    source = ROOT / 'artifacts/reference-rv64i/qemu_abi.py'
    spec = importlib.util.spec_from_file_location('qemu_abi', source)
    qemu = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qemu)
    result = dict(source_commit=json.loads((HERE / 'identity.json').read_text())['source_commit'],
        seed_hex=SEED.read_bytes().hex(), adapter_sha256=sha(source),
        qemu_sha256=sha(qemu.engine_path()), rows=[])
    iterations = {12: 623, 14: 2340, 16: 9206, 18: 36669, 20: 146525}
    for k, n in iterations.items():
        folder = HERE / ('e' + str(k))
        folder.mkdir(exist_ok=True)
        elf = ROOT / f'guests/scale/bin/fibonacci-scale.e{k}.elf'
        measure('independent-native', [BIN / 'rvrun', elf, SEED.read_bytes().hex(),
                '--cycles', 1 << k], folder)
        lines = (folder / 'independent-native.log').read_text().splitlines()
        native_hex = next(s for s in lines if len(s) == 16 and all(c in '0123456789abcdef' for c in s))
        retired = int(next(s.split(': ')[1] for s in lines if s.startswith('cycles: ')))
        output, ecalls = qemu.execute(elf, SEED.read_bytes(), folder / 'qemu.jsonl')
        b = int.from_bytes(SEED.read_bytes()[8:16], 'little')
        c = int.from_bytes(SEED.read_bytes()[16:24], 'little')
        for _ in range(n):
            b, c = c, (b + c) & ((1 << 64) - 1)
        expected = b.to_bytes(8, 'little').hex()
        assert expected == output.hex() == native_hex, (k, expected, output.hex(), native_hex)
        result['rows'].append(dict(point=k, elf_sha256=sha(elf), retired=retired,
            output_hex=output.hex(), expected_hex=expected, ecalls=ecalls,
            native_log_sha256=sha(folder / 'independent-native.log'),
            qemu_log_sha256=sha(folder / 'qemu.jsonl'), pass_=True))
        write(HERE / 'independent.json', result)
        print(f'INDEPENDENT_RUNG_PASS e{k} retired={retired} output={native_hex}', flush=True)
    result['status'] = 'QEMU_RV64I_NATIVE_FIBONACCI_AGREE'
    write(HERE / 'independent.json', result)
    print('INDEPENDENT_LADDER_PASS cases=5', flush=True)


if __name__ == '__main__':
    main()
