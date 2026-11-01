#!/usr/bin/env python3
"""Compare a guest with the pinned, unmodified Keccak designers' C reference.

The C oracle receives only input bytes, not any expected guest output. It is
independent of this lineage's guest constants, Python FIPS model and RV64I
execution. Its raw24-round API is used, without sponge padding.
"""
import argparse
import ctypes
import json
from pathlib import Path
import subprocess

from keccak_diag import ROOT, host, sha


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--program', type=Path, default=ROOT/'guests/keccak-f1600.elf')
    ap.add_argument('--diagnostic', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    program, out = args.program.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    third_party = ROOT/'benches/keccak-reference-xkcp'
    provenance = json.loads((third_party/'provenance.json').read_text())
    for item in provenance['files']:
        assert sha((third_party/Path(item['path']).name).read_bytes()) == item['sha256']
    command = ['cc', '-std=c99', '-O2', '-shared', '-fPIC', '-I', str(third_party),
               str(third_party/'KeccakP-1600-reference.c'), '-o', str(out/'libkeccak-reference.so')]
    p = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, check=True)
    (out/'compile.log').write_text(p.stdout+p.stderr)
    library = ctypes.CDLL(str(out/'libkeccak-reference.so'))
    library.KeccakP1600_Initialize.argtypes = [ctypes.c_void_p]
    library.KeccakP1600_AddBytes.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]
    library.KeccakP1600_Permute_24rounds.argtypes = [ctypes.c_void_p]
    library.KeccakP1600_ExtractBytes.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]

    def oracle(seed):
        state = ctypes.create_string_buffer(200)
        incoming = ctypes.create_string_buffer(seed, 32)
        output = ctypes.create_string_buffer(200)
        library.KeccakP1600_Initialize(state)
        library.KeccakP1600_AddBytes(state, incoming, 0, 32)
        library.KeccakP1600_Permute_24rounds(state)
        library.KeccakP1600_ExtractBytes(state, output, 0, 200)
        return output.raw

    vectors = ROOT/'docs/sources/reference-vectors/fips.json'
    known = json.loads(vectors.read_text())['keccak_f1600_zero']
    assert oracle(bytes(32)).hex() == known['output_hex']
    diagnostic = json.loads(args.diagnostic.read_text())
    assert diagnostic['elf_sha256'] == sha(program.read_bytes())
    rows = []
    for item in diagnostic['rows']:
        seed = bytes.fromhex(item['seed_hex'])
        expected = oracle(seed)
        argv = [str(ROOT/'target/release/rvrun'), str(program), seed.hex(), '--cycles', '8192']
        native = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=True)
        got = bytes.fromhex(native.stdout.strip())
        assert expected == got == bytes.fromhex(item['output_hex']), item['label']
        assert f'cycles: {item["retired"]}' in native.stderr
        rows.append(dict(label=item['label'], seed_hex=seed.hex(), input_sha256=sha(seed),
            retired=item['retired'], requested=8192, command=argv, exit=native.returncode,
            native_stderr=native.stderr.strip(), output_hex=expected.hex(),
            xkcp_sha256=sha(expected), native_sha256=sha(got),
            prior_independent_rv64i_qemu_match='qemu_output_sha256' in item))
    report = dict(status='EXTERNAL_REFERENCE_AGREEMENT', host=host(), provenance=provenance,
        compiler_command=command, compiler_version=subprocess.check_output(['cc', '--version'], text=True).splitlines()[0],
        benchmark_sha256=sha(Path(__file__).read_bytes()), program_sha256=sha(program.read_bytes()),
        diagnostic_sha256=sha(args.diagnostic.read_bytes()), vectors_sha256=sha(vectors.read_bytes()),
        library_sha256=sha((out/'libkeccak-reference.so').read_bytes()),
        runner_sha256=sha((ROOT/'target/release/rvrun').read_bytes()), rows=rows, scope=__doc__)
    (out/'comparison.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'KECCAK_XKCP_REFERENCE_PASS cases={len(rows)} retired={sorted({r["retired"] for r in rows})}')


if __name__ == '__main__':
    main()
