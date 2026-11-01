#!/usr/bin/env python3
"""Native ECOUT reduction + existing VS/Regs/common PCS gate; C3 hook remains root-owned."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import time

BASE = Path(__file__).resolve().parent
REPO = BASE.parents[4]
SOURCE = '61bb34e166db5547b8b552f0b1f8ac85460f258a'
RUST = Path('/opt/cache/cargo/bin')
PATHS = ['Cargo.toml', 'Cargo.lock', '.cargo', 'vendor', 'crates', 'guests/tools', 'guests/bin']
COMMANDS = []


def digest(path):
    data = Path(path).read_bytes()
    return {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}


def dump(name, obj):
    (BASE / name).write_text(json.dumps(obj, indent=2) + '\n')


def run(argv, log, cwd=REPO):
    argv = list(map(str, argv))
    env = dict(os.environ, RUSTC_WRAPPER='', MAGNETAR_THREADS='2', PATH=str(RUST) + ':' + os.environ['PATH'])
    started = time.monotonic()
    p = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (BASE / log).write_bytes(p.stdout)
    COMMANDS.append({'argv': argv, 'cwd': str(cwd), 'exit': p.returncode, 'wall_s': time.monotonic() - started, 'log': log})
    dump('commands.json', COMMANDS)
    if p.returncode:
        raise RuntimeError(f'{log}: exit {p.returncode}: {p.stdout[-1500:]!r}')
    return p.stdout.decode()


def elf(kind):
    words = []

    def setr(rd, value):
        words.append(((value & 4095) << 20) | (rd << 7) | 0x13)

    def call(number):
        setr(17, number)
        words.append(0x73)

    if kind == 'small':
        call(1)
        for off in [8, 0, 31, 32, -1, 8]:
            setr(10, off)
            call(2)
        for value, length in [(0x321, 3), (0x456, 5), (0x789, 2)]:
            setr(10, value)
            setr(11, length)
            call(3)
        setr(10, 0)
    elif kind == 'all-lengths':
        for length in range(1, 9):
            setr(11, -1)  # High bits are legal on non-output rows.
            setr(10, 0x21 + length)
            setr(11, length)
            call(3)
        setr(10, 0)
    elif kind == 'no-output':
        setr(11, -1)  # Full-width non-output value must authenticate, not be forbidden.
    else:
        raise ValueError(kind)
    call(93)
    code = b''.join(struct.pack('<I', w) for w in words)
    header = bytearray(120)
    header[:16] = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH', header, 16, 2, 243, 1, 0x10000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into('<IIQQQQQQ', header, 64, 1, 5, 120, 0x10000, 0x10000, len(code), len(code), 4)
    return bytes(header) + code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--skip-build', action='store_true', help='reuse only source-checked production dependencies')
    args = parser.parse_args()
    production = BASE / '.production'
    if not production.exists():
        production.mkdir()
        archive = subprocess.Popen(['git', '-C', str(REPO), 'archive', SOURCE, *PATHS], stdout=subprocess.PIPE)
        unpack = subprocess.run(['tar', '-x', '-C', str(production)], stdin=archive.stdout)
        archive.stdout.close()
        assert archive.wait() == 0 and unpack.returncode == 0
    tree = subprocess.check_output(['git', '-C', str(REPO), 'ls-tree', '-r', '--format=%(objectname) %(path)', SOURCE, '--', *PATHS], text=True)
    checked = 0
    for line in tree.splitlines():
        blob, path = line.split(' ', 1)
        data = (production / path).read_bytes()
        assert hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest() == blob, path
        checked += 1
    dump('source-freeze.json', {'source': SOURCE, 'checked_git_blobs': checked, 'git_tree': subprocess.check_output(['git', '-C', str(REPO), 'rev-parse', SOURCE + '^{tree}'], text=True).strip()})
    if not args.skip_build:
        run([RUST / 'cargo', 'build', '--release', '--offline', '--locked', '-p', 'mprove'], 'build-rerun.log', production)
    deps = production / 'target/release/deps'
    binary = BASE / 'repair.bin'
    argv = [RUST / 'rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort', REPO / 'benches/tape-publicio-endpoints.rs', '-L', 'dependency=' + str(deps), '-o', binary]
    libraries = {}
    for name in ['mfield', 'mhash', 'mprove', 'mvm', 'marith', 'msumcheck', 'mpoly', 'mpcs', 'mspartan']:
        hits = list(deps.glob('lib' + name + '-*.rlib'))
        assert len(hits) == 1, (name, hits)
        argv += ['--extern', name + '=' + str(hits[0])]
        libraries[name] = digest(hits[0])
    dump('compile-argv.json', list(map(str, argv)))
    run(argv, 'compile.log')
    cases = []
    for name, retired, rows, output_bytes in [('small', 35, 64, 10), ('all-lengths', 43, 64, 36), ('no-output', 3, 8, 0)]:
        image = BASE / (name + '.elf')
        image.write_bytes(elf(name))
        text = run([binary, '--ecout-repair', image], name + '.log')
        pattern = r'ECOUT_REPAIR_CRYPTO_PASS retired=(\d+) virtual_rows=(\d+) output_bytes=(\d+) added_r1cs=61 authenticated_a1_leaves=64 register_leaves=3 rejected=(\d+) wire=(\d+)B one_early_G=true'
        m = re.search(pattern, text)
        assert m, text[-1000:]
        actual = list(map(int, m.groups()))
        n = rows.bit_length() - 1
        assert actual == [retired, rows, output_bytes, 14, 8 + 32 * (64 + 5 * n + 4)], actual
        byte_reject = 4 if output_bytes else 0
        assert f'ECOUT_RANGE_BYTE_PASS valid_lengths=8 invalid_lengths=6 rejected_byte_len_valid={byte_reject} construction_guards=3 strict_retired_equal=true' in text
        registry = json.loads(next(line.removeprefix('ECOUT_LEAF_REGISTRY ') for line in text.splitlines() if line.startswith('ECOUT_LEAF_REGISTRY ')))
        assert len(registry['leaves']) == 67
        assert len(registry['r']) == len(registry['rho']) == n and len(registry['q']) == 6
        assert [x['occurrence'] for x in registry['leaves']] == list(range(67))
        dump(name + '-leaves.json', registry)
        case = {'name': name, 'elf': digest(image), 'retired_instructions': retired, 'virtual_rows': rows, 'output_bytes': output_bytes, 'new_rows': 61, 'new_g_leaves': 67, 'cryptographic_framing_rejections': 14, 'compiled_byte_len_valid_rejections': byte_reject, 'invalid_length_rejections': 6, 'valid_length_calibrations': 8, 'construction_guards': 3, 'read_wire_bytes': actual[-1]}
        cases.append(case)
        print(f'ECOUT NATIVE CASE PASS {name}: retired={retired} rows={rows} output={output_bytes} rejected=14 wire={actual[-1]}')
    code_paths = ['benches/tape-publicio-endpoints.rs', 'crates/marith/src/ecout_constraints.rs', 'crates/mprove/src/ecout_third_read.rs', str((BASE / 'run_repair.py').relative_to(REPO)), str((BASE.parent / 'joint-v5/source-registry.rs').relative_to(REPO))]
    production_paths = ['crates/mprove/src/' + x for x in ['c3.rs', 'pcs.rs', 'memstages.rs', 'memshape256.rs', 'memwire256.rs', 'protocol3.rs', 'tape_construction.rs']] + ['crates/marith/src/' + x for x in ['trace.rs', 's1.rs', 's2.rs', 'layout.rs', 'cols.rs', 'visa.rs']] + ['crates/mvm/src/' + x for x in ['interp.rs', 'micro.rs', 'virt.rs']]
    rustc = run([RUST / 'rustc', '-vV'], 'rustc.log')
    hardware = run(['lscpu'], 'hardware.log')
    receipt = {'nativeSandboxID': 'sandbox-63dcce7d571d', 'production_source': SOURCE, 'repair_source_parent': subprocess.check_output(['git', '-C', str(REPO), 'rev-parse', 'HEAD'], text=True).strip(), 'repair_sources': {p: digest(REPO / p) for p in code_paths}, 'production_sources': {p: digest(production / p) for p in production_paths}, 'libraries': libraries, 'binary': digest(binary), 'rustc': rustc, 'hardware': hardware, 'platform': platform.platform(), 'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(), 'MAGNETAR_THREADS': 2, 'input_hex': bytes(range(32)).hex(), 'cases': cases, 'scope': 'actual CPU witness + repaired VS + original two-port Regs + fixed read reduced into one early G/Mosaic/ring/Ligerito; root full C3 activation OPEN', 'per_case_commitments': 1, 'new_committed_tables': 0, 'full_ABI_claim': False, 'full_system_established_bits': 0, 'target_bits': 120, 'NI_and_knowledge': 'UNKNOWN', 'c309bb08b9af': 'OPEN', 'performance_claim': False, 'cpu_cycle_measurement': 'not measured; retired and virtual rows above are VM counts'}
    dump('receipt.json', receipt)
    print('ECOUT REPAIR NATIVE PASS cases=3; C3 activation OPEN; security0/120')


if __name__ == '__main__':
    main()
