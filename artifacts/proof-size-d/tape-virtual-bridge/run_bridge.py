#!/usr/bin/env python3
"""Rebuild frozen native source; check the owned full-Tape bridge and wire sums."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import time

BASE = Path(__file__).resolve().parent
REPO = BASE.parents[2]
WORKSPACE = REPO.parent
SOURCE = 'c69deb14923aca9939ab40dc8ee7c7ee179f5029'
RETAINED = '9239b91d73af5dbf1180e9488e19ae55485ed44a'
SOURCE_PATHS = ['Cargo.toml', 'Cargo.lock', '.cargo', 'vendor', 'crates', 'guests/tools']
OWNED = ['benches/tape-virtual-consumer-bridge.rs', 'crates/mprove/src/tape_virtual_bridge.rs']
COMMANDS = []


def sha(path):
    b = Path(path).read_bytes()
    return {'bytes': len(b), 'sha256': hashlib.sha256(b).hexdigest()}


def save(name, value):
    (BASE / name).write_text(json.dumps(value, indent=2) + '\n')


def run(argv, log, cwd=REPO, require=True):
    argv = list(map(str, argv))
    env = dict(os.environ, RUSTC_WRAPPER='', MAGNETAR_THREADS='2',
               PATH=str(Path.home() / '.cargo/bin') + ':' + os.environ['PATH'])
    start = time.monotonic()
    p = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (BASE / log).write_bytes(p.stdout)
    COMMANDS.append({'argv': argv, 'cwd': str(cwd), 'exit': p.returncode,
                     'wall_s_diagnostic_only': time.monotonic() - start, 'log': log})
    save('commands.json', COMMANDS)
    if require and p.returncode:
        raise RuntimeError(f'{log}: exit {p.returncode}: {p.stdout[-3000:]!r}')
    return p.stdout.decode()


def unpack_envelope(path):
    data = path.read_bytes()
    assert data[:8] == b'T69GATE1'
    count, = struct.unpack_from('<I', data, 8)
    cursor = 12
    parts = []
    for _ in range(count):
        length, = struct.unpack_from('<Q', data, cursor)
        cursor += 8
        assert cursor + length <= len(data)
        parts.append(data[cursor:cursor + length])
        cursor += length
    assert cursor == len(data)
    return parts, 12 + 8 * count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path, help='reuse dependencies only after frozen source check')
    args = parser.parse_args()
    rustc = shutil.which('rustc') or str(Path.home() / '.cargo/bin/rustc')
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    source = BASE / '.source'
    if not source.exists():
        source.mkdir()
        archive = subprocess.Popen(['git', '-C', str(REPO), 'archive', SOURCE, *SOURCE_PATHS], stdout=subprocess.PIPE)
        unpack = subprocess.run(['tar', '-x', '-C', str(source)], stdin=archive.stdout)
        archive.stdout.close()
        assert archive.wait() == 0 and unpack.returncode == 0
    entries = subprocess.check_output(['git', '-C', str(REPO), 'ls-tree', '-r', '--format=%(objectname) %(path)', SOURCE, '--', *SOURCE_PATHS], text=True).splitlines()
    for entry in entries:
        blob, path = entry.split(' ', 1)
        data = (source / path).read_bytes()
        assert hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest() == blob, path
    if args.deps:
        # The caller's build source is frozen and compared file-by-file as well.
        for entry in entries:
            _, path = entry.split(' ', 1)
            assert (REPO / path).read_bytes() == (source / path).read_bytes(), path
        deps = args.deps.resolve()
    else:
        run([cargo, 'build', '--release', '--offline', '--locked', '-p', 'mprove'], 'build.log', source)
        deps = source / 'target/release/deps'
    argv = [rustc, '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
            REPO / OWNED[0], '-L', 'dependency=' + str(deps), '-o', BASE / 'bridge.bin']
    libraries = {}
    for name in ['mfield', 'mhash', 'mprove', 'mvm', 'marith', 'msumcheck', 'mpoly', 'mpcs', 'mspartan']:
        hits = list(deps.glob('lib' + name + '-*.rlib'))
        assert len(hits) == 1, (name, hits)
        argv += ['--extern', name + '=' + str(hits[0])]
        libraries[name] = sha(hits[0])
    run(argv, 'compile.log')
    fixture_path = 'artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/small.elf'
    fixture = subprocess.check_output(['git', '-C', str(REPO), 'show', RETAINED + ':' + fixture_path])
    assert hashlib.sha256(fixture).hexdigest() == '1c6b223140702a43d2ab47eff8521dd60c38aa44ec92beaaea204ecea7bf4c86'
    (BASE / '.small.elf').write_bytes(fixture)
    (BASE / 'small.elf.b64').write_text(base64.b64encode(fixture).decode() + '\n')
    text = run([BASE / 'bridge.bin', BASE / '.small.elf', BASE], 'native.log')
    data = dict(re.findall(r'(\w+)=([^\s;]+)', text.split('TAPE_BRIDGE_NATIVE_PASS ')[1]))
    expected = {'honest_inputs': 3, 'honest_common_pcs': 2, 'missing': 65, 'forged': 65,
                'different_point': 65, 'metadata': 5, 'padding': 59, 'algebraic': 138,
                'boundary': 5, 'accepted_false_proofs': 0, 'established_bits': 0, 'target': 120}
    assert all(int(data[k]) == v for k, v in expected.items()), data
    assert data['production_activation'] == data['virtual_elimination'] == 'OPEN'
    assert 'existing native producer lacks 65/65 exact incoming-point endpoints' in text
    geometry = dict(re.findall(r'(\w+)=([^\s;]+)', text.split('BRIDGE_GEOMETRY ')[1].splitlines()[0]))
    assert [int(geometry[k]) for k in ['retired', 'rows', 'log_t', 'a_rom', 'output_bytes']] == [35, 64, 6, 6, 10]
    before, bf = unpack_envelope(BASE / 'before.gate.bin')
    after, af = unpack_envelope(BASE / 'after.gate.bin')
    assert len(before) == 4 and len(after) == 5
    assert before[:3] == after[:3]
    assert after[3] == (BASE / 'bridge.values.bin').read_bytes()
    assert len(after[3]) == 3 * 65 * 32
    assert len(before[0]) == len(after[0]) == 8092
    assert len(before[1]) == len(after[1]) == 24876
    assert len(before[2]) == len(after[2]) == 64
    assert len(before[3]) == len(after[4]) == 203820
    before_sum = sum(map(len, before)) + bf
    after_sum = sum(map(len, after)) + af
    assert before_sum == (BASE / 'before.gate.bin').stat().st_size == 236896
    assert after_sum == (BASE / 'after.gate.bin').stat().st_size == 243144
    inherited = subprocess.check_output(['git', '-C', str(REPO), 'show', RETAINED + ':artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/deep-receipt.json'])
    (BASE / 'inherited-deep-receipt.json').write_bytes(inherited)
    hardware = run(['lscpu'], 'hardware.log')
    rust = run([rustc, '-Vv'], 'rustc.log')
    output = {
        'scope': 'native bridge over current committed Tape/G; MODEL for uncommitted Tape; not full C3',
        'nativeSandboxID': 'sandbox-4859246575ec', 'prior_nativeSandboxID': 'sandbox-63dcce7d571d',
        'source': SOURCE, 'source_tree': subprocess.check_output(['git','-C',str(REPO),'rev-parse',SOURCE+'^{tree}'],text=True).strip(),
        'source_blobs_checked': len(entries), 'consumer_source': {p: sha(REPO / p) for p in OWNED},
        'runner': sha(Path(__file__)), 'binary': sha(BASE / 'bridge.bin'),
        'compile_argv': list(map(str, argv)), 'run_argv': COMMANDS[-3]['argv'],
        'libraries': libraries, 'compiler': rust, 'hardware': hardware,
        'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
        'cpu_allowed': next(x for x in Path('/proc/self/status').read_text().splitlines() if x.startswith('Cpus_allowed_list:')),
        'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
        'workload': 'retained small native random-access/backward input and sequential output ELF',
        'elf': sha(BASE / '.small.elf'), 'input_hex': bytes(range(32)).hex(),
        'requested_retired_cap': 256, 'geometry': geometry, 'gates': expected,
        'wire': {'scope': 'complete native gate envelopes, NOT production C3 wire',
                 'before': before_sum, 'after': after_sum, 'delta': after_sum - before_sum,
                 'parts_before': list(map(len,before)), 'parts_after': list(map(len,after)),
                 'frame_before': bf, 'frame_after': af, 'matched': True, 'gain_claim': False},
        'generated_artifacts': {p: sha(BASE / p) for p in ['before.gate.bin','after.gate.bin','bridge.values.bin','vs.bin','tape.bin','native.log']},
        'preserved_prior_missing_path_commands_errors': json.loads(inherited)['root_missing_modules'],
        'prior_67_leaf_gate': 'frozen retained, not rerun',
        'full_system_established_bits': 0, 'target_bits': 120, 'NI': 'UNKNOWN', 'c309bb08b9af': 'OPEN',
        'remaining': ['root canonical s1/hash/preprocess + C3 ECOUT activation',
                      'root/prover incoming-point Tape producer without committed Tape residuals',
                      'all 14 required claims incl correctness-stream-copy; multi-oracle extraction/NI/ABI32-vs-proof30',
                      'rc5 strict Keccak4096 failed; metrics unmeasured'],
    }
    save('receipt.json', output)
    print('TAPE BRIDGE CHECK PASS honest=3 commonPCS=2 child_rejections=195 algebraic=138 boundary=5 wire_delta=6248; virtual/C3 OPEN; security0/120')


if __name__ == '__main__':
    main()
