#!/usr/bin/env python3
"""Read-only, source-bound C3 byte accounting and native paired-run driver.

Codec authority is 07ebbc0; --legacy supports the retained pre-budget C3
framing only. This is a diagnostic parser, never a cryptographic verifier.
"""
import argparse
import collections
import hashlib
import json
import os
import pathlib
import platform
import resource
import struct
import subprocess
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
NAMES = ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
         'state', 'shift', 'store', 'Shout', 'Mosaic']


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


class Cursor:
    def __init__(self, data, label):
        self.b, self.p, self.label = data, 0, label
        self.count = collections.Counter()
        self.parts = []
        self.sc = []

    def take(self, n, kind, count=1):
        assert 0 <= n <= len(self.b) - self.p, (self.label, self.p, n, len(self.b))
        b = self.b[self.p:self.p+n]
        self.p += n
        self.count[kind + '_bytes'] += n
        self.count[kind + '_count'] += count
        return b

    def u(self):
        return struct.unpack('<I', self.take(4, 'u32'))[0]

    def f(self, n=1, width=32):
        return self.take(n*width, 'F256' if width == 32 else 'F128', n)

    def vec(self, width=32):
        n = self.u()
        self.f(n, width)
        return n

    def block(self, name, fn):
        p = self.p
        fn()
        self.parts.append({'name': name, 'offset': p, 'bytes': self.p-p})

    def done(self):
        assert self.p == len(self.b), (self.label, 'unparsed', self.p, len(self.b))
        assert sum(v for k, v in self.count.items() if k.endswith('_bytes')) == len(self.b)
        return {'bytes': len(self.b), 'codec_counts': dict(self.count),
                'parts': self.parts, 'sumchecks': self.sc}


def sc(c, label, bound=False):
    start = c.p
    nr = c.u()
    coeff = [c.vec() for _ in range(nr)]
    nc = c.u()
    if bound:
        for _ in range(nc):
            c.u()
            c.f()
        nrho = c.vec()
    else:
        c.f(nc)
        nrho = 0
    c.sc.append({'label': label, 'offset': start, 'bytes': c.p-start,
                 'rounds': nr, 'coefficients_per_round': coeff,
                 'terminal_claims': nc, 'echoed_rho_fields': nrho})


def vs(c):
    for relation in range(2):
        start = c.p
        coeff = [c.vec() for _ in range(c.u())]
        c.sc.append({'label': f'VS_outer_{relation}', 'offset': start,
                     'bytes': c.p-start, 'rounds': len(coeff),
                     'coefficients_per_round': coeff,
                     'terminal_claims': 3, 'terminal_values_stored_after_both_outers': True})
    c.f(6)
    start = c.p
    coeff = [c.vec() for _ in range(c.u())]
    c.sc.append({'label': 'VS_inner', 'offset': start, 'bytes': c.p-start,
                 'rounds': len(coeff), 'coefficients_per_round': coeff})
    c.f()
    c.vec()


def twist(c, legacy):
    if not legacy:
        assert c.u() == 2
    c.block('query_echo_q', lambda: c.f(6))
    c.block('query_echo_r_j', c.vec)
    c.block('prior_values', c.vec)
    for i in range(c.u()):
        c.block(f'I2_{i}', lambda: sc(c, f'I2_{i}', True))
    c.block('I3', lambda: sc(c, 'I3', True))
    for i in range(c.u()):
        c.block(f'I1_{i}', lambda: sc(c, f'I1_{i}', True))
    c.block('RAM0_iota', c.vec)
    for i in range(c.u()):
        c.block(f'increment_bits_{i}', c.vec)
    flag = c.u()
    assert flag in [0, 1]
    if flag:
        def fresh():
            c.f(6)
            c.vec()
            c.f(65)
        c.block('fresh_increment', fresh)
    for i in range(c.u()):
        for j in range(c.u()):
            def oh():
                n = c.u()
                c.f(2*n+1)
                sc(c, f'onehot_{i}_{j}', True)
            c.block(f'onehot_{i}_{j}', oh)
    for i in range(c.u()):
        for j in range(c.u()):
            c.block(f'nonempty_{i}_{j}', lambda: sc(c, f'nonempty_{i}_{j}', True))
    for i in range(c.u()):
        def bb():
            c.vec()
            c.vec()
            sc(c, f'bitbind_{i}', True)
        c.block(f'bitbind_{i}', bb)


def sc_list(c, tape=False):
    if tape:
        c.f(width=16)  # d4 remains F128 on this exact source.
    for i in range(c.u()):
        size = c.u()
        p = c.p
        c.block(f'SC_{i}', lambda: sc(c, f'SC_{i}'))
        assert c.p-p == size


def state_final(c, legacy):
    if not legacy:
        assert c.u() == 2
    c.f(2*c.u())
    c.vec()


def state(c, legacy, log_t):
    if legacy:
        state_final(c, True)
        return
    assert c.u() == 1
    size = c.u()
    p = c.p
    c.block('final_state', lambda: state_final(c, False))
    assert c.p-p == size
    size = c.u()
    assert size == 64+96*log_t
    c.block('adjacent_state_continuity', lambda: c.f(2+3*log_t))


def schedules(n):
    def deep(s):
        for nu in range(3, 6):
            mu = s[-1][0]-nu
            t = s+[(mu, nu)]
            if mu <= 15:
                yield t
            else:
                yield from deep(t)
    for nu in range(6, min(n, 8)+1):
        s = [(n-nu, nu)]
        if n-nu <= 12:
            yield s
        else:
            yield from deep(s)


def params(n):
    assert 6 <= n <= 36
    def model(d):
        return (sum(149*((1 << (nu+(i > 0)))*16+(mu+3)*32)
                    for i, (mu, nu) in enumerate(d))
                + 96*d[0][0]+32*(len(d)-1)+32)
    return min((d for d in schedules(n) if len(d) <= (4 if n >= 34 else 3)),
               key=lambda d: (model(d), d))


def ligerito(c, n, label):
    start = c.p
    dims = params(n)
    c.take(32*(len(dims)-1), 'folded_root', len(dims)-1)
    levels = []
    for i, (mu, nu) in enumerate(dims):
        q = min(149, 1 << (mu+3))
        cols = 1 << (nu+(i > 0))
        c.f(q*cols, 16)
        levels.append({'level': i, 'mu': mu, 'nu': nu, 'queries': q,
                       'columns_F128': cols, 'row_bytes': q*cols*16,
                       'path_depth': mu+3, 'path_hashes': q*(mu+3),
                       'path_bytes': q*(mu+3)*32,
                       'partial': q < (1 << (mu+3))})
    for v in levels:
        c.take(v['path_bytes'], 'merkle_path', v['path_hashes'])
    c.f(3*dims[0][0]+1)
    return {'label': label, 'bytes': c.p-start, 'packed_log_n': n,
            'dims': dims, 'folded_roots': len(dims)-1,
            'rounds': dims[0][0], 'levels': levels}


def opening(c, l, top, label):
    start = c.p
    if top:
        c.take(32, 'top_root')
    c.block(label+'_batch_point_value', lambda: c.f(l+1))
    nr = c.u()
    assert nr == l, (label, nr, l)
    c.block(label+'_batch_rounds', lambda: c.f(3*nr))
    rslen = c.u()
    assert rslen >= 256*32+32 and (rslen-256*32-32) % 96 == 0
    c.block(label+'_ring_switch', lambda: c.f(rslen//32))
    liglen = c.u()
    p = c.p
    lig = ligerito(c, l-7, label)
    assert c.p-p == liglen, (label, c.p-p, liglen)
    return {'label': label, 'bytes': c.p-start, 'batch_log_l': l,
            'ring_switch_bytes': rslen, 'Ligerito': lig}


def mosaic(c, vk):
    # The batch round count is a source-invariant echo of l. Require a
    # unique structurally consistent position rather than guessing geometry.
    candidates = [l for l in range(13, 44)
                  if 32+32*(l+1)+4 <= len(c.b)
                  and struct.unpack_from('<I', c.b, 32+32*(l+1))[0] == l]
    assert len(candidates) == 1, candidates
    main = opening(c, candidates[0], True, 'G')
    size = c.u()
    p = c.p
    a_rom = struct.unpack_from('<I', vk, 75)[0]
    cols_rom = struct.unpack_from('<I', vk, 79)[0]
    log_ram = struct.unpack_from('<I', vk, 115)[0]
    rom_l = max(13, a_rom+(cols_rom-1).bit_length())
    rom = opening(c, rom_l, False, 'ROM')
    assert c.p-p == size
    ram = opening(c, log_ram+6, False, 'RAM0')
    return [main, rom, ram]


def inspect(proof, vk, legacy=False):
    b = pathlib.Path(proof).read_bytes()
    v = pathlib.Path(vk).read_bytes()
    assert b[:4] == b'MAGP' and len(v) == 155 and v[:4] == b'MAGV'
    version, log_t, retired = struct.unpack_from('<III', b, 4)
    assert version == 1
    p, rows, openings = 16, [], []
    for name in NAMES[1:] if legacy else NAMES:
        size = struct.unpack_from('<I', b, p)[0]
        p += 4
        c = Cursor(b[p:p+size], name)
        if name == 'requested_cycles':
            requested = c.u()
        elif name == 'VS':
            vs(c)
        elif name in ['registers', 'RAM', 'scan']:
            twist(c, legacy)
        elif name == 'tape':
            sc_list(c, True)
        elif name == 'state':
            state(c, legacy, log_t)
        elif name in ['shift', 'store']:
            if not legacy:
                assert c.u() == 2
            if name == 'shift':
                c.f()
            sc(c, name, True)
            c.f(33 if name == 'shift' else 5)
        elif name == 'Shout':
            sc_list(c)
        elif name == 'Mosaic':
            openings = mosaic(c, v)
        row = {'name': name, 'offset': p, **c.done()}
        rows.append(row)
        p += size
    assert p == len(b), (p, len(b))
    counts = collections.Counter()
    for row in rows:
        counts.update(row['codec_counts'])
    framing = 16+4*len(rows)
    assert framing+sum(v for k, v in counts.items() if k.endswith('_bytes')) == len(b)
    return {'total_bytes': len(b), 'Mosaic_bytes': rows[-1]['bytes'],
            'proof_sha256': sha(proof), 'proof_version': version,
            'codec_regime': 'legacy' if legacy else '07ebbc0',
            'requested_cycles': 'UNKNOWN' if legacy else requested,
            'actual_log_t': log_t, 'padded_rows': 1 << log_t, 'retired_rv64i': retired,
            'framing_bytes': framing, 'codec_counts': dict(counts),
            'sections': rows, 'PCS_openings': openings,
            'online_top_commitments': 1, 'preprocessed_roots': 2,
            'evaluation_arguments_total': len(openings),
            'scope': 'diagnostic; byte conservation is not proof soundness'}


def run(argv, out, name, expected=0, env=None):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    t = time.monotonic()
    with open(out/(name+'.log'), 'wb') as log:
        p = subprocess.run(list(map(str, argv)), cwd=ROOT, env=env,
                           stdout=log, stderr=subprocess.STDOUT)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    row = {'argv': list(map(str, argv)), 'exit': p.returncode,
           'wall_seconds': time.monotonic()-t,
           'cpu_seconds': after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
           'log': name+'.log'}
    assert (p.returncode == 0) == (expected == 0), row
    return row


def controls(out, n, env):
    bdir = ROOT/'target/release'
    verify = [bdir/'magnetar-verify', '--vk', out/'vk.bin', '--cycles', n,
              '--proof', out/'proof.bin', '--public', out/'public.json']
    results = [run(verify, out, 'honest', env=env)]
    b = (out/'proof.bin').read_bytes()
    # Sample each outer section plus deterministic evenly spaced positions.
    parsed = inspect(out/'proof.bin', out/'vk.bin')
    offsets = {0, len(b)-1, *[x['offset'] for x in parsed['sections']],
               *range(0, len(b), max(1, len(b)//17))}
    for i, offset in enumerate(sorted(offsets)):
        bad = bytearray(b)
        bad[offset] ^= 1
        (out/'modified.bin').write_bytes(bad)
        argv = verify.copy()
        argv[argv.index('--proof')+1] = out/'modified.bin'
        row = run(argv, out, f'flip-{i:02d}-{offset}', expected=1, env=env)
        row['flipped_offset'] = offset
        results.append(row)
    public = json.loads((out/'public.json').read_text())
    data = bytearray.fromhex(public['output'])
    assert data
    data[0] ^= 1
    public['output'] = data.hex()
    (out/'public-modified.json').write_text(json.dumps(public)+'\n')
    argv = verify.copy()
    argv[argv.index('--public')+1] = out/'public-modified.json'
    results.append(run(argv, out, 'changed-output', expected=1, env=env))
    results.append(run([bdir/'magnetar-preprocess', '--program',
                        ROOT/'guests/hot-cell-increment.elf', '--vk', out/'other-vk.bin'],
                       out, 'other-preprocess', env=env))
    argv = verify.copy()
    argv[argv.index('--vk')+1] = out/'other-vk.bin'
    results.append(run(argv, out, 'cross-key', expected=1, env=env))
    for name, data in [('truncated', b[:-1]), ('appended', b+b'\0')]:
        (out/'modified.bin').write_bytes(data)
        argv = verify.copy()
        argv[argv.index('--proof')+1] = out/'modified.bin'
        results.append(run(argv, out, name, expected=1, env=env))
    return results


def checksums(out):
    files = sorted(p for p in out.rglob('*') if p.is_file()
                   and p.name not in ['SHA256SUMS', 'modified.bin']
                   and not p.name.endswith('-driver.log'))
    (out/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.relative_to(out)}\n' for p in files))


def verify_checksums(out):
    for line in (out/'SHA256SUMS').read_text().splitlines():
        digest, path = line.split('  ', 1)
        assert sha(out/path) == digest, path
    print('CHECKSUMS_OK')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('mode', choices=['inspect', 'paired', 'controls', 'checksum'])
    ap.add_argument('--out', type=pathlib.Path, required=True)
    ap.add_argument('--proof', type=pathlib.Path)
    ap.add_argument('--vk', type=pathlib.Path)
    ap.add_argument('--legacy', action='store_true')
    ap.add_argument('--points', type=int, nargs='+', default=[12, 20])
    ap.add_argument('--phase', default='BEFORE')
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if args.mode == 'inspect':
        r = inspect(args.proof, args.vk, args.legacy)
        (out/'anatomy.json').write_text(json.dumps(r, indent=2)+'\n')
        print(f"ANATOMY_BYTES_CONSERVED total={r['total_bytes']} Mosaic={r['Mosaic_bytes']}")
        return
    if args.mode == 'checksum':
        verify_checksums(out)
        return
    env = {**os.environ, 'MAGNETAR_THREADS': '8', 'RAYON_NUM_THREADS': '8'}
    if args.mode == 'controls':
        n = inspect(out/'proof.bin', out/'vk.bin')['requested_cycles']
        r = controls(out, n, env)
        (out/'controls.json').write_text(json.dumps(r, indent=2)+'\n')
        checksums(out)
        verify_checksums(out)
        print('HONEST_ACCEPT_MODIFIED_REJECT')
        return
    commands = []
    # Build runs from ROOT so its vendored .cargo config is actually read.
    commands.append(run(['cargo', 'build', '--manifest-path', 'Cargo.toml',
                         '--release', '--offline', '--locked'], out, 'build', env=env))
    commands.append(run(['cargo', 'build', '--release', '--offline', '--locked',
                         '-p', 'mprove', '--example', 'anatomy_geometry'],
                        out, 'build-geometry', env=env))
    commands.append(run(['bash', 'scripts/selfcheck.sh'], out, 'selfcheck', env=env))
    results = []
    for point in args.points:
        dst = out/f'e{point}'
        dst.mkdir(exist_ok=True)
        elf = ROOT/f'guests/scale/bin/fibonacci-scale.e{point}.elf'
        seed = ROOT/'benches/v6/run/fibonacci-scale.e20/seed.bin'
        (dst/'input.bin').write_bytes(seed.read_bytes())
        argv = [ROOT/'target/release/magnetar-preprocess', '--program', elf,
                '--vk', dst/'vk.bin']
        runs = [run(argv, dst, 'preprocess', env=env)]
        runs.append(run([ROOT/'target/release/magnetar-prove', '--program', elf,
                         '--input', dst/'input.bin', '--cycles', 1 << point,
                         '--proof', dst/'proof.bin', '--public', dst/'public.json'],
                        dst, 'prove', env=env))
        runs.extend(controls(dst, 1 << point, env))
        anatomy = inspect(dst/'proof.bin', dst/'vk.bin')
        assert anatomy['actual_log_t'] == point
        # Native geometry additionally asserts the active micro-row bucket.
        runs.append(run([ROOT/'target/release/examples/anatomy_geometry', elf,
                         dst/'input.bin', 1 << point], dst, 'geometry', env=env))
        (dst/'anatomy.json').write_text(json.dumps(anatomy, indent=2)+'\n')
        results.append({'point': point, 'elf': str(elf.relative_to(ROOT)),
                        'elf_sha256': sha(elf), 'input_sha256': sha(seed),
                        'commands': runs, 'anatomy_file': f'e{point}/anatomy.json'})
    record = {'phase': args.phase, 'host': platform.node(), 'uname': platform.uname()._asdict(),
              'cpuinfo': pathlib.Path('/proc/cpuinfo').read_text(),
              'cpu_max': pathlib.Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
              'memory_max': pathlib.Path('/sys/fs/cgroup/memory.max').read_text().strip(),
              'cpuset': pathlib.Path('/sys/fs/cgroup/cpuset.cpus.effective').read_text().strip(),
              'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'manifest': json.loads((ROOT/'magnetar.json').read_text()),
              'script_sha256': sha(__file__), 'commands': commands, 'results': results,
              'binary_sha256': {p.name: sha(p) for p in (ROOT/'target/release').glob('magnetar-*')
                                if p.is_file() and p.suffix != '.d'},
              'note': 'diagnostic; open soundness; no timing normalization'}
    (out/'receipt.json').write_text(json.dumps(record, indent=2)+'\n')
    checksums(out)
    verify_checksums(out)
    print('PAIRED_ANATOMY_OK')


if __name__ == '__main__':
    main()
