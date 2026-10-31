#!/usr/bin/env python3
"""Independent polynomial oracle for the owner mmem F256 stage. No tuning.

Run from repo: python3 scripts/proof-size/anatomy/validate_f256.py --source ../validation-mmem
The Rust program receives inputs only and emits data. This script derives answers.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess

MASK = (1 << 128) - 1
MOD = (1 << 128) | 0x87
MU = 1 << 121


def base_mul(a, b):
    # Polynomial convolution, then long division (no backend/tower code imports).
    z = 0
    while b:
        j = (b & -b).bit_length() - 1
        z ^= a << j
        b &= b - 1
    while z.bit_length() > 128:
        z ^= MOD << (z.bit_length() - 129)
    return z


def mul(a, b):
    a0, a1, b0, b1 = a & MASK, a >> 128, b & MASK, b >> 128
    hh = base_mul(a1, b1)
    return ((base_mul(a0, b0) ^ base_mul(MU, hh)) |
            ((base_mul(a0, b1) ^ base_mul(a1, b0) ^ hh) << 128))


def power(a, n):
    r = 1
    while n:
        if n & 1:
            r = mul(r, a)
        a = mul(a, a)
        n >>= 1
    return r


def product(xs):
    r = 1
    for x in xs:
        r = mul(r, x)
    return r


def weight(pt, idx):
    return product(x if (idx >> j) & 1 else x ^ 1 for j, x in enumerate(pt))


def mle(table, pt):
    assert len(table) == 1 << len(pt)
    r = 0
    for i, x in enumerate(table):
        r ^= mul(x, weight(pt, i))
    return r


def eq(a, b):
    return product(mul(x, y) ^ mul(1 ^ x, 1 ^ y) for x, y in zip(a, b))


def lt(a, b):
    # Enumerate the independently specified Boolean less-than table.
    return xor(mul(weight(a, i), weight(b, j))
               for i in range(1 << len(a)) for j in range(i + 1, 1 << len(b)))


def xor(xs):
    r = 0
    for x in xs:
        r ^= x
    return r


def transcript(values, low=False):
    state = hashlib.sha256(b'MAGNETAR-TSanatomy/independent-f256/v1').digest()
    for x in values:
        data = (x & MASK).to_bytes(16, 'little') if low else x.to_bytes(32, 'little')
        state = hashlib.sha256(b'MAGNETAR-ABS' + bytes.fromhex('414e4154') +
                               len(data).to_bytes(4, 'big') + data + state).digest()
    return int.from_bytes(hashlib.sha256(b'MAGNETAR-CHAL' + bytes.fromhex('46533235') +
                                        state + bytes(4)).digest(), 'little')


def interpolation(ys):
    xs = [0, 1] + [1 << (j + 2) for j in range(2, len(ys))]
    out = [0] * len(ys)
    for j, y in enumerate(ys):
        poly, den = [1], 1
        for k, x in enumerate(xs):
            if k == j:
                continue
            new = [0] * (len(poly) + 1)
            for i, c in enumerate(poly):
                new[i] ^= mul(c, x)
                new[i + 1] ^= c
            poly = new
            den = mul(den, xs[j] ^ x)
        scale = mul(y, power(den, (1 << 256) - 2))
        for i, c in enumerate(poly):
            out[i] ^= mul(c, scale)
    return out


def sc_expected(xs):
    a, b, c, tau, ch = xs[:8], xs[8:16], xs[16:24], xs[24:27], xs[27:]
    def summand(pt):
        return mul(eq(tau, pt), mul(mle(a, pt), mle(b, pt)) ^ mle(c, pt))
    claim = xor(summand([(i >> j) & 1 for j in range(3)]) for i in range(8))
    rounds = []
    for v in range(3):
        ys = [xor(summand(ch[:v] + [x] + [(i >> j) & 1 for j in range(2 - v)])
                  for i in range(1 << (2 - v))) for x in [0, 1, 16, 32]]
        rounds.append(interpolation(ys))
    return claim, rounds, [mle(t, ch) for t in [a, b, c]]


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source', type=Path, required=True)
    ap.add_argument('--out', type=Path, default=Path('scripts/proof-size/anatomy/artifacts/field-validation'))
    a = ap.parse_args()
    root, src, out = Path.cwd(), a.source.resolve(), a.out.resolve()
    assert out.is_relative_to(root / 'scripts/proof-size/anatomy')
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, RUSTC_WRAPPER='')
    def run(cmd, **kw):
        return subprocess.run(cmd, text=True, capture_output=True, env=env, **kw)
    build = run(['cargo', 'build', '-p', 'mmem', '-p', 'mhash', '--release', '--offline', '--locked'], cwd=src)
    (out / 'build.log').write_text(build.stdout + build.stderr)
    assert build.returncode == 0, 'stage build failed'
    deps = src / 'target/release/deps'
    cmd = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
           str(root / 'scripts/proof-size/anatomy/f256_probe.rs'), '-L', 'dependency=' + str(deps)]
    for name in ['mmem', 'mfield', 'mhash']:
        libs = list(deps.glob('lib' + name + '-*.rlib'))
        assert len(libs) == 1, 'ambiguous dependency artifacts'
        cmd += ['--extern', name + '=' + str(libs[0])]
    cmd += ['-o', str(out / 'probe')]
    compiled = run(cmd)
    (out / 'probe-build.log').write_text(compiled.stdout + compiled.stderr)
    assert compiled.returncode == 0, 'probe build failed'
    rng = random.Random(0xA7A70F256)
    def rand():
        return rng.getrandbits(128) | ((rng.getrandbits(128) | 1) << 128)
    cases, expected = [], []
    def case(op, xs, want):
        cases.append(op + ' ' + ' '.join(format(x, '064x') for x in xs))
        expected.append((op, xs, want))
    edges = [0, 1, 1 << 128, MASK << 128, (1 << 256) - 1, MU]
    for x in edges + [rand() for _ in range(30)]:
        y = rand()
        case('mul', [x, y], [mul(x, y)])
        case('square', [x], [mul(x, x)])
        case('frob', [x], [mul(x, x)])
        case('pow7', [x], [power(x, 7)])
        if x:
            case('inv', [x], [power(x, (1 << 256) - 2)])
    for n in [1, 2, 3, 4]:
        tab, pt, other = [rand() for _ in range(1 << n)], [rand() for _ in range(n)], [rand() for _ in range(n)]
        case('mle', tab + pt, [mle(tab, pt)])
        case('mle', tab + [x & MASK for x in pt], [mle(tab, [x & MASK for x in pt])])
        case('eq', pt + other, [eq(pt, other)])
        case('lt', pt + other, [lt(pt, other)])
        case('claim', pt + [rand()], None)
        expected[-1] = ('claim', expected[-1][1], expected[-1][1])
        cs = [1 ^ x ^ mul(x, x) for x in pt]
        case('delta', pt, [mul(power(x, 3), power(c, (1 << 256) - 2))
                           for x, c in zip(pt, cs)] + cs + [product(cs)])
    for _ in range(8):
        xs = [rand() for _ in range(3)]
        for op, low in [('transcript', False), ('lowtranscript', True)]:
            case(op, xs, [transcript(xs, low)])
        changed = xs[:]
        changed[0] ^= 1 << 128
        case('transcript', changed, [transcript(changed)])
        assert transcript(xs) != transcript(changed) and transcript(xs) != transcript(xs, True)
    for _ in range(4):
        # Standalone mmem's word API requires 64 coordinates, unlike active
        # mprove's six-coordinate bit-index point. Preserve that scope explicitly.
        pt = [rand() for _ in range(76)]
        word = rng.getrandbits(64)
        compress = lambda p, w: xor(weight(p, i) for i in range(64) if (w >> i) & 1)
        case('word', pt[:64] + [word], [compress(pt[:64], word)])
        case('m0', pt[:70], [mul(weight(pt[:6], 2), compress(pt[6:70], 0xfffff000))])
        wo = [weight(pt[:64], i) for i in range(64)]
        wu, wh, wa = ([weight(p, i) for i in range(1 << len(p))]
                      for p in [pt[64:71], pt[71:73], pt[73:76]])
        total = 0
        for h, width in enumerate([1, 2, 4, 8]):
            for offset in range(8):
                for o in range(64):
                    if offset <= o // 8 < offset + width:
                        total ^= product([wo[o], wh[h], wa[offset], wu[o] ^ wu[64 + o - 8 * offset]])
        case('store', pt, [total])
    sc_inputs = [[rand() for _ in range(30)] for _ in range(3)]
    for xs in sc_inputs:
        case('sumcheck', xs, sc_expected(xs))
    input_text = '\n'.join(cases) + '\n'
    (out / 'inputs.txt').write_text(input_text)
    measured = run([str(out / 'probe')], input=input_text)
    (out / 'output.txt').write_text(measured.stdout)
    (out / 'stderr.txt').write_text(measured.stderr)
    assert measured.returncode == 0, 'probe execution failed'
    rows = iter(measured.stdout.splitlines())
    sc_tamper = 0
    for index, (op, xs, want) in enumerate(expected):
        if op != 'sumcheck':
            got = [int(s, 16) for s in next(rows).split()]
            assert got == want, (index, op, got, want)
        else:
            status = next(rows).split()
            assert status == ['SC', '1', '0', '15', '15'], status
            sc_tamper += int(status[4])
            claim, rounds, terminal = want
            assert int(next(rows), 16) == claim
            assert [int(s, 16) for s in next(rows).split()] == xs[27:]
            for r in rounds:
                assert [int(s, 16) for s in next(rows).split()] == r
            for j, value in enumerate(terminal):
                assert next(rows).split() == ['C', str(j), format(value, '064x')]
    assert next(rows, None) is None, 'unexpected probe output'
    source = run(['git', 'rev-parse', 'HEAD'], cwd=src).stdout.strip()
    result = dict(verdict='INDEPENDENT F256 STAGE PASS', source_commit=source,
                  cases=len(cases), sumcheck_high_limb_mutations_rejected=sc_tamper,
                  low_only_sumcheck_replays_rejected=3,
                  source_tree=run(['git', 'rev-parse', 'HEAD^{tree}'], cwd=src).stdout.strip(),
                  probe_sha256=sha(out / 'probe'), rust_source_sha256=sha(root / 'scripts/proof-size/anatomy/f256_probe.rs'),
                  oracle_sha256=sha(__file__), input_sha256=sha(out / 'inputs.txt'), output_sha256=sha(out / 'output.txt'),
                  compiler=run(['rustc', '-vV']).stdout,
                  hardware=run(['lscpu']).stdout,
                  cgroups={k:(Path('/sys/fs/cgroup') / k).read_text().strip()
                           for k in ['cpu.max','memory.max','cpuset.cpus.effective']},
                  commands=[['cargo','build','-p','mmem','-p','mhash','--release','--offline','--locked'],cmd],
                  actual_T='NOT APPLICABLE: isolated stage fixtures', retired='NOT APPLICABLE',
                  full_security='UNKNOWN: actual assembly, transcript order and theorem closure are separate gates')
    (out / 'certificate.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
