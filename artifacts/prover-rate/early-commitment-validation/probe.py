#!/usr/bin/env python3
"""Independent real-CLI C3 prefix probes; finite evidence, never a hidden gate.

Run from repo/. No target behavior or verdict is supplied to the native process.
MAGP v1: 16 byte header, ten u32 length-prefixed sections, last starts cm_G.
"""
import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

NAMES = ('VS', 'regs', 'ram', 'tape', 'scan', 'state', 'shift', 'store', 'shout', 'mosaic')
STAGE = re.compile(r'^\[c3-timing\]\s+(\S+)\s+(?:start|([0-9]+(?:\.[0-9]+)?)\s+s)\s*$')
BASELINE = '9a945f651e3b2f2e1b1e78901c497ea10b9872e5'
ARTIFACT_COMMIT = '41606eab60bfbb31c15ff53a900c67cce87b2ec5'
HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse(data):
    if len(data) < 16 or data[:4] != b'MAGP':
        raise ValueError('MAGP header')
    version, log_t, retired = (int.from_bytes(data[i:i+4], 'little') for i in (4, 8, 12))
    if version != 1 or not 1 <= log_t <= 24 or not 0 < retired <= 1 << log_t:
        raise ValueError('unsupported MAGP v1 shape')
    off, sections = 16, []
    for name in NAMES:
        if off + 4 > len(data):
            raise ValueError('missing section length')
        n = int.from_bytes(data[off:off+4], 'little')
        begin = off + 4
        off = begin + n
        if off > len(data) or n == 0:
            raise ValueError('section bounds')
        sections.append(dict(name=name, length_offset=begin-4, start=begin, size=n,
                             sha256=sha(data[begin:off])))
    if off != len(data) or sections[-1]['size'] < 32:
        raise ValueError('trailing sections or short cm_G')
    return dict(version=version, log_t=log_t, retired=retired, sections=sections,
                cm_g=data[sections[-1]['start']:sections[-1]['start']+32].hex())


def stages(stderr):
    result = []
    for line_no, line in enumerate(stderr.splitlines(), 1):
        m = STAGE.fullmatch(line)
        if line.startswith('[c3-timing]') and m is None:
            raise ValueError('unrecognized or nonfinite native C3 timing line')
        if m:
            if m[2] is not None and not math.isfinite(float(m[2])):
                raise ValueError('nonfinite timing')
            result.append(dict(name=m[1], line=line_no, reported_seconds=m[2]))
    return result


def assess(rows, required):
    """Fail closed on missing native runs, errors, honest rejection, or late VS.

    A pre-VS observation is NOT independently a first-challenge measurement.
    Source review must rule out structural gates and establish challenge order.
    """
    by_name = {r['case']: r for r in rows}
    faults = []
    if len(by_name) != len(rows) or set(by_name) != set(required):
        faults.append('case census mismatch')
    for name in required:
        r = by_name.get(name)
        if r is None:
            faults.append(name + ': missing')
            continue
        if type(r.get('exit')) is not int or r['exit'] not in (0, 1):
            faults.append(name + ': process failed or did not run')
            continue
        if not isinstance(r.get('stderr'), str) or not isinstance(r.get('stdout'), str):
            faults.append(name + ': missing native streams')
            continue
        events = stages(r['stderr'])
        if r.get('events') != events:
            faults.append(name + ': event extraction mismatch')
        names = [e['name'] for e in events]
        done_vs = 'v_verify_vs' in names
        if name == 'honest':
            if r['exit'] != 0 or not done_vs or 'v_parse' not in names or 'v_ram0_open' not in names:
                faults.append('honest: acceptance and full stage evidence required')
            elif not (names.index('v_parse') < names.index('v_verify_vs') < names.index('v_ram0_open')):
                faults.append('honest: invalid native stage order')
        else:
            if r['exit'] == 0:
                faults.append(name + ': accepted mutation')
            if r['category'] == 'same_shape_prefix':
                # Same-shape probes preserve VS and all lengths. Rejection with
                # no parse marker is inconclusive, not a binding pass.
                if 'v_parse' not in names:
                    faults.append(name + ': no parsed C3 evidence')
                if done_vs:
                    faults.append(name + ': completed VS before rejection')
    return dict(observed_phase_pass=not faults, faults=faults,
                scope='Native finite phase evidence; source audit and root hidden gate still required')


def calibrate(rows, required):
    """Degrade native receipt DATA, never substitute mocks for native proofs."""
    honest = [r for r in rows if r['case'] == 'honest']
    if not assess(honest, ['honest'])['observed_phase_pass']:
        raise ValueError('ruler must accept the native honest receipt before degradation')
    # Calibrate the honest prerequisite in isolation. Starting from a baseline
    # that already fails prefix tests would make every canary trivially fail.
    rows, required = honest, ['honest']
    rejected = []
    variants = {}
    x = copy.deepcopy(rows)
    x[0]['exit'] = 1
    variants['always_reject'] = x
    variants['missing_case'] = copy.deepcopy(rows[:-1])
    x = copy.deepcopy(rows)
    x[0]['exit'] = None
    variants['unrun_honest'] = x
    x = copy.deepcopy(rows)
    x[0]['stderr'] = ''
    x[0]['events'] = []
    variants['no_timing_honest'] = x
    x = copy.deepcopy(rows)
    x[0]['stderr'] = None
    variants['missing_stderr'] = x
    x = copy.deepcopy(rows)
    x[0]['stdout'] = None
    variants['missing_stdout'] = x
    x = copy.deepcopy(rows)
    x[0]['events'] = []
    variants['fabricated_events'] = x
    x = copy.deepcopy(rows)
    x[0]['stderr'] += '\n[c3-timing] v_verify_vs NaN s\n'
    variants['nonfinite_timing'] = x
    for label, data in variants.items():
        try:
            verdict = assess(data, required)
        except ValueError:
            verdict = dict(observed_phase_pass=False)
        if verdict['observed_phase_pass']:
            raise ValueError('ruler accepted degraded receipt: ' + label)
        rejected.append(label)
    return dict(known_good_native_honest_accepted=True, degraded_receipt_variants_rejected=rejected,
                note='These are scorer canaries over receipts, not production proof substitutes')


def command(args):
    p = subprocess.run(args, capture_output=True, text=True, check=False)
    return dict(argv=args, exit=p.returncode, stdout=p.stdout, stderr=p.stderr)


def host():
    result = dict(platform=platform.platform(), hostname=platform.node(),
                  affinity=sorted(os.sched_getaffinity(0)), python=sys.version)
    for name in ('/proc/cpuinfo', '/proc/meminfo', '/proc/self/cgroup',
                 '/sys/fs/cgroup/cpu.max', '/sys/fs/cgroup/memory.max',
                 '/sys/fs/cgroup/cpuset.cpus.effective'):
        p = Path(name)
        result[name] = p.read_text() if p.exists() else 'UNKNOWN'
    return result


def cases(proof, vk, public, parsed, sweep):
    result = []
    def add(name, category, p=proof, k=vk, j=public, why=''):
        result.append(dict(case=name, category=category, proof=bytes(p), vk=bytes(k),
                           public=dict(j), rationale=why))
    def flip(data, offset):
        d = bytearray(data)
        d[offset] ^= 1
        return bytes(d)
    def word(data, offset, value):
        d = bytearray(data)
        d[offset:offset+4] = value.to_bytes(4, 'little')
        return bytes(d)
    def public_flip(field, index=0):
        j = dict(public)
        j[field] = flip(bytes.fromhex(j[field]), index).hex()
        return j
    add('honest', 'honest')
    cm_begin = parsed['sections'][-1]['start']
    for i in range(32) if sweep else (0, 15, 31):
        add('cm_g_%02d' % i, 'same_shape_prefix', p=flip(proof, cm_begin+i),
            why='Only one cm_G byte changed; original VS and every section length retained')
    for i in range(32) if sweep else (0, 15, 31):
        k = flip(vk, 11+i)
        j = dict(public)
        j['program'] = k[11:43].hex()
        add('rebind_program_%02d' % i, 'same_shape_prefix', k=k, j=j,
            why='Coordinated canonical key/public identity; not an honest-KeyGen forgery')
    retired = parsed['retired']
    # +/-1 remains in the same trace bucket for these fixtures.
    for delta in (-1, 1):
        if (1 << (parsed['log_t']-1)) < retired+delta <= (1 << parsed['log_t']):
            add('header_retired_%+d' % delta, 'same_shape_prefix',
                p=word(proof, 12, retired+delta), why='Same bucket and VS codec shape')
    add('header_log_t_plus_one', 'shape_change', p=word(proof, 8, parsed['log_t']+1),
        why='Required reject; altered section geometry is not first-challenge evidence')
    for field in ('input', 'output'):
        n = len(bytes.fromhex(public[field]))
        for i in range(n) if sweep else sorted({0, n-1}):
            add('public_%s_%02d' % (field, i), 'same_shape_prefix', j=public_flip(field, i))
    j = dict(public)
    j['output'] += '00'
    add('output_append', 'shape_change', j=j, why='May alter output-derived log_l2')
    add('public_program_only', 'semantic_guard', j=public_flip('program'))
    add('vk_program_only', 'semantic_guard', k=flip(vk, 11))
    for label, start in (('rom_root', 43), ('ram0_root', 83)):
        for i in range(32) if sweep else (0, 15, 31):
            add('vk_%s_%02d' % (label, i), 'same_shape_prefix', k=flip(vk, start+i))
    entry = int.from_bytes(vk[119:123], 'little')
    add('vk_entry', 'same_shape_prefix', k=word(vk, 119, entry ^ 1))
    words = int.from_bytes(vk[115:119], 'little')
    if words < 34:
        add('vk_log_words_plus_one', 'shape_change', k=word(vk, 115, words+1))
    for label, offset in (('machine_config', 123), ('security', 8), ('flags', 10),
                          ('rom_cols', 79)):
        add('vk_'+label, 'semantic_guard', k=flip(vk, offset))
    for sec in parsed['sections'][:-1]:
        add('section_'+sec['name'], 'message_mutation', p=flip(proof, sec['start']),
            why='Other message rejection; not a statement-prefix test')
    add('bad_magic', 'malformed', p=flip(proof, 0))
    add('bad_version', 'malformed', p=word(proof, 4, 2))
    add('truncated', 'malformed', p=proof[:-1])
    add('trailing_section', 'malformed', p=proof+b'\0'*4)
    add('bad_vs_length', 'malformed', p=word(proof, 16, 0xffffffff))
    return result


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('--bundle', type=Path, default=HERE/'baseline-bundle')
    a.add_argument('--verifier', type=Path)
    a.add_argument('--out', type=Path, required=True)
    a.add_argument('--mode', choices=('baseline', 'candidate'), required=True)
    a.add_argument('--source-ref', required=True)
    a.add_argument('--sweep', action='store_true')
    args = a.parse_args()
    if args.out.exists():
        a.error('output must be a fresh directory')
    b = args.bundle.resolve()
    verifier = (args.verifier or b/'magnetar-verify').resolve()
    proof, vk = (b/'proof.bin').read_bytes(), (b/'vk.bin').read_bytes()
    public = json.loads((b/'public.json').read_text())
    if len(vk) != 155 or vk[:4] != b'MAGV' or public['program'] != vk[11:43].hex():
        raise ValueError('fixture VK/public mismatch')
    if len(bytes.fromhex(public['input'])) != 32 or not bytes.fromhex(public['output']):
        raise ValueError('fixture public input/output shape')
    if verifier.read_bytes()[:4] != b'\x7fELF' or not os.access(verifier, os.X_OK):
        raise ValueError('verifier must be executable native ELF')
    source_commit = command(['git', 'rev-parse', '--verify', args.source_ref+'^{commit}'])
    if source_commit['exit'] != 0:
        raise ValueError('source commit is not available')
    production_diff = command(['git', 'diff', '--exit-code', args.source_ref, '--',
                               'crates', 'Cargo.toml', 'Cargo.lock', 'vendor', '.cargo'])
    if production_diff['exit'] != 0:
        raise ValueError('working production source differs from named commit')
    if args.mode == 'baseline':
        if source_commit['stdout'].strip() != BASELINE:
            raise ValueError('baseline mode requires frozen source')
        expected = {sha(proof): '3e210f21003750893bc6bb5df9352d72c0f76e4ac03544d1bfa8129f3576c138',
                    sha(vk): '7663558fae98652a5c41412264fd4f4f5b9a157b2f073e2039c15738a27a5e0b',
                    sha(verifier.read_bytes()): '9044ebb81534943d744ea0dd3bf40fff93d6dc3198bf2d4e602b95e4b90a0e37'}
        if any(actual != want for actual, want in expected.items()):
            raise ValueError('baseline native inputs must match frozen artifact commit')
    parsed = parse(proof)
    tests = cases(proof, vk, public, parsed, args.sweep)
    args.out.mkdir(parents=True)
    # Persist registration BEFORE invoking the verifier on any case.
    registration = {k: v for k, v in vars(args).items() if k not in ('bundle', 'verifier', 'out')}
    registration.update(created_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                        argv=sys.argv, bundle=str(b), verifier=str(verifier), parsed=parsed,
                        proof_sha256=sha(proof), vk_sha256=sha(vk),
                        public_file_sha256=sha((b/'public.json').read_bytes()),
                        binary_sha256=sha(verifier.read_bytes()), script_sha256=sha(Path(__file__).read_bytes()),
                        cases=[{k:v for k,v in c.items() if k not in ('proof', 'vk', 'public')} for c in tests])
    registration['resolved_source_commit'] = source_commit['stdout'].strip()
    registration['production_diff_check'] = production_diff
    (args.out/'registration.json').write_text(json.dumps(registration, indent=2)+'\n')
    (args.out/'host.json').write_text(json.dumps(host(), indent=2)+'\n')
    env = dict(os.environ)
    for key in ('MAGNETAR_VERIFY_REPEAT', 'MAGNETAR_MOSAIC_DEBUG', 'MAGNETAR_RSS'):
        env.pop(key, None)
    env['MAGNETAR_TIMING'] = '1'
    rows = []
    for c in tests:
        folder = (args.out/c['case']).resolve()
        folder.mkdir()
        for name, data in (('proof.bin', c['proof']), ('vk.bin', c['vk'])):
            (folder/name).write_bytes(data)
        (folder/'public.json').write_text(json.dumps(c['public'], sort_keys=True)+'\n')
        # Schema-preserving mutations must really preserve every section and VS.
        if c['category'] == 'same_shape_prefix':
            changed = parse(c['proof'])
            assert [(s['start'], s['size']) for s in changed['sections']] == [
                (s['start'], s['size']) for s in parsed['sections']]
            assert changed['sections'][0]['sha256'] == parsed['sections'][0]['sha256']
        argv = [str(verifier), '--vk', str(folder/'vk.bin'), '--cycles', str(1 << parsed['log_t']),
                '--proof', str(folder/'proof.bin'), '--public', str(folder/'public.json')]
        t0 = time.monotonic_ns()
        p = subprocess.run(argv, env=env, capture_output=True, text=True, check=False)
        elapsed_ns = time.monotonic_ns()-t0
        (folder/'stdout.log').write_text(p.stdout)
        (folder/'stderr.log').write_text(p.stderr)
        r = dict(case=c['case'], category=c['category'], rationale=c['rationale'], argv=argv,
                 exit=p.returncode, elapsed_ns=elapsed_ns, stdout=p.stdout, stderr=p.stderr,
                 events=stages(p.stderr), proof_sha256=sha(c['proof']), vk_sha256=sha(c['vk']),
                 public_sha256=sha((folder/'public.json').read_bytes()),
                 vs_section_sha256=parsed['sections'][0]['sha256'] if c['category']=='same_shape_prefix' else None)
        rows.append(r)
        (folder/'receipt.json').write_text(json.dumps(r, indent=2)+'\n')
    required = [c['case'] for c in tests]
    verdict = assess(rows, required)
    try:
        calibration = calibrate(rows, required)
    except ValueError as error:
        calibration = dict(status='FAILED', error=str(error))
        verdict['observed_phase_pass'] = False
        verdict['faults'].append('calibration: '+str(error))
    by_name = {r['case']:r for r in rows}
    negative_control = (by_name['honest']['exit'] == 0 and
                        by_name['cm_g_00']['exit'] == 1 and
                        'v_verify_vs' in [e['name'] for e in by_name['cm_g_00']['events']] and
                        by_name['rebind_program_00']['exit'] == 0)
    report = dict(registration=registration, rows=rows, verdict=verdict,
                  calibration=calibration, baseline_deficiency_calibrated=negative_control,
                  source=command(['git', 'rev-parse', args.source_ref]),
                  actual_checkout=command(['git', 'rev-parse', 'HEAD']))
    (args.out/'report.json').write_text(json.dumps(report, indent=2)+'\n')
    for r in rows:
        print('%s\t%s\tVS_completed=%s\t%s' % (r['case'], r['exit'],
              'v_verify_vs' in [e['name'] for e in r['events']], r['category']))
    if args.mode == 'baseline':
        calibrated = negative_control and calibration.get('known_good_native_honest_accepted') is True
        print('BASELINE_DEFICIENCY_CALIBRATED' if calibrated else 'BASELINE_CALIBRATION_FAILED')
        return 0 if calibrated else 1
    print('CANDIDATE_NATIVE_PHASE_PASS' if verdict['observed_phase_pass'] else 'CANDIDATE_NATIVE_PHASE_FAIL')
    return 0 if verdict['observed_phase_pass'] else 1


if __name__ == '__main__':
    sys.exit(main())
