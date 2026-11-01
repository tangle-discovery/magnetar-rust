#!/usr/bin/env python3
"""Source-bound base-RV64I build with per-command partial receipts."""
from pathlib import Path
import subprocess, os, json, hashlib, datetime, sys
ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
ENV = dict(os.environ, PATH='/opt/cache/cargo/bin:' + os.environ['PATH'])
ENV.pop('RUSTC_WRAPPER', None)
stage, *arms = sys.argv[1:]
receipt = HERE / (stage + '-build.json')
assert not receipt.exists(), receipt
rows = []
hashes = {}
def save():
    receipt.write_text(json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        argv=sys.argv, rows=rows, hashes=hashes), indent=2) + '\n')
def call(argv):
    argv = list(map(str, argv))
    p = subprocess.run(argv, cwd=ROOT, env=ENV, capture_output=True, text=True)
    rows.append(dict(argv=argv, cwd=str(ROOT), returncode=p.returncode, stdout=p.stdout, stderr=p.stderr))
    save()
    assert p.returncode == 0, rows[-1]
def record(path):
    hashes[str(path.relative_to(ROOT))] = hashlib.sha256(path.read_bytes()).hexdigest()
call(['rustc', '--version', '--verbose'])
for arm in arms:
    d = HERE / arm
    record(d / 'main.rs')
    call(['rustc', '--edition', '2021', '-C', 'opt-level=3', '-C',
        'target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb', '-C', 'panic=abort',
        '-C', 'code-model=small', '--target', 'riscv64imac-unknown-none-elf', '-C',
        'link-arg=-Tguests/link.ld', '-C', 'link-arg=--build-id=none', d/'main.rs', '-o', d/'raw.elf'])
    out = d / ('rebuilt.elf' if arm == 'control-5081' else 'keccak-f1600.elf')
    call([ROOT/'target/release/normalize', d/'raw.elf', out])
    if arm == 'control-5081':
        assert out.read_bytes() == (d/'keccak-f1600.elf').read_bytes()
    record(out)
for source, suffix, lib in [('native-run.rs', 'native', 'mvm'), ('native-normalize-run.rs', 'normalize-native', 'normalize')]:
    call(['rustc', '--edition', '2021', '-O', '-C', 'panic=abort', HERE/source, '--extern',
        lib+'=target/release/lib'+lib+'.rlib', '-L', 'dependency=target/release/deps', '-o',
        ROOT/('target/recovery-b-keccak-'+suffix)])
    record(HERE/source)
    record(ROOT/('target/recovery-b-keccak-'+suffix))
save()
print('RECOVERY_B_BUILD_PASS', json.dumps(arms))
