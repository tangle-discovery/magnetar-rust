#!/usr/bin/env python3
"""Recheck a self-contained Knowledge proposal, with no GitHub credentials.

Run from its Knowledge store root. This is a reproduction instrument for byte
equivalence and native CLI behavior; it does not settle composed soundness.
"""
import base64
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


PREFIX = Path('pages/magnetar-rust-sandbox/work/proof-size/mosaic')


def unfence(path):
    s = path.read_text()
    start = s.index('\n', s.index('```'))+1
    end = s.rindex('```')
    return s[start:end]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    manifest = json.loads(unfence(PREFIX/'artifacts/manifest.json.md'))
    fixture_text = unfence(PREFIX/'artifacts/fixtures.json.md')
    assert sha(fixture_text.encode()) == manifest['fixtures_json_sha256']
    inputs = json.loads(fixture_text)
    environment = os.environ.copy()
    environment['PATH'] = '/home/agent/.cargo/bin:' + environment.get('PATH', '')
    environment['RUSTC_WRAPPER'] = ''
    rustc = shutil.which('rustc', path=environment['PATH'])
    cargo = shutil.which('cargo', path=environment['PATH'])
    assert rustc and cargo, 'requires Rust1.91.1-compatible toolchain; no installation during rerun'
    with tempfile.TemporaryDirectory(prefix='.mosaic-recheck-', dir='.') as temporary:
        tmp = Path(temporary).resolve()
        for page, expected in manifest['code_pages'].items():
            code = unfence(PREFIX/page).encode()
            assert sha(code) == expected, f'code digest mismatch {page}'
            (tmp/Path(page).name.removesuffix('.md')).write_bytes(code)
        codec = tmp/'mcp-codec'
        tests = tmp/'codec-tests'
        subprocess.run([rustc, '--edition', '2021', '-O', str(tmp/'common_path.rs'), '-o', str(codec)], check=True, env=environment)
        subprocess.run([rustc, '--edition', '2021', '--test', '-O', str(tmp/'common_path.rs'), '-o', str(tests)], check=True, env=environment)
        result = subprocess.run([str(tests)], check=True, capture_output=True, text=True)
        assert '6 passed; 0 failed' in result.stdout
        spec = importlib.util.spec_from_file_location('mosaic_audit', tmp/'audit.py')
        audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(audit)
        native_source = base64.b64decode(unfence(PREFIX/'artifacts/native-build-source.tar.xz.b64.md'), validate=False)
        assert sha(native_source) == manifest['native_source_archive_sha256']
        src = tmp/'native-source'
        src.mkdir()
        with tarfile.open(fileobj=io.BytesIO(native_source), mode='r:xz') as t:
            t.extractall(src, filter='data')
        # Verify every archive source against the exact source5a0224f receipt.
        for file, expected in manifest['native_source_files'].items():
            assert sha((src/file).read_bytes()) == expected, f'native source mismatch {file}'
        environment['CARGO_TARGET_DIR'] = str(src/'target')
        with (tmp/'native-build.log').open('w') as log:
            subprocess.run([cargo, 'build', '--release', '--offline', '--locked'], cwd=src,
                           check=True, env=environment, stdout=log, stderr=log)
        verifier = src/'target/release/magnetar-verify'
        trace = tmp/'trace-count'
        subprocess.run([rustc, '--edition', '2021', '-O', '-C', 'panic=abort',
                        str(tmp/'trace-count.rs'), '-L', 'dependency='+str(src/'target/release/deps'),
                        '--extern', 'mvm='+str(src/'target/release/libmvm.rlib'), '-o', str(trace)],
                       check=True, env=environment)
        checked = 0
        for fixture in inputs['fixtures']:
            d = tmp/fixture['name']
            d.mkdir()
            data = gzip.decompress(base64.b64decode(fixture['proof_gzip_base64']))
            assert len(data) == fixture['native_bytes'] and sha(data) == fixture['proof_sha256']
            for name, content in [('proof.bin', data), ('vk.bin', bytes.fromhex(fixture['vk_hex']))]:
                (d/name).write_bytes(content)
            (d/'public.json').write_text(json.dumps(fixture['public'])+'\n')
            elf = gzip.decompress(base64.b64decode(fixture['elf_gzip_base64']))
            assert sha(elf) == fixture['elf_sha256'] and elf[:4] == b'\x7fELF'
            (d/'guest.elf').write_bytes(elf)
            (d/'seed.bin').write_bytes(bytes.fromhex(fixture['seed_hex']))
            report = audit.run(tmp/'anatomy-parser.py', codec, d/'proof.bin', d/'vk.bin', d/'public.json', d/'codec', True)
            assert report['candidate_transport_bytes'] == fixture['transport_bytes']
            assert report['candidate_sha256'] == fixture['transport_sha256']
            assert report['decoded_sha256'] == fixture['proof_sha256']
            assert report['malformed_rejected'] == 45
            assert all(b['hint'] == 0 for b in report['blocks'] if b['end'] <= fixture['mosaic_start'])
            checked += 1
            def verify(proof=d/'proof.bin', public=d/'public.json', vk=d/'vk.bin', accepted=True):
                argv = [str(verifier), '--vk', str(vk), '--cycles', str(fixture['cycles']), '--proof', str(proof), '--public', str(public)]
                r = subprocess.run(argv, capture_output=True, text=True)
                if accepted:
                    assert r.returncode == 0 and 'ACCEPT' in r.stderr, r.stderr
                else:
                    assert r.returncode > 0 and 'REJECT' in r.stderr, r.stderr
            if fixture['native_source_matches_archive']:
                observed_trace = json.loads(subprocess.check_output([str(trace), str(d/'guest.elf'), str(d/'seed.bin'), str(fixture['cycles'])], text=True))
                assert observed_trace['padded_T'] == report['padded_T']
                assert observed_trace['retired'] == report['retired']
                if 'trace' in fixture['binding']:
                    assert observed_trace == fixture['binding']['trace']
                verify()
                verify(proof=d/'codec/decoded.bin')
                bad = bytearray(data); bad[-1] ^= 1
                (d/'tampered.bin').write_bytes(bad)
                verify(proof=d/'tampered.bin', accepted=False)
                instance = fixture['public'].copy()
                out = bytearray.fromhex(instance['output']); assert out; out[0] ^= 1
                instance['output'] = out.hex()
                (d/'bad-output.json').write_text(json.dumps(instance)+'\n')
                verify(public=d/'bad-output.json', accepted=False)
                instance = fixture['public'].copy()
                inp = bytearray.fromhex(instance['input']); inp[0] ^= 1; instance['input'] = inp.hex()
                (d/'bad-input.json').write_text(json.dumps(instance)+'\n')
                verify(public=d/'bad-input.json', accepted=False)
                (d/'other-vk.bin').write_bytes(bytes.fromhex(fixture['other_vk_hex']))
                verify(vk=d/'other-vk.bin', accepted=False)
            else:
                # Historical tape shape is deliberately not called current calibration.
                verify(accepted=False)
        # Calibrate the instrument: fake exit0/verdict output cannot earn a pass.
        broken = tmp/'broken-codec'
        broken.write_text('#!/bin/sh\nprintf "MOSAIC_TRANSPORT_PASS fabricated\\n"\nexit 0\n')
        broken.chmod(0o700)
        first = tmp/inputs['fixtures'][0]['name']
        try:
            audit.run(tmp/'anatomy-parser.py', broken, first/'proof.bin', first/'vk.bin', first/'public.json', tmp/'canary')
        except (AssertionError, FileNotFoundError):
            pass
        else:
            raise AssertionError('ruler credited fake success output')
        assert checked == manifest['fixture_count']
    print(f'MOSAIC_RECHECK_PASS fixtures={checked} exact_bytes=true native_honest_and_rejections=true security=UNKNOWN')


if __name__ == '__main__':
    main()
