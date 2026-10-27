#!/usr/bin/env python3
"""Stage exact fenced Knowledge pages; publishes nothing by itself."""
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile


ARM = Path(__file__).resolve().parent
ROOT = ARM.parents[2]
STAGE = ARM/'knowledge-proposal'
PREFIX = Path('pages/magnetar-rust-sandbox/work/proof-size/mosaic')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    pages = {}
    def code(path, body, lang):
        assert body.endswith('\n')
        text = f'```{lang}\n{body}```\n'
        pages[str(PREFIX/path)] = text
        return sha(body.encode())
    code_pages = {}
    for name, lang in [('common_path.rs', 'rust'), ('audit.py', 'python'),
                       ('run_pipeline.py', 'python'), ('recheck.py', 'python')]:
        page = 'artifacts/'+name+'.md' if name == 'recheck.py' else name+'.md'
        code_pages[page] = code(page, (ARM/name).read_text(), lang)
    parser = Path('/home/agent/proof-anatomy-upstream.py').read_text()
    code_pages['artifacts/anatomy-parser.py.md'] = code('artifacts/anatomy-parser.py.md', parser, 'python')
    trace = Path('/home/agent/mosaic-trace-count.rs').read_text()
    code_pages['artifacts/trace-count.rs.md'] = code('artifacts/trace-count.rs.md', trace, 'rust')
    archive = (ARM/'artifacts/native-build-source.tar.xz').read_bytes()
    code('artifacts/native-build-source.tar.xz.b64.md', base64.encodebytes(archive).decode(), 'base64')
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:xz') as t:
        for entry in t:
            if entry.isfile():
                files[entry.name] = sha(t.extractfile(entry).read())
    fixtures = []
    selections = [
        ('historical-diet6', ROOT/'benches/scale/diet6-rebase/run/fibonacci-scale.20', ARM/'artifacts/native-diet6-codec', False),
        ('anatomy-e20', ARM/'artifacts/fresh-e20', ARM/'artifacts/recovered-e20-codec', True),
        ('own-fib12-1', ARM/'artifacts/own-fib12-1', ARM/'artifacts/own-fib12-1/codec', True),
        ('own-tape12-1', ARM/'artifacts/own-tape12-1', ARM/'artifacts/own-tape12-1/codec', True),
    ]
    if (ARM/'artifacts/own-fib20-1/codec/audit.json').exists():
        selections.append(('own-fib20-1', ARM/'artifacts/own-fib20-1', ARM/'artifacts/own-fib20-1/codec', True))
    for name, directory, analysis, current in selections:
        data = (directory/'proof.bin').read_bytes()
        report = json.loads((analysis/'audit.json').read_text())
        pub = json.loads((directory/'public.json').read_text())
        if name == 'anatomy-e20':
            other = subprocess.check_output(['git', 'show', '8068a1d09b42c7e3686789417524b59a066898ce:work/proof-size/anatomy/artifacts/fresh-e20/other-vk.bin'], cwd=ROOT)
        else:
            other = (directory/'other-vk.bin').read_bytes() if current else b''
        try:
            binding = json.loads((directory/'binding.json').read_text())
        except FileNotFoundError:
            binding = dict(reported_source='8c23ae4c71cc275f7bd0620b6081d53868bf5dd5', original_binary='UNKNOWN', original_build='UNKNOWN', exact25b_link='UNKNOWN')
        mosaic_start = next(x['end'] for x in report['blocks'] if x['start'] == 0)
        elf_name = 'fibonacci-scale.e12.elf' if name == 'own-fib12-1' else 'tapeflood-scale.e12.elf' if name == 'own-tape12-1' else 'fibonacci-scale.e20.elf'
        elf = (ROOT/'guests/scale/bin'/elf_name).read_bytes()
        fixtures.append(dict(name=name, native_bytes=len(data), proof_sha256=sha(data),
            proof_gzip_base64=base64.b64encode(gzip.compress(data, mtime=0)).decode(),
            vk_hex=(directory/'vk.bin').read_bytes().hex(), other_vk_hex=other.hex(), public=pub,
            seed_hex=(directory/'seed.bin').read_bytes().hex(),
            elf_gzip_base64=base64.b64encode(gzip.compress(elf, mtime=0)).decode(),
            elf_sha256=sha(elf), elf_name=elf_name,
            transport_bytes=report['candidate_transport_bytes'], transport_sha256=report['candidate_sha256'],
            bytes_saved=report['bytes_saved'], mosaic_start=mosaic_start,
            cycles=4096 if name in ('own-fib12-1', 'own-tape12-1') else 1048576,
            native_source_matches_archive=current, binding=binding,
            opening_census=report['openings'], blocks=report['blocks']))
    fixture_text = json.dumps(dict(fixtures=fixtures), indent=2)+'\n'
    code('artifacts/fixtures.json.md', fixture_text, 'json')
    manifest = dict(kind='transport-byte-and-native-behavior-reproduction', fixture_count=len(fixtures),
        source5a='5a0224f4b7f714699fd5c75c78426de6ec4e82cc', originala19='a19cd9f',
        native_source_archive_sha256=sha(archive), native_source_files=files,
        code_pages=code_pages, fixtures_json_sha256=sha(fixture_text.encode()),
        anatomy_upstream='8068a1d09b42c7e3686789417524b59a066898ce:scripts/proof-anatomy.py',
        composed_security='UNKNOWN; inherited gaps unchanged', full_gate='UNKNOWN',
        independent_matched_hardware_remeasurement='UNKNOWN', actual_cost='UNKNOWN',
        dispute_c309bb08b9af='OPEN', native_runtime_wire_changed=False,
        local_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        rerun_command=['python3', '-c', "from pathlib import Path; p=Path('pages/magnetar-rust-sandbox/work/proof-size/mosaic/artifacts/recheck.py.md'); s=p.read_text(); exec(compile(s[s.index('\\n',s.index('```'))+1:s.rindex('```')],str(p),'exec'))"],
        rerun_expect=f'MOSAIC_RECHECK_PASS fixtures={len(fixtures)} exact_bytes=true native_honest_and_rejections=true security=UNKNOWN')
    code('artifacts/manifest.json.md', json.dumps(manifest, indent=2)+'\n', 'json')
    for name in ['sandbox-receipt.json', 'build-binding.json']:
        code('artifacts/'+name+'.md', (ARM/'artifacts'/name).read_text(), 'json')
    for path, text in pages.items():
        dest = STAGE/path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text)
    (STAGE/'pages.json').write_text(json.dumps(pages))
    print('PACKET_STAGED',len(pages),'pages',sum(len(s.encode()) for s in pages.values()),'bytes',len(fixtures),'fixtures')


if __name__ == '__main__':
    main()
