#!/usr/bin/env python3
"""Recheck archived bytes from the Knowledge-store root, without Rust.

This verifies exact raw restoration and every recorded byte span. Native
verification is a separately recorded executed check, not inferred here.
"""
import base64
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def page(path):
    text = Path(path).read_text()
    assert text.count('```') == 2, path
    return text.split('\n', 1)[1].rsplit('```', 1)[0].rstrip('\n')


class Reader:
    def __init__(self, raw): self.raw, self.i = raw, 0
    def take(self, n):
        assert type(n) is int and n >= 0 and self.i+n <= len(self.raw)
        result = self.raw[self.i:self.i+n]; self.i += n
        return result
    def u32(self): return int.from_bytes(self.take(4), 'little')
    def done(self): assert self.i == len(self.raw)


def restore(raw):
    r = Reader(raw); assert r.take(4) == b'SHS1'
    records = []
    for _ in range(2):
        nr = r.u32(); assert nr <= 72
        rounds = []
        for _ in range(nr):
            nc = r.u32(); assert 1 <= nc <= 5
            rounds.append((nc, r.take(32*nc)))
        nf = r.u32(); assert nf <= 16396
        refs = [int.from_bytes(r.take(2),'little') for _ in range(nf)]
        records.append((rounds, refs))
    nd = r.u32(); assert nd <= sum(len(refs) for _,refs in records)
    dictionary = [r.take(32) for _ in range(nd)]
    assert len(set(dictionary)) == nd
    r.done(); seen = set(); out = struct.pack('<I', 2)
    for rounds, refs in records:
        body = struct.pack('<I', len(rounds))
        for nc,coeffs in rounds: body += struct.pack('<I',nc) + coeffs
        body += struct.pack('<I',len(refs))
        for i in refs:
            assert i < nd
            if i not in seen: assert i == len(seen); seen.add(i)
            body += dictionary[i]
        out += struct.pack('<I',len(body)) + body
    assert len(seen) == nd
    return out


def audit(raw, report):
    assert len(raw) == report['proof_bytes'] and sha(raw) == report['proof_sha256']
    r = Reader(raw); assert r.take(8) == b'MAGP\x01\0\0\0'; r.take(8)
    names = ['requested_cycles','VS','registers','RAM','tape','scan','state','shift','store','Shout','Mosaic']
    assert [s['name'] for s in report['sections']] == names
    sections = []
    for s in report['sections']:
        n = r.u32(); assert n == s['bytes'] and r.i == s['offset']
        payload = r.take(n); assert sha(payload) == s['sha256']; sections.append(payload)
    r.done(); assert 60+sum(len(s) for s in sections) == len(raw)
    pos = report['sections'][-1]['offset']
    for span in report['mosaic_spans']:
        assert type(span['bytes']) is int and span['bytes'] >= 0 and span['offset'] == pos
        end = pos+span['bytes']; assert sha(raw[pos:end]) == span['sha256']; pos = end
    assert pos == len(raw)
    spans = {s['name']:s['bytes'] for s in report['mosaic_spans']}
    assert spans['terminal.w'] == 32 and spans['terminal.disclosed_bottom_oracle'] >= 32
    assert {c['name'] for c in report['codewords']} == {'G','ROM','RAM0','terminal'}
    for c in report['codewords']:
        rows = 1 << (c['mu']+3); cols = 1 << (c['nu']+int(c['level'] != 0)); queries = min(149,rows)
        assert c['encoded_codeword_bytes'] == rows*cols*16
        assert c['transmitted_rows'] == queries and c['transmitted_row_bytes'] == queries*cols*16
        assert c['transmitted_path_bytes'] == queries*(c['mu']+3)*32
    return sections


def main():
    manifest = json.loads(page(sys.argv[1]))
    compressed = bytearray()
    for chunk in manifest['chunks']:
        raw = base64.b64decode(page(chunk['path']), validate=True)
        assert sha(raw) == chunk['sha256'] and len(raw) == chunk['bytes']; compressed.extend(raw)
    assert sha(compressed) == manifest['compressed_sha256']
    raw = zlib.decompress(compressed); assert sha(raw) == manifest['payload_sha256']
    bundle = json.loads(raw); report = bundle['certificate']
    files = {name:base64.b64decode(data,validate=True) for name,data in bundle['files'].items()}
    after = files['after/proof.bin']; sections = audit(after, report['after'])
    old = list(sections); old[9] = restore(old[9])
    before = after[:16] + b''.join(struct.pack('<I',len(s))+s for s in old)
    audit(before, report['before'])
    assert all(a == b for i,(a,b) in enumerate(zip(sections,old)) if i != 9)
    for field,name in [('key','vk.bin'),('public','public.json')]:
        data = files['after/'+name]
        assert len(data) == report['after'][field+'_bytes'] and sha(data) == report['after'][field+'_sha256']
    assert sha(files['after/input.bin']) == report['input_sha256']
    assert sha(files['program.elf']) == report['program_sha256']
    outcomes = {c['name']:c['exit'] for c in report['controls']}
    assert outcomes == {'honest':0,'modified-proof':1,'modified-terminal':1,'modified-output':1,'modified-key':1,'modified-request':1}
    assert report['established_system_bits'] == 0 and report['native_inventory_delta_bytes'] == 0
    if len(sys.argv) == 4:
        receipt = json.loads(page(sys.argv[2]))
        check_log = zlib.decompress(base64.b64decode(page(sys.argv[3]), validate=True))
        assert sha(check_log) == receipt['log_sha256']
        assert receipt['status'] == 'SHOUT_OWNER_PATCH_TYPECHECK_PASS' and receipt['exit'] == 0
        assert receipt['primary_unchanged'] is True
        assert receipt['native_activation'] is False and receipt['native_cli_executed'] is False
        assert receipt['argv'][1] == 'check'
        print('SHOUT_OWNER_PATCH_TYPECHECK_RECEIPT_PASS', receipt['source'], 'PRIMARY_UNCHANGED_NO_NATIVE_ACTIVATION')
    else:
        assert len(sys.argv) == 2
    print('SHOUT_INVENTORY_ARCHIVED_BYTES_PASS',len(before),'->',len(after),'ALL_MOSAIC_SPANS_AND_CODEWORDS',
          'key_B='+str(len(files['after/vk.bin'])),'public_B='+str(len(files['after/public.json'])))


if __name__ == '__main__': main()
