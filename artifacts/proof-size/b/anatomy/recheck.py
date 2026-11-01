#!/usr/bin/env python3
"""Recheck frozen byte ledgers and calibrations locally or from Knowledge pages."""
import argparse
import base64
import gzip
import hashlib
import importlib.util
import json
import pathlib
import re
import tempfile

PREFIX = pathlib.Path('pages/magnetar-rust-sandbox/artifacts/proof-size/b/anatomy')


def unfence(path):
    text = path.read_text()
    match = re.search(r'```[^\n]*\n(.*?)\n```',text,re.S)
    if not match:
        raise ValueError('missing fenced payload '+str(path))
    return match.group(1)


def materialize(store, dest):
    index = json.loads(unfence(store/PREFIX/'knowledge-index.json.md'))
    for entry in index:
        data = (store/entry['page']).read_bytes() if entry['encoding']=='markdown' else unfence(store/entry['page']).encode()
        if entry['encoding']=='gzip+base64':
            data = gzip.decompress(base64.b64decode(data))
        # Text code fences use a separating newline, which is not file content.
        if hashlib.sha256(data).hexdigest()!=entry['sha256']:
            raise ValueError('hash mismatch '+entry['page'])
        path = dest/entry['relative_path']
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)


def check(base):
    spec=importlib.util.spec_from_file_location('ledger',base/'ledger.py')
    ledger=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ledger)
    for label,folder,legacy,total,mosaic in [
            ('inherited25b','inherited25b',True,956804,595112),
            ('old07','inherited07',False,905316,566152),
            ('current_e12','current-e12',False,537860,287016)]:
        p=base/folder
        result=ledger.inspect(p/'proof.bin',p/'vk.bin',legacy)
        assert (result['total_bytes'],result['Mosaic_bytes'])==(total,mosaic),label
        verdict=ledger.controls(p/'proof.bin',p/'vk.bin',legacy,result)
        assert len(verdict['negative_controls'])==8
        saved=base/({'inherited25b':'ledger25b','old07':'ledger07','current_e12':'current-e12'}[label])/'ledger.json'
        old=json.loads(saved.read_text())
        for key in ['proof_sha256','sections','leaf_ledger','all_codec_bytes','span_count']:
            assert result[key]==old[key],(label,key)
    native=json.loads((base/'native-receipt.json').read_text())
    assert native['small_native_rejections']==34
    assert native['security_established_bits']==0
    assert json.loads((base/'small-before-after.json').read_text())['identical_bytes']
    print('ANATOMY_B_RECHECK_PASS inherited25b=956804 old07=905316 current_e12=537860 current_e20=UNKNOWN')


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--store',type=pathlib.Path)
    a=ap.parse_args()
    if a.store:
        with tempfile.TemporaryDirectory() as tmp:
            dest=pathlib.Path(tmp)
            materialize(a.store,dest)
            check(dest)
    else:
        check(pathlib.Path(__file__).resolve().parent)


if __name__=='__main__':
    main()
