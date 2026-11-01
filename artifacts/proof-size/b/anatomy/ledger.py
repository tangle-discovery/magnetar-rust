#!/usr/bin/env python3
"""Independent span conservation around the inherited source-aware decoder.

Uses no cryptographic acceptance shortcut. All ranges are half-open. The codec
decoder is copied byte-for-byte from cdf39b7; wire widths do not assert fields.
"""
import argparse
import collections
import copy
import hashlib
import importlib.util
import json
import pathlib
import struct
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('inherited_anatomy', HERE/'anatomy-a.py')
codec = importlib.util.module_from_spec(spec)
spec.loader.exec_module(codec)
InheritedCursor = codec.Cursor


class Cursor(InheritedCursor):
    def __init__(self, data, label):
        super().__init__(data, label)
        self.leaves = []
        self.path = []

    def take(self, n, kind, count=1):
        start = self.p
        result = super().take(n, kind, count)
        if n:
            self.leaves.append(dict(start=start, end=self.p, bytes=n,
                                    codec=kind, count=count,
                                    path='/'.join(self.path)))
        return result

    def block(self, name, fn):
        self.path.append(name)
        try:
            super().block(name, fn)
        finally:
            self.path.pop()

    def done(self):
        result = super().done()
        result['leaves'] = self.leaves
        return result


codec.Cursor = Cursor


def conserve(spans, length):
    p = 0
    counts = collections.Counter()
    for row in spans:
        if (type(row['start']) is not int or type(row['end']) is not int
                or row['start'] != p or row['end'] <= p
                or row['end'] > length or row['bytes'] != row['end']-p):
            raise ValueError(f'gap/overlap/invalid span at {p}: {row}')
        p = row['end']
        counts[row['codec']] += row['bytes']
    if p != length:
        raise ValueError(f'truncated ledger {p} != {length}')
    return dict(counts)


def inspect(proof, vk, legacy=False):
    result = codec.inspect(proof, vk, legacy)
    spans = [dict(start=0, end=16, bytes=16, codec='frame_header',
                  stage='frame', path='', count=1)]
    for row in result['sections']:
        base = row['offset']
        spans.append(dict(start=base-4, end=base, bytes=4,
                          codec='frame_length', stage='frame',
                          path=row['name'], count=1))
        for leaf in row.pop('leaves'):
            spans.append({**leaf, 'start':base+leaf['start'],
                          'end':base+leaf['end'], 'stage':row['name']})
    result['leaf_ledger'] = spans
    result['all_codec_bytes'] = conserve(spans, result['total_bytes'])
    result['span_count'] = len(spans)
    # Independently re-sum every section and its codec categories from leaves.
    for row in result['sections']:
        totals = collections.Counter()
        for leaf in spans:
            if leaf['stage'] == row['name']:
                totals[leaf['codec']+'_bytes'] += leaf['bytes']
                totals[leaf['codec']+'_count'] += leaf['count']
        assert dict(totals) == {k:v for k,v in row['codec_counts'].items() if v}, row['name']
        assert sum(v for k,v in totals.items() if k.endswith('_bytes')) == row['bytes']
    result['scope'] = ('Exact serialized-byte diagnostic; F256 means a 32-byte wire slot, '
                       'not a claim about challenge support or security. No soundness certificate.')
    result['tool_sha256'] = {p.name:codec.sha(p) for p in [HERE/'ledger.py', HERE/'anatomy-a.py']}
    return result


def controls(proof, vk, legacy, honest):
    rows = []
    def reject(label, fn):
        try:
            fn()
        except (AssertionError, ValueError, struct.error, IndexError) as e:
            rows.append(dict(name=label, rejected=True, error=f'{type(e).__name__}: {e}'))
        else:
            raise AssertionError('calibration accepted '+label)
    data = pathlib.Path(proof).read_bytes()
    with tempfile.TemporaryDirectory() as dst:
        p = pathlib.Path(dst)/'control.bin'
        variants = [('truncated',data[:-1]),('trailing',data+b'\0')]
        malformed = bytearray(data)
        struct.pack_into('<I',malformed,16,0xffffffff)
        variants.append(('malformed-section-length',malformed))
        for label,b in variants:
            p.write_bytes(b)
            reject(label,lambda:inspect(p,vk,legacy))
    leaves = honest['leaf_ledger']
    reject('missing-leaf',lambda:conserve(leaves[:-1],len(data)))
    reject('double-counted-leaf',lambda:conserve(leaves[:2]+[leaves[1]]+leaves[2:],len(data)))
    overlap = copy.deepcopy(leaves)
    overlap[1]['start'] -= 1
    overlap[1]['bytes'] += 1
    reject('overlap',lambda:conserve(overlap,len(data)))
    gap = copy.deepcopy(leaves)
    gap[1]['start'] += 1
    gap[1]['bytes'] -= 1
    reject('gap',lambda:conserve(gap,len(data)))
    missing = copy.deepcopy(leaves)
    missing[1]['bytes'] = None
    reject('blank-byte-count',lambda:conserve(missing,len(data)))
    return {'known_good':True, 'negative_controls':rows, 'verdict':'CALIBRATION_PASS'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--proof',type=pathlib.Path,required=True)
    ap.add_argument('--vk',type=pathlib.Path,required=True)
    ap.add_argument('--out',type=pathlib.Path,required=True)
    ap.add_argument('--legacy',action='store_true')
    a = ap.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    result = inspect(a.proof,a.vk,a.legacy)
    calibration = controls(a.proof,a.vk,a.legacy,result)
    (a.out/'ledger.json').write_text(json.dumps(result,indent=2)+'\n')
    (a.out/'calibration.json').write_text(json.dumps(calibration,indent=2)+'\n')
    print(f"LEDGER_PASS total={result['total_bytes']} Mosaic={result['Mosaic_bytes']} spans={result['span_count']} negatives={len(calibration['negative_controls'])}")


if __name__ == '__main__':
    main()
