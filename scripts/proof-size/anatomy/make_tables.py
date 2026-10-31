#!/usr/bin/env python3
"""Generate disjoint stage/codec-family and exhaustive leaf byte tables."""
import argparse
from collections import Counter
import csv
import io
from pathlib import Path

from wire_anatomy import parse, require


def family(span):
    name = span['component']
    stage, _, tail = name.partition('/')
    if not tail:
        return 'framing'
    if stage != 'Mosaic':
        return stage + '/' + tail.split('[')[0].split('.')[0]
    prefix = 'Mosaic/G'
    if tail.startswith(('ROM/', 'RAM0/')):
        part, tail = tail.split('/', 1)
        prefix = 'Mosaic/' + part
    if tail.endswith('.length'):
        return prefix + '/framing'
    return prefix + '/' + tail


def aggregate(report):
    out = Counter()
    for span in report['spans']:
        out[family(span)] += span['bytes']
    require(sum(out.values()) == report['total'], 'codec family partition')
    return out


def tables(before, after):
    out = []
    source = before['proof_sha256'][:12] + ' / ' + after['proof_sha256'][:12]
    for title, left, right in [('Stage partition', before['stages'], after['stages']),
                               ('Codec family partition', aggregate(before), aggregate(after)),
                               ('Wire type partition', before['codecs'], after['codecs'])]:
        out += [title, '', '| component | bytes_before | bytes_after | source | security_effect |',
                '|---|---:|---:|---|---|']
        for name in sorted(left.keys() | right.keys()):
            out.append(f'| {name} | {left.get(name, 0)} | {right.get(name, 0)} | {source} | none; audit only |')
        out += [f'| total | {before["total"]} | {after["total"]} | {source} | no code/parameter change |', '']
    return '\n'.join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--before', type=Path, required=True)
    ap.add_argument('--before-vk', type=Path, required=True)
    ap.add_argument('--after', type=Path, required=True)
    ap.add_argument('--after-vk', type=Path, required=True)
    ap.add_argument('--output-prefix', type=Path, required=True)
    a = ap.parse_args()
    before = parse(a.before.read_bytes(), a.before_vk.read_bytes())
    after = parse(a.after.read_bytes(), a.after_vk.read_bytes())
    a.output_prefix.with_suffix('.md').write_text(tables(before, after) + '\n')
    leaves = io.StringIO()
    w = csv.writer(leaves)
    w.writerow(['sample', 'component', 'offset', 'bytes_before', 'bytes_after', 'source', 'security_effect'])
    # Different protocols may have different leaves. Keep partitions separate
    # and use UNKNOWN for the unpaired side, never invent a correspondence.
    for label, r in [('before', before), ('after', after)]:
        for s in r['spans']:
            w.writerow([label, s['component'], s['offset'],
                        s['bytes'] if label == 'before' else 'UNKNOWN',
                        s['bytes'] if label == 'after' else 'UNKNOWN',
                        r['proof_sha256'], 'none; audit only'])
        w.writerow([label, 'total', 0, r['total'] if label == 'before' else 'UNKNOWN',
                    r['total'] if label == 'after' else 'UNKNOWN', r['proof_sha256'], 'none'])
    a.output_prefix.with_suffix('.csv').write_text(leaves.getvalue())
    print('EXACT TABLE PASS')


if __name__ == '__main__':
    main()
