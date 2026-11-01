#!/usr/bin/env python3
"""Extend the immutable retained full-proof decoder with compact Tape input.

The original decoder and support modules come from a pinned Git object. No
prover is started. A continued worker need not duplicate the retained sources.
"""
import argparse
import collections
import json
from pathlib import Path
import subprocess
import sys
import types

REPO = Path(__file__).resolve().parents[1]
SUPPORT_REF = '4d866292fad1886f7dcf5bcbf526026cb3f28d65'

def _frozen(path):
    return subprocess.check_output(['git', '-C', str(REPO), 'show', SUPPORT_REF+':'+path])

for _name in ('account', 'model', 'analyze'):
    _path = 'artifacts/proof-size-d/tape-bytes/'+_name+'.py'
    _module = types.ModuleType(_name)
    _module.__file__ = str(REPO/_path)
    sys.modules[_name] = _module
    exec(compile(_frozen(_path),_module.__file__,'exec'),_module.__dict__)

# Preserve the source-bound decoder, geometry, owner receipts, controls and CLI.
_legacy = {'__name__':'frozen_tape_decoder','__file__':str(Path(__file__).resolve())}
exec(compile(_frozen('benches/tape-publicio-bytes.py'),__file__,'exec'),_legacy)
for _key, _value in _legacy.items():
    if not _key.startswith('__'):
        globals()[_key] = _value
_legacy_main = _legacy['main']

def decode_tape_slice(data, log_t, log_output):
    """Exact raw SECTION only; never implies a full proof or verification."""
    expected = model.tape_shape(log_t, log_output)
    require(len(data) == expected['total_bytes'], 'Tape standalone byte count differs')
    counts = tape_counts(data)
    require(len(counts) == len(expected['sumchecks']), 'Tape standalone sumcheck count')
    for actual, want in zip(counts, expected['sumchecks']):
        require(all(actual[k] == want[k] for k in actual), 'Tape standalone source shape differs')
    leaves = []
    reader = account.Reader(data, leaves, 'tape_slice')
    account.sc_list(reader, tape=True)
    reader.done()
    cursor = 0
    codec = collections.Counter()
    for leaf in leaves:
        require(leaf['offset'] == cursor, 'Tape standalone gap/overlap')
        cursor += leaf['bytes']; codec[leaf['kind']] += leaf['bytes']
    require(cursor == len(data) == sum(codec.values()), 'Tape standalone byte conservation')
    return dict(classification='MEASURED actual raw Tape SECTION; no full-proof/security claim',
                bytes=len(data), sha256=sha(data), log_t=log_t, log_output=log_output,
                codec_bytes=dict(codec), source_shape=expected, conservation=True,
                framing='contextual Tape section; no standalone magic/version', leaves=leaves)


def main():
    if '--tape-slice' not in sys.argv:
        return _legacy_main()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--tape-slice',type=Path,required=True)
    ap.add_argument('--tape-log-t',type=int,default=16)
    ap.add_argument('--output-bytes',type=int,default=8)
    ap.add_argument('--out',type=Path,required=True)
    a=ap.parse_args()
    require(1 <= a.tape_log_t <= 24 and 0 <= a.output_bytes <= 1 << 20,'unsupported Tape geometry')
    result=decode_tape_slice(a.tape_slice.read_bytes(),a.tape_log_t,model.ceil_log(a.output_bytes))
    result.pop('leaves')
    result['source_binding']=bind_source(REPO,SOURCE)
    result['producer_binding']='UNKNOWN until matched to frozen parent full proof digest'
    a.out.write_text(json.dumps(result,separators=(',',':'),sort_keys=True)+'\n')
    print('TAPE_SECTION_BYTES_PASS bytes='+str(result['bytes'])+' fullproof=UNKNOWN security=0/120')

if __name__=='__main__':
    main()
