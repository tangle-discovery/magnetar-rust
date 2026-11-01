#!/usr/bin/env python3
"""Compare the delivered parser with independently implemented Python JSON."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import subprocess


def unique(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError('duplicate')
        d[k] = v
    return d


def expected(s):
    try:
        d = json.loads(s, object_pairs_hook=unique,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        assert isinstance(d, dict)
        assert all(isinstance(d[k], str) for k in ['program', 'input', 'output'])
        return {k: d[k] for k in ['program', 'input', 'output']}
    except (ValueError, AssertionError, KeyError, TypeError):
        return None


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    root = Path(__file__).resolve().parents[3]
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    exe = out / 'check-json'
    cmd = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort', '-L', 'dependency=' + str(root / 'target/release/deps'),
           '--extern', 'mprove=' + str(root / 'target/release/libmprove.rlib'), str(Path(__file__).with_suffix('.rs')), '-o', str(exe)]
    subprocess.run(cmd, check=True)
    rng = random.Random(0xB1D1A)
    basic = dict(program='ab' * 32, input='00' * 32, output='12345678')
    cases = []
    atoms = [None, False, True, -1, 0, 1, 1e-20, 1e21, '☃', '😀', '\\"\t\n\b\f\r/']
    for _ in range(1000):
        d = dict(basic)
        d['metadata'] = {str(rng.randrange(100)): [rng.choice(atoms) for _ in range(rng.randrange(9))]}
        items = list(d.items())
        rng.shuffle(items)
        cases.append(json.dumps(dict(items), ensure_ascii=bool(rng.randrange(2)),
                                separators=rng.choice([(',', ':'), (', ', ': '), (',\t', ' :\t')])))
    normal = json.dumps(basic)
    for bad in ['', 'x', 'null', '[]', normal + 'x', normal + normal, normal[:-1] + ',}',
                normal[1:-1], normal.replace(': ', ' '), normal.replace(',', ',,'),
                normal.replace('"input":', '"input"'),
                normal[:-1] + ',"input":"ff"}', normal[:-1] + ',"\\u0069nput":"ff"}']:
        cases.append(bad)
    for token in ['NaN', 'Infinity', '+1', '.1', '1.', '01', '-01', '1e', '1e+', '--1',
                  'tru', 'truex', 'nul', '[1,]', '[,1]', '{"x":1,}', '{"x":1,"x":2}',
                  '"\\x00"', '"\\u12"', '"\\q"', '"\t"']:
        cases.append(normal[:-1] + ',"metadata":' + token + '}')
    cases += [normal.replace('"input"', '"\\u0069nput"'), normal[:-1] + ',"metadata":-0.0e+12}',
              normal[:-1] + ',"metadata":"\\uD83D\\uDE00"}']
    (out / 'cases.json').write_text(json.dumps(cases, ensure_ascii=True, indent=2) + '\n')
    # One JSON object per line; inputs encode actual line breaks only inside
    # intentionally invalid strings, tested separately from this line protocol.
    cases = [s for s in cases if '\n' not in s and '\r' not in s]
    proc = subprocess.run([str(exe)], input='\n'.join(cases) + '\n', capture_output=True, text=True, check=True)
    lines = proc.stdout.splitlines()
    assert len(lines) == len(cases), (len(lines), len(cases))
    rows = []
    for s, line in zip(cases, lines):
        want = expected(s)
        got = None if line == 'REJECT' else json.loads(line)
        rows.append(dict(case=s, expected=want, actual=got, matched=want == got))
    receipt = dict(cases=len(rows), mismatches=sum(not r['matched'] for r in rows), rows=rows,
                   compile_argv=cmd, run_argv=[str(exe)], seed=0xB1D1A,
                   source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
                   parser_sha256=hashlib.sha256((root / 'crates/mprove/src/public_json.rs').read_bytes()).hexdigest(),
                   executable_sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
    (out / 'receipt.json').write_text(json.dumps(receipt, ensure_ascii=True, indent=2) + '\n')
    assert receipt['mismatches'] == 0, [r for r in rows if not r['matched']][:3]
    print(f"INDEPENDENT_JSON_GRAMMAR_PASS cases={len(rows)} mismatches=0")


if __name__ == '__main__':
    main()
