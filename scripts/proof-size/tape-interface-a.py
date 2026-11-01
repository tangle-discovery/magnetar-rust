#!/usr/bin/env python3
"""Inventory the active tape lift dependencies; this is not a security gate."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
BASE = '07ebbc0c94480111f20731ffa7e6434ba0b340ff'
MEM = 'crates/mprove/src/memstages.rs'


def body(source, name):
    match = re.search(r'(?m)^(?:pub(?:\(crate\))? )?fn ' + re.escape(name) + r'\b', source)
    if match is None:
        raise ValueError('missing function: ' + name)
    start = source.index('{', match.start())
    # Rust token subset present in these functions: comments and string
    # literals must not contribute their printed braces to the balance.
    token = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|[{}]', re.S)
    depth = 0
    for tok in token.finditer(source, start):
        if tok.group() == '{':
            depth += 1
        elif tok.group() == '}':
            depth -= 1
            if depth == 0:
                return source[match.start():tok.end()]
    raise ValueError('unclosed function: ' + name)


def dimension(expression, names):
    expression = expression.replace('st.lt', 'lt').replace('st.lq', 'lq')
    def evaluate(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.Name) and node.id in names:
            return names[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return evaluate(node.left) + evaluate(node.right)
        raise ValueError('unrecognized dimension: ' + expression)
    return evaluate(ast.parse(expression.strip(), mode='eval').body)


def inventory(lt, lq, alloc):
    text = (ROOT / MEM).read_text()
    compact = (ROOT / 'crates/msumcheck/src/compact.rs').read_text()
    pcs = (ROOT / 'crates/mprove/src/pcs.rs').read_text()
    prover = body(text, 'prove_tape')
    # Read each cube assignment and fresh-point call in source order.
    names = dict(lt=lt, lq=lq, tape_alloc_vars=alloc)
    calls = []
    scan = re.compile(r'let cube = ([^;]+);|fresh_point\(([^,]+), ts\)')
    for match in scan.finditer(prover):
        if match.group(1):
            names['cube'] = dimension(match.group(1), names)
        else:
            calls.append(dict(expression=match.group(2), dimensions=dimension(match.group(2), names),
                              source_line=text[:text.index(prover) + match.start()].count('\n') + 1))
    rows = []
    offset = 0
    for name, count in [('S1v', 1), ('S1c', 1), ('S1t', 1), ('S2n', 1), ('S3n', 3),
                        ('S4b', 1), ('S4c', 1), ('S6', 1), ('S7', 1),
                        ('D1', 1), ('D2', 1), ('D3', 1), ('D4', 1)]:
        subset = calls[offset:offset+count]
        if len(subset) != count:
            raise ValueError('missing event: ' + name)
        rows.append(dict(event=name, calls=subset, degree_charge=sum(x['dimensions'] for x in subset)))
        offset += count
    if offset != len(calls):
        raise ValueError('unaccounted fresh-point calls')
    # Fail closed if this baseline inventory no longer describes an API.
    markers = [(text, 'pub fn fresh_point(n: usize, ts: &mut Transcript) -> Vec<K>'),
               (text, 'ts.challenge_field(dom::TWIST)'), (text, 'pub d4: K'),
               (text, 'point: Vec<K>'), (compact, 'pt: Vec<K>'),
               (compact, 'hi: Vec<(K, usize)>'), (text, 'put_field(&mut b, p.d4)'),
               (text, 'let d4 = sr.field()'), (pcs, 'stage_claims: &[(u32, Vec<F256>, F256)]')]
    for source, marker in markers:
        if marker not in source:
            raise ValueError('API changed; re-audit before describing support: ' + marker)
    original = subprocess.check_output(['git', 'show', BASE + ':' + MEM], cwd=ROOT, text=True)
    active = ['fresh_point', 'prove_tape', 'tape_sc_tabs', 'verify_tape', 'q8_public_mle',
              'tape_stage_to_bytes', 'tape_stage_from_bytes']
    unchanged = {name: body(original, name) == body(text, name) for name in active}
    paths = [MEM, 'crates/msumcheck/src/compact.rs', 'crates/mpoly/src/lib.rs',
             'crates/mprove/src/pcs.rs', 'crates/mhash/src/transcript.rs']
    return dict(kind='evidence', source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                protocol_baseline=BASE, source_sha256={p: hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in paths},
                geometry=dict(log_t=lt, log_output_bytes=lq, tape_alloc=alloc), events=rows,
                weighting_degree_union=sum(row['degree_charge'] for row in rows),
                sampling_support_bits=128, sumcheck_arithmetic_bits=256,
                conditional_weighting_error=dict(numerator=str(sum(row['degree_charge'] for row in rows)), denominator=str(1 << 128)),
                active_bodies_unchanged_from_baseline=unchanged,
                interfaces=dict(sampler='Vec<K>', compact_equality='CFactor::Eq.pt Vec<K>; EF::Eq.pt Vec<K>; EqLut.hi K',
                                verifier_equality='PubTab::EqAt.point Vec<K>',
                                public_output='q8_public_mle point K; value K',
                                d4='K value; 16-byte put_field/sr.field codec',
                                terminal_pcs='Vec<F256> points and F256 values already accepted',
                                new_helper='mle_eval_bits256 packed Boolean table, canonical mpoly::eq_table256; inactive prerequisite'),
                active_tape_repair='OPEN', whole_system_bits='UNKNOWN', manifest_bits=0,
                interpretation='Conditional fresh-weight/D1-D4 charge only. No attack claim, no whole-system certificate, no size gain.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    result = inventory(20, 20, 7)
    assert result['weighting_degree_union'] == 309
    assert all(result['active_bodies_unchanged_from_baseline'].values())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + '\n')
    print('ACTIVE_TAPE_FULL_FIELD_OPEN weighting=309/2^128; active bodies unchanged; new evaluator inactive')


if __name__ == '__main__':
    main()
