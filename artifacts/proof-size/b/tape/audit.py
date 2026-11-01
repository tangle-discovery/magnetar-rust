#!/usr/bin/env python3
"""Source-bound support audit, conditional algebraic budgets only."""
import ast
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[4]

def function(source, name):
    m = re.search(r'\bfn\s+' + name + r'\s*\(', source)
    assert m, name
    opening = source.index('{', m.end())
    depth, pos = 1, opening + 1
    while depth:
        depth += (source[pos] == '{') - (source[pos] == '}')
        pos += 1
    return source[opening + 1:pos - 1]

def dimension(expr, names):
    tree = ast.parse(expr.replace("st.lt", "lt").replace("st.lq", "lq"), mode='eval').body
    def visit(node):
        if isinstance(node, ast.Constant) and type(node.value) is int: return node.value
        if isinstance(node, ast.Name): return names[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add): return visit(node.left) + visit(node.right)
        raise ValueError('unknown dimension: ' + expr)
    return visit(tree)

def main():
    paths = ['crates/mprove/src/memstages.rs', 'crates/msumcheck/src/compact.rs',
             'crates/mhash/src/transcript.rs', 'crates/mfield/src/tower256.rs',
             'crates/mprove/src/wire.rs', 'crates/mprove/src/tape_f256_tests.rs',
             'crates/mprove/src/c3.rs', 'magnetar.json']
    sources = {p: (ROOT / p).read_text() for p in paths}
    tape = sources[paths[0]]
    for name in ['prove_tape', 'verify_tape', 'tape_sc_tabs']:
        body = function(tape, name)
        assert 'fresh_point256(' in body, name
        assert not re.search(r'\b(fresh_point|fac_eq|mle_eval_bits|q8_public_mle|embed_point)\(', body), name
    fresh = function(tape, 'fresh_point256')
    assert 'ts.challenge_field256(dom::TWIST)' in fresh
    assert 'F256::from_canonical_bytes(h)' in function(sources[paths[2]], 'challenge_field256')
    assert 'Self::eq256(pt.into_iter().map(F256::from_k).collect(), pos)' in sources[paths[1]]
    assert sources[paths[1]].count('pt: Vec<F256>') >= 3
    assert 'put_field256(&mut b, p.d4)' in function(tape, 'tape_stage_to_bytes')
    assert 'sr.field256()' in function(tape, 'tape_stage_from_bytes')
    # The canonical serializer declares its own width; do not infer support
    # from the type name or a manually typed security level.
    canonical = re.search(r'fn canonical_bytes\(&?self\) -> \[u8;\s*(\d+)\]', sources[paths[3]])
    assert canonical
    width = int(canonical[1]) * 8
    names = {'lt': 20, 'lq': 20, 'tape_alloc': 7}
    tabs = function(tape, 'tape_sc_tabs')
    before, rest = tabs.split('let pts:', 1)
    for name, expr in re.findall(r'let (\w+) = ([^;]+);', before):
        if name not in names: names[name] = dimension(expr, names)
    branches = re.findall(r'(\d+|_) => vec!\[(.*?)\],', rest.split('let mut tabs:')[0], re.S)
    assert [b[0] for b in branches] == [str(i) for i in range(8)] + ['_']
    rows = []
    for label, (_, body) in zip(['S1v', 'S1c', 'S1t', 'S2n', 'S3n', 'S4b', 'S4c', 'S6', 'S7'], branches):
        dims = [dimension(e, names) for e in re.findall(r'fresh_point256\(([^,]+), ts\)', body)]
        assert dims, label
        rows.append({'identity': label, 'dimensions': dims, 'degree_budget': sum(dims)})
    dims = [dimension(e, names) for e in re.findall(r'fresh_point256\(([^,]+), ts\)', function(tape, 'verify_tape'))]
    assert len(dims) == 4
    rows += [{'identity': f'D{i+1}', 'dimensions': [d], 'degree_budget': d} for i, d in enumerate(dims)]
    degree = sum(row['degree_budget'] for row in rows)
    manifest = json.loads(sources['magnetar.json'])
    assert manifest['security_bits'] == 0 and manifest['security_bits_target'] == 120
    result = {'status': 'SOURCE_SUPPORT_PASS', 'established_bits': manifest['security_bits'],
              'target_bits': manifest['security_bits_target'], 'source_sha256': {p: hashlib.sha256(s.encode()).hexdigest() for p, s in sources.items()},
              'fresh_weight_and_direct_point_field': 'canonical F256, no K projection',
              'canonical_field_width_bits': width, 'rows': rows, 'degree_union': degree,
              'conditional_weight_and_direct_error': {'numerator': degree, 'denominator': str(1 << width)},
              'scope': 'Conditional multilinear weighting/direct-check budget only. Does not certify relations, PCS composition, extraction or Fiat-Shamir losses. Root integration domain patch pending.',
              'witness_tables': 'F128/bit-valued source tables embed homomorphically into F256; commitments and packing are unchanged.'}
    print(json.dumps(result, indent=2))

if __name__ == '__main__': main()
