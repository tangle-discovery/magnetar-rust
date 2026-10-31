#!/usr/bin/env python3
"""Execute source-extracted tensor terminal parity and native dimension accounting."""
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('receipts', HERE / 'native-receipts.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


def main():
    out = HERE / 'source-audit'
    out.mkdir(exist_ok=False)
    exp = d.Experiment(out, 'source-audit')
    exp.binaries()
    exp.command('source-freeze', ['git', 'diff', '--exit-code', '464ca04', '--', 'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', '.cargo', 'magnetar.json'])
    source = (d.ROOT / 'crates/mpcs/src/evalarg.rs').read_text()
    start = source.index('fn lag_level_sum_tensor(')
    opening = source.index('{', start)
    depth = 1
    end = opening+1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    function = source[start:end]
    for marker in ['for &x in &lvl.xs', 'for i in 0..k',
                   'term = term.mul(one.add(c[i]).add(t.mul(c[i])))',
                   'u = u.square().add(sks[i].mul(u))',
                   'acc = acc.add(apow.mul(term))', 'apow = apow.mul(lvl.alpha)']:
        assert marker in function
    prelude = '''use mfield::K;
use mfield::tower256::F256;
struct LagLevel { k: usize, xs: Vec<K>, alpha: F256, weight: F256 }
mod rs {
    pub fn sks_consts() -> &'static [mfield::K] {
        static V: std::sync::OnceLock<Vec<mfield::K>> = std::sync::OnceLock::new();
        V.get_or_init(|| (0..36).map(|i| mpcs::tower::g_eval(i, mpcs::tower::tau(i))).collect())
    }
}
'''
    test_main = '''
fn main() {
    let mut cells = 0;
    for k in 0..=12 {
        let c: Vec<_> = (0..k).map(|i| F256 {lo: K(0xabcdef01234567 + i as u128), hi: K(0x987654321 + i as u128)}).collect();
        let mut xs = vec![K::ZERO, K::ONE, K(0x123456789abcdef0)];
        for i in 0..k { xs.push(mpcs::tower::tau(i as u32)); }
        let lvl = LagLevel {k, xs, alpha: F256 {lo: K(99), hi: K(13)}, weight: F256 {lo: K(15), hi: K(7)}};
        let weights = mpoly::eq_table256(&c);
        let mut expected = F256::ZERO;
        let mut apow = lvl.weight;
        for &x in &lvl.xs {
            let row = mpcs::rs::tensor_row(x, k as u32);
            let mut term = F256::ZERO;
            for (&a, &b) in weights.iter().zip(row.iter()) { term = term.add(a.mul(F256::from_k(b))); }
            expected = expected.add(apow.mul(term));
            apow = apow.mul(lvl.alpha);
        }
        assert_eq!(lag_level_sum_tensor(&lvl, &c), expected, "k={k}");
        if k > 0 {
            let mut changed = c.clone();
            changed[k-1] = changed[k-1].add(F256::ONE);
            assert_ne!(lag_level_sum_tensor(&lvl, &changed), expected, "omitted coordinate canary k={k}");
        }
        println!("tensor k={k} query_points={} materialized_entries={} parity=PASS", lvl.xs.len(), 1usize<<k);
        cells += 1;
    }
    println!("SOURCE_EXTRACTED_TENSOR_PARITY_PASS cells={cells} changed_coordinate_rejects=12");
}
'''
    generated = out / 'tensor-extracted.rs'
    generated.write_text(prelude+function+'\n'+test_main)
    exp.data['extracted_function_sha256'] = hashlib.sha256(function.encode()).hexdigest()
    exp.data['extracted_function_location'] = 'crates/mpcs/src/evalarg.rs:lag_level_sum_tensor'
    base = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort', '-L', 'dependency='+str(d.ROOT/'target/release/deps')]
    deps = []
    for name in ['mpcs', 'mpoly', 'mfield', 'mvm', 'mprove']:
        deps += ['--extern', name+'='+str(d.ROOT/'target/release'/('lib'+name+'.rlib'))]
    exp.command('tensor-compile', base+deps+[generated, '-o', out/'tensor-extracted'])
    exp.command('tensor-parity', [out/'tensor-extracted'])
    exp.command('dimensions-compile', base+deps+[HERE/'dimensions.rs', '-o', out/'dimensions'])
    exp.data['dimensions'] = []
    for k in [12, 14, 20]:
        elf = d.ROOT / f'guests/scale/bin/fibonacci-scale.e{k}.elf'
        exp.data['hashes'][str(elf.relative_to(d.ROOT))] = d.sha(elf)
        row = exp.command(f'e{k}-dimensions', [out/'dimensions', elf, str(1<<k), d.SEED])
        dims = json.loads((out/row['log']).read_text())
        dims['k'] = k
        dims['scope'] = 'native execution and deterministic geometry only; no completed proof inferred'
        counts = []
        for mu, nu in dims['dims']:
            s = min(dims['queries'], 1<<(mu+dims['log_inv_rate']))
            counts.append({'mu':mu,'nu':nu,'queries':s,'factor_iterations':s*mu,
                           'f256_mul_calls':s*(2*mu+2),'f256_add_calls':s*(2*mu+1),
                           'k_square_calls':s*mu,'k_mul_calls':s*mu,'k_add_calls':s*mu,
                           'terminal_inverse_calls':0,'materialized_row_entries_in_verifier_terminal':0})
        dims['tensor_terminal_source_counts'] = counts
        exp.data['dimensions'].append(dims)
        exp.save()
    exp.data['count_scope'] = 'Exact method call counts for lag_level_sum_tensor only, after sks constant initialization; excludes field-internal operations, other verifier stages, row absorption, Merkle hashing, and retained Lagrange ROM/RAM0 openings. Not a runtime estimate.'
    exp.data['verdict'] = 'SOURCE_TENSOR_AND_DIMENSIONS_PASS'
    exp.finish()


if __name__ == '__main__':
    main()
