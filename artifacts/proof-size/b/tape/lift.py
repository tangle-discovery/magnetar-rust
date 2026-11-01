"""Historical initial mechanical lift; NOT a rerun script.

Preserved to diagnose the initial E0277/E0308 compile failure. The final source
repairs constant K tables and upgrades the diagnostic reference materializer.
Use run.sh to rerun the final implementation.
"""
from pathlib import Path
p = Path('crates/msumcheck/src/compact.rs')
s = p.read_text()
s = s.replace('pt: Vec<K>,\n        pos: Vec<usize>,\n        scalar: F256,', 'pt: Vec<F256>,\n        pos: Vec<usize>,\n        scalar: F256,', 2)
s = s.replace('''    pub fn eq(pt: Vec<K>, pos: Vec<usize>) -> CFactor {
        CFactor::Eq {''', '''    pub fn eq(pt: Vec<K>, pos: Vec<usize>) -> CFactor {
        Self::eq256(pt.into_iter().map(F256::from_k).collect(), pos)
    }

    /// Equality weights over the full canonical challenge field.
    pub fn eq256(pt: Vec<F256>, pos: Vec<usize>) -> CFactor {
        CFactor::Eq {''')
s = s.replace('hi: Vec<(K, usize)>', 'hi: Vec<(F256, usize)>')
for a, b in [('F256::from_k(K(1u128).add(pt[p]))', 'F256::ONE.add(pt[p])'), ('F256::from_k(pt[p])', 'pt[p]'), ('F256::from_k(K(1u128).add(low_pt[j]))', 'F256::ONE.add(low_pt[j])'), ('F256::from_k(low_pt[j])', 'low_pt[j]'), ('F256::from_k(ptk)', 'ptk'), ('F256::from_k(K(1u128).add(ptk))', 'F256::ONE.add(ptk)'), ('F256::from_k(pt[k])', 'pt[k]'), ('F256::from_k(K(1u128).add(pt[k]))', 'F256::ONE.add(pt[k])')]:
    s = s.replace(a, b)
s = s.replace('v = v * if bit == 1 { pt[k] } else { K(1u128) + pt[k] };', 'v = v * if bit == 1 { pt[k].to_k().expect("K-only reference point") } else { K::ONE + pt[k].to_k().expect("K-only reference point") };', 1)
s = s.replace('eval_eq(pt, pos, e)', 'eval_eq(&pt.iter().map(|v| v.to_k().expect("K-only reference point")).collect::<Vec<_>>(), pos, e)')
p.write_text(s)
p = Path('crates/mprove/src/memstages.rs')
s = p.read_text().replace('use crate::wire::{put_field,', 'use crate::wire::{put_field256,')
s = s.replace('    /// Indicator that the bits in [from, to) are ALL zero.\n    DeltaZero', '    /// Equality weights over the full canonical challenge field.\n    EqAt256 { point: Vec<F256>, positions: Vec<usize> },\n    /// Indicator that the bits in [from, to) are ALL zero.\n    DeltaZero')
s = s.replace('            PubTab::DeltaZero { from, to } => {', '''            PubTab::EqAt256 { point, positions } => {
                let r: Vec<F256> = positions.iter().map(|&p| rho[p]).collect();
                mpoly::eq_points256(point, &r)
            }
            PubTab::DeltaZero { from, to } => {''', 1)
s = s.replace('PubTab::EqAt { positions, .. } => positions.clone(),', 'PubTab::EqAt { positions, .. } | PubTab::EqAt256 { positions, .. } => positions.clone(),')
s = s.replace('''                        pt[k]
                    } else {
                        mfield::K(1u128).add(pt[k])''', '''                        pt[k].to_k().expect("K-only diagnostic point")
                    } else {
                        mfield::K(1u128).add(pt[k].to_k().expect("K-only diagnostic point"))''')
s = s.replace('pub d4: K,', 'pub d4: F256,')
lo = s.index('pub fn prove_tape(')
hi = s.index('// ---- codec ----', lo)
a = s[lo:hi]
a = a.replace('fresh_point(', 'fresh_point256(').replace('fac_eq(', 'fac_eq256(').replace('mle_eval_bits(', 'mle_eval_bits256(')
a = a.replace('PubTab::EqAt {', 'PubTab::EqAt256 {').replace('Vec<Vec<K>> = match i', 'Vec<Vec<F256>> = match i')
for point in ['pt_tape', 'pt', 'p', 'full']:
    a = a.replace('embed_point(&' + point + ')', point)
for value in ['q8_mle', 'proof.d4', 'val', 'v']:
    a = a.replace('F256::from_k(' + value + ')', value)
a = a.replace('K::ZERO', 'F256::ZERO').replace('K::ONE', 'F256::ONE').replace('claim: F256::ZERO', 'claim: K::ZERO')
for length in ['tt.out_len', 'out_len']:
    a = a.replace('mpoly::eq_eval(&r5, i as u64) * K(((' + length + ' as u128 >> i) & 1))', 'mpoly::eq_eval256(&r5, i as u64) * F256::from_k(K((' + length + ' as u128 >> i) & 1))')
a = a[:a.index('pub fn q8_public_mle(')] + '''pub fn q8_public_mle(output: &[u8], log_l2: u32, pt: &[K]) -> K {
    q8_public_mle256(output, log_l2, &embed_point(pt)).to_k().expect("embedded K point")
}

pub fn q8_public_mle256(output: &[u8], log_l2: u32, pt: &[F256]) -> F256 {
    let l2 = 1usize << log_l2;
    assert!(output.len() <= l2);
    let mut bits = msumcheck::BitTab::zeroed(l2 * 8);
    for (q, ob) in output.iter().enumerate() {
        for b in 0..8 {
            if (ob >> b) & 1 == 1 { bits.set_bit(q + (b << log_l2)); }
        }
    }
    mle_eval_bits256(&bits, pt)
}

'''
a = a.replace('q8_public_mle(&tt.output', 'q8_public_mle256(&tt.output').replace('let q8_mle = q8_public_mle(output', 'let q8_mle = q8_public_mle256(output')
s = s[:lo] + a + s[hi:]
s = s.replace('put_field(&mut b, p.d4);', 'put_field256(&mut b, p.d4);').replace('let d4 = sr.field().map_err', 'let d4 = sr.field256().map_err')
pos = s.index('fn materialize(tab: &PubTab')
s = s[:pos] + s[pos:].replace('            PubTab::EqAt { point, positions } =>', '            PubTab::EqAt256 { .. } => panic!("full-field Eq uses separate differential test"),\n            PubTab::EqAt { point, positions } =>', 1)
s += '''
/// Fresh canonical extension-field point without projecting hash bytes.
pub fn fresh_point256(n: usize, ts: &mut Transcript) -> Vec<F256> {
    (0..n).map(|_| ts.challenge_field256(dom::TWIST)).collect()
}

pub fn fac_eq256(kind: FacKind, pt: Vec<F256>, pos: Vec<usize>) -> Factor {
    Factor { kind, cf: msumcheck::CFactor::eq256(pt, pos) }
}

/// Stream embedded bit witnesses with square-root-sized equality scratch.
pub fn mle_eval_bits256(table: &msumcheck::BitTab, point: &[F256]) -> F256 {
    assert_eq!(table.bits, 1usize << point.len());
    let k = point.len() / 2;
    let low = mpoly::eq_table256(&point[..k]);
    let high = mpoly::eq_table256(&point[k..]);
    let mut acc = F256::ZERO;
    for (h, &eh) in high.iter().enumerate() {
        if eh == F256::ZERO { continue; }
        let mut block = F256::ZERO;
        for (l, &el) in low.iter().enumerate() {
            if table.bit((h << k) | l) { block = block.add(el); }
        }
        acc = acc.add(eh.mul(block));
    }
    acc
}
'''
p.write_text(s)
