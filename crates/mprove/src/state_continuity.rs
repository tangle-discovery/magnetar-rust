//! Adjacent-cycle state continuity over the shared F256 field.
//!
//! For fixed bit-valued StateIn/StateOut tables authenticated by the caller's
//! *earlier* commitment, test I_u(r) = eq(r,0)*Init_u +
//! sum_{i<T-1} eq(r,i+1)*O_u(i). A degree-2 sum-check authenticates the
//! shifted output sum. The public successor kernel is evaluated in O(log T).
//! Every message is absorbed before its challenge.
//!
//! The returned two component claims MUST be discharged by the common PCS
//! (or the corresponding sound virtual consumer). This module alone is not a
//! complete execution proof. Its conditional algebraic error is at most
//! (3*log_T + ceil(log2(width)))/2^256, before PCS/batching/FS losses.
use marith::layout::SegId;
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use msumcheck::{SumcheckBuilder, SumcheckVerifier};

pub type ComponentClaim = (u32, Vec<F256>, F256);

#[derive(Clone, Debug)]
pub struct StateContinuityProof {
    pub input_value: F256,
    pub rounds: Vec<[F256; 3]>,
    pub output_value: F256,
}

/// sum_{i=0}^{2^n-2} eq(r,i+1)*eq(s,i), with LSB-first coordinates.
/// Partition i by the position of its first zero bit; no wraparound edge.
pub fn successor_eq_eval(r: &[F256], s: &[F256]) -> Result<F256, String> {
    if r.len() != s.len() { return Err("successor point dimensions differ".into()); }
    let n = r.len();
    let mut suffix = vec![F256::ONE; n + 1];
    for k in (0..n).rev() {
        let same = F256::ONE.add(r[k]).mul(F256::ONE.add(s[k]))
            .add(r[k].mul(s[k]));
        suffix[k] = same.mul(suffix[k + 1]);
    }
    let mut prefix = F256::ONE;
    let mut value = F256::ZERO;
    for k in 0..n {
        value = value.add(prefix.mul(r[k]).mul(F256::ONE.add(s[k])).mul(suffix[k + 1]));
        prefix = prefix.mul(F256::ONE.add(r[k])).mul(s[k]);
    }
    Ok(value)
}

fn shape(log_t: u32, width: u32, initial: u128) -> Result<(usize, usize), String> {
    if log_t >= 32 || width == 0 || width > 128 {
        return Err("state continuity shape outside supported range".into());
    }
    if width < 128 && (initial >> width) != 0 {
        return Err("initial state exceeds declared bit width".into());
    }
    Ok((1usize << log_t, width.next_power_of_two().trailing_zeros() as usize))
}

fn fold_word(mut word: u128, column_weights: &[F256]) -> F256 {
    let mut value = F256::ZERO;
    while word != 0 {
        let bit = word.trailing_zeros() as usize;
        value = value.add(column_weights[bit]);
        word &= word - 1;
    }
    value
}

fn points(ts: &mut Transcript, log_t: u32, width: u32, initial: u128)
    -> Result<(Vec<F256>, Vec<F256>, Vec<F256>), String>
{
    let (_, column_vars) = shape(log_t, width, initial)?;
    ts.absorb_bytes(dom::TWIST, b"Magnetar/StateContinuity/v1");
    ts.absorb_u32(dom::TWIST, log_t);
    ts.absorb_u32(dom::TWIST, width);
    ts.absorb_field256(dom::TWIST, F256::from_k(K(initial)));
    let column: Vec<_> = (0..column_vars).map(|_| ts.challenge_field256(dom::TWIST)).collect();
    let row: Vec<_> = (0..log_t).map(|_| ts.challenge_field256(dom::TWIST)).collect();
    let weights = mpoly::eq_table256(&column);
    Ok((column, row, weights))
}

fn round_challenge(ts: &mut Transcript, index: usize, coeff: &[F256; 3]) -> F256 {
    ts.absorb_u32(dom::TWIST, index as u32);
    ts.absorb_u32(dom::TWIST, 3);
    for &v in coeff { ts.absorb_field256(dom::TWIST, v); }
    ts.challenge_field256(dom::TWIST)
}

fn claims(column: &[F256], input_point: &[F256], output_point: &[F256],
          input_value: F256, output_value: F256) -> Vec<ComponentClaim> {
    let mut pi = input_point.to_vec(); pi.extend_from_slice(column);
    let mut po = output_point.to_vec(); po.extend_from_slice(column);
    vec![(SegId::StateIn.code(), pi, input_value),
         (SegId::StateOut.code(), po, output_value)]
}

/// Words contain the segment's exact column bits, low bit first; table
/// coordinates are cycle bits first, then the padded column coordinates.
pub fn prove(ts: &mut Transcript, width: u32, initial: u128,
             input_words: &[u128], output_words: &[u128])
    -> Result<(StateContinuityProof, Vec<ComponentClaim>), String>
{
    prove_with_reset(ts, width, initial, input_words, output_words, None)
}

/// One explicit commitment-padding boundary. All other adjacent edges,
/// including every edge inside the executed prefix, remain constrained.
pub fn prove_with_reset(ts: &mut Transcript, width: u32, initial: u128,
             input_words: &[u128], output_words: &[u128], reset: Option<(u32, u128)>)
    -> Result<(StateContinuityProof, Vec<ComponentClaim>), String>
{
    if input_words.is_empty() || !input_words.len().is_power_of_two()
        || input_words.len() != output_words.len() {
        return Err("state continuity witness dimensions differ".into());
    }
    let log_t = input_words.len().trailing_zeros();
    shape(log_t, width, initial)?;
    if width < 128 && input_words.iter().chain(output_words).any(|v| (*v >> width) != 0) {
        return Err("state word exceeds declared bit width".into());
    }
    bind_reset(ts, log_t, width, reset)?;
    let (column, row, cw) = points(ts, log_t, width, initial)?;
    let mut weights = mpoly::eq_table256(&row);
    let mut input_value = F256::ZERO;
    let mut output = Vec::with_capacity(input_words.len());
    for i in 0..input_words.len() {
        input_value = input_value.add(weights[i].mul(fold_word(input_words[i], &cw)));
        output.push(fold_word(output_words[i], &cw));
    }
    let initial_value = fold_word(initial, &cw);
    let mut expected = input_value.add(weights[0].mul(initial_value));
    if let Some((cut, word)) = reset {
        expected = expected.add(weights[cut as usize].mul(fold_word(word, &cw)));
    }
    weights.copy_within(1.., 0);
    *weights.last_mut().unwrap() = F256::ZERO;
    if let Some((cut, _)) = reset { weights[cut as usize - 1] = F256::ZERO; }
    let mut builder = SumcheckBuilder::new256(vec![vec![output, weights]]);
    if builder.total() != expected {
        return Err("state continuity witness fails the sampled relation".into());
    }
    ts.absorb_field256(dom::TWIST, input_value);
    let mut check = SumcheckVerifier::new(expected, log_t as usize);
    let mut rounds = Vec::with_capacity(log_t as usize);
    let mut output_point = Vec::with_capacity(log_t as usize);
    for index in 0..log_t as usize {
        let values = builder.round_polynomial();
        let coeff: [F256; 3] = values.try_into().map_err(|_| "state polynomial shape")?;
        check.verify_sum(&coeff, 2).map_err(|e| e.to_string())?;
        let r = round_challenge(ts, index, &coeff);
        builder.bind(r);
        check.fold(&coeff, r);
        rounds.push(coeff);
        output_point.push(r);
    }
    let terminal = builder.finish();
    let output_value = terminal[0][0];
    check.final_check(output_value.mul(kernel(&row, &output_point, reset)?))
        .map_err(|e| e.to_string())?;
    ts.absorb_field256(dom::TWIST, output_value);
    let bound = claims(&column, &row, &output_point, input_value, output_value);
    Ok((StateContinuityProof { input_value, rounds, output_value }, bound))
}

pub fn verify(ts: &mut Transcript, log_t: u32, width: u32, initial: u128,
              proof: &StateContinuityProof) -> Result<Vec<ComponentClaim>, String> {
    verify_with_reset(ts, log_t, width, initial, proof, None)
}

pub fn verify_with_reset(ts: &mut Transcript, log_t: u32, width: u32, initial: u128,
              proof: &StateContinuityProof, reset: Option<(u32, u128)>) -> Result<Vec<ComponentClaim>, String> {
    shape(log_t, width, initial)?;
    if proof.rounds.len() != log_t as usize { return Err("state continuity round count".into()); }
    bind_reset(ts, log_t, width, reset)?;
    let (column, row, cw) = points(ts, log_t, width, initial)?;
    let at_zero = row.iter().fold(F256::ONE, |v, &r| v.mul(F256::ONE.add(r)));
    let mut expected = proof.input_value.add(at_zero.mul(fold_word(initial, &cw)));
    if let Some((cut, word)) = reset {
        expected = expected.add(eq_index(&row, cut).mul(fold_word(word, &cw)));
    }
    ts.absorb_field256(dom::TWIST, proof.input_value);
    let mut check = SumcheckVerifier::new(expected, log_t as usize);
    let mut output_point = Vec::with_capacity(log_t as usize);
    for (i, coeff) in proof.rounds.iter().enumerate() {
        check.verify_sum(coeff, 2).map_err(|e| e.to_string())?;
        let r = round_challenge(ts, i, coeff);
        check.fold(coeff, r);
        output_point.push(r);
    }
    check.final_check(proof.output_value.mul(kernel(&row, &output_point, reset)?))
        .map_err(|e| e.to_string())?;
    ts.absorb_field256(dom::TWIST, proof.output_value);
    Ok(claims(&column, &row, &output_point, proof.input_value, proof.output_value))
}

fn eq_index(point: &[F256], index: u32) -> F256 {
    point.iter().enumerate().fold(F256::ONE, |v, (i, &r)|
        v.mul(if (index >> i) & 1 == 1 { r } else { F256::ONE.add(r) }))
}

fn bind_reset(ts: &mut Transcript, log_t: u32, width: u32, reset: Option<(u32, u128)>) -> Result<(), String> {
    if let Some((cut, word)) = reset {
        if cut == 0 || cut as u64 >= (1u64 << log_t) || (width < 128 && word >> width != 0) {
            return Err("padding reset outside declared trace".into());
        }
        ts.absorb_bytes(dom::TWIST, b"Magnetar/StatePaddingBoundary/v1");
        ts.absorb_u32(dom::TWIST, cut);
        ts.absorb_bytes(dom::TWIST, &word.to_le_bytes());
    }
    Ok(())
}

fn kernel(r: &[F256], s: &[F256], reset: Option<(u32, u128)>) -> Result<F256, String> {
    let mut k = successor_eq_eval(r, s)?;
    if let Some((cut, _)) = reset { k = k.add(eq_index(r, cut).mul(eq_index(s, cut-1))); }
    Ok(k)
}

impl StateContinuityProof {
    /// Exactly 64+96*log_T bytes. Geometry is supplied by the bound statement.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + 96*self.rounds.len());
        out.extend_from_slice(&self.input_value.canonical_bytes());
        for round in &self.rounds {
            for x in round { out.extend_from_slice(&x.canonical_bytes()); }
        }
        out.extend_from_slice(&self.output_value.canonical_bytes());
        out
    }
    pub fn from_bytes(bytes: &[u8], log_t: u32) -> Result<Self, String> {
        if log_t >= 32 || bytes.len() != 64 + 96*log_t as usize {
            return Err("state continuity encoding length".into());
        }
        let fields: Vec<_> = bytes.chunks_exact(32).map(|s| {
            let b: [u8;32] = s.try_into().unwrap();
            F256::from_canonical_bytes(b)
        }).collect();
        let rounds = fields[1..fields.len()-1].chunks_exact(3)
            .map(|s| [s[0],s[1],s[2]]).collect();
        Ok(Self { input_value: fields[0], rounds, output_value: *fields.last().unwrap() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rnd(s: &mut u128) -> F256 {
        *s = s.wrapping_mul(0xda942042e4dd58b5).wrapping_add(0x123456789);
        let lo = K(*s);
        *s = s.rotate_left(41).wrapping_add(0x918273645);
        F256 { lo, hi: K(*s) }
    }
    fn eq_bit_point(p: &[F256], i: usize) -> F256 {
        p.iter().enumerate().fold(F256::ONE, |a,(k,&v)|
            a.mul(if (i>>k)&1==1 {v} else {F256::ONE.add(v)}))
    }
    #[test]
    fn successor_kernel_matches_independent_cube_sum() {
        let mut s=0xabcdef12345u128;
        for n in 0..=7 {
            for _ in 0..6 {
                let r:Vec<_>=(0..n).map(|_|rnd(&mut s)).collect();
                let y:Vec<_>=(0..n).map(|_|rnd(&mut s)).collect();
                let mut want=F256::ZERO;
                for i in 0..((1usize<<n)-1) {
                    want=want.add(eq_bit_point(&r,i+1).mul(eq_bit_point(&y,i)));
                }
                assert_eq!(successor_eq_eval(&r,&y).unwrap(),want);
            }
        }
        assert!(successor_eq_eval(&[], &[F256::ZERO]).is_err());
    }
    fn authenticated(words_in:&[u128],words_out:&[u128],cs:&[ComponentClaim], n:usize)->bool {
        cs.iter().all(|(id,p,v)| {
            let cw=mpoly::eq_table256(&p[n..]);
            let src=if *id==SegId::StateIn.code(){words_in}else{words_out};
            let got=src.iter().enumerate().fold(F256::ZERO,|a,(i,&w)|
                a.add(eq_bit_point(&p[..n],i).mul(fold_word(w,&cw))));
            got==*v
        })
    }
    #[test]
    fn honest_chains_bind_both_components_and_full_field_codec() {
        let mut random=12345u128;
        for n in 0..=5 {
            let count=1usize<<n; let width=13; let initial=71;
            let mut outs=Vec::new();
            for _ in 0..count { let x=rnd(&mut random); outs.push(x.lo.0 &8191); }
            let mut ins=vec![initial];ins.extend_from_slice(&outs[..count-1]);
            let mut tp=Transcript::new("state-chain-test");
            let (pf,pc)=prove(&mut tp,width,initial,&ins,&outs).unwrap();
            let enc=pf.to_bytes();assert_eq!(enc.len(),64+96*n);
            let decoded=StateContinuityProof::from_bytes(&enc,n as u32).unwrap();
            assert!(decoded.input_value.hi!=K::ZERO || decoded.output_value.hi!=K::ZERO);
            let mut tv=Transcript::new("state-chain-test");
            let vc=verify(&mut tv,n as u32,width,initial,&decoded).unwrap();
            assert_eq!(pc,vc);assert!(authenticated(&ins,&outs,&vc,n));
            assert!(StateContinuityProof::from_bytes(&enc[..enc.len()-1],n as u32).is_err());
            let mut bad=pf.clone();bad.input_value=bad.input_value.add(F256::ONE);
            let accepted=verify(&mut Transcript::new("state-chain-test"),n as u32,width,initial,&bad)
                .map(|c|authenticated(&ins,&outs,&c,n)).unwrap_or(false);
            assert!(!accepted);
            ins[count-1]^=1;
            assert!(prove(&mut Transcript::new("state-chain-test"),width,initial,&ins,&outs).is_err());
        }
    }

    #[test]
    fn padding_reset_binds_one_boundary_and_preserves_every_other_edge() {
        let mut random = 777u128;
        for n in 2..=6 {
            let count = 1usize << n;
            let r: Vec<_> = (0..n).map(|_| rnd(&mut random)).collect();
            let s: Vec<_> = (0..n).map(|_| rnd(&mut random)).collect();
            for cut in 1..count {
                let reset = Some((cut as u32, 511));
                let mut want = F256::ZERO;
                for i in 0..count-1 {
                    if i+1 != cut { want = want.add(eq_bit_point(&r,i+1).mul(eq_bit_point(&s,i))); }
                }
                assert_eq!(kernel(&r,&s,reset).unwrap(), want);
                let mut outs: Vec<_> = (0..count).map(|i| if i < cut { (i+10) as u128 } else { 511 }).collect();
                let mut ins = vec![9]; ins.extend_from_slice(&outs[..count-1]);
                ins[cut] = 511;
                let (proof, claims) = prove_with_reset(&mut Transcript::new("padding-test"), 13, 9, &ins, &outs, reset).unwrap();
                let checked = verify_with_reset(&mut Transcript::new("padding-test"), n as u32, 13, 9, &proof, reset).unwrap();
                assert_eq!(claims, checked);
                assert!(authenticated(&ins, &outs, &checked, n));
                // The committed padding boundary is fixed, not a free gap.
                assert!(verify_with_reset(&mut Transcript::new("padding-test"), n as u32, 13, 9, &proof, Some((cut as u32,510))).is_err());
                for edge in 1..count {
                    let old = ins[edge]; ins[edge] ^= 1;
                    assert!(prove_with_reset(&mut Transcript::new("padding-test"), 13, 9, &ins, &outs, reset).is_err(), "unbound edge {edge}");
                    ins[edge] = old;
                }
                // The executed endpoint is deliberately separate from the
                // canonical padding entry. Other stages bind its retirement.
                outs[cut-1] ^= 1;
                assert!(prove_with_reset(&mut Transcript::new("padding-test"), 13, 9, &ins, &outs, reset).is_ok());
            }
        }
    }
}

