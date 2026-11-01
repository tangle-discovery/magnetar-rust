//! Independent bit-table checks for uncommitted state consumption.
use marith::layout::SegId;
use mfield::{tower256::F256 as F, K};
use mhash::Transcript;
use mprove::virtual_state::{self as vs, StateRequest};

fn random(s: &mut u128) -> F {
    *s = s.wrapping_mul(0xda942042e4dd58b5).wrapping_add(0x123456789);
    let lo = K(*s);
    *s = s.rotate_left(37).wrapping_add(0xa3918291827);
    F { lo, hi: K(*s) }
}
fn point(n: usize, s: &mut u128) -> Vec<F> { (0..n).map(|_| random(s)).collect() }
fn bits(words: &[u128], width: u32) -> Vec<K> {
    let alloc = width.next_power_of_two() as usize;
    (0..words.len()*alloc).map(|i| {
        let col = i % alloc;
        K(if col < width as usize { (words[i / alloc] >> col) & 1 } else { 0 })
    }).collect()
}
fn auth(increments: &[u128], width: u32, claims: &[vs::DirectClaim]) -> bool {
    let table = bits(increments, width);
    claims.iter().all(|(id, p, v)| *id == SegId::IncState.code()
        && mpoly::mle_eval256(&table, p) == *v)
}

#[test]
fn prefix_kernel_matches_independent_double_cube_sum() {
    let mut seed = 0x12345;
    for n in 0..=6 {
        let x = point(n, &mut seed); let y = point(n, &mut seed);
        let ex = mpoly::eq_table256(&x); let ey = mpoly::eq_table256(&y);
        for inclusive in [false, true] {
            let mut sum = F::ZERO;
            for i in 0..1usize<<n {
                for j in 0..1usize<<n {
                    if i < j || (inclusive && i == j) { sum = sum + ex[i]*ey[j]; }
                }
            }
            assert_eq!(vs::prefix_kernel(&x,&y,inclusive).unwrap(), sum);
        }
    }
    assert!(vs::prefix_kernel(&[], &[F::ZERO], false).is_err());
}

#[test]
fn full_field_state_requests_reduce_only_to_increment_table() {
    let mut seed = 0xabcde;
    for n in 0..=6 {
        for width in [1u32, 13, 65, 128] {
            let mask = u128::MAX >> (128-width);
            let increments: Vec<u128> = (0..1usize<<n).map(|_| random(&mut seed).lo.0 & mask).collect();
            let initial = random(&mut seed).lo.0 & mask;
            let mut inputs = Vec::new(); let mut outputs = Vec::new();
            let mut state = initial;
            for &delta in &increments { inputs.push(state); state ^= delta; outputs.push(state); }
            let columns = width.next_power_of_two().trailing_zeros() as usize;
            let mut requests = Vec::new();
            for output in [false,true] {
                for _ in 0..2 {
                    let p = point(columns+n, &mut seed);
                    let table = bits(if output { &outputs } else { &inputs }, width);
                    requests.push(StateRequest { output, value:mpoly::mle_eval256(&table,&p), point:p });
                }
            }
            let (proofs, pc) = vs::prove(&mut Transcript::new("state-consumer-prop"), n as u32,
                width,initial,&increments,&requests).unwrap();
            let vc = vs::verify(&mut Transcript::new("state-consumer-prop"), n as u32,
                width,initial,&requests,&proofs).unwrap();
            assert_eq!(pc,vc); assert!(auth(&increments,width,&vc));
            for index in 0..requests.len() {
                let mut changed = requests.clone(); changed[index].value = changed[index].value + F::ONE;
                assert!(vs::prove(&mut Transcript::new("state-consumer-prop"),n as u32,
                    width,initial,&increments,&changed).is_err());
                let accepts = vs::verify(&mut Transcript::new("state-consumer-prop"),n as u32,
                    width,initial,&changed,&proofs).map(|c|auth(&increments,width,&c)).unwrap_or(false);
                assert!(!accepts,"changed request {index}, n={n},width={width}");
            }
            let accepts = vs::verify(&mut Transcript::new("state-consumer-prop"),n as u32,
                width,initial^1,&requests,&proofs).map(|c|auth(&increments,width,&c)).unwrap_or(false);
            assert!(!accepts,"changed initial state");
            let mut changed_increments = increments.clone(); changed_increments[0] ^= 1;
            assert!(!auth(&changed_increments,width,&vc),"residual must bind real increments");
        }
    }
}

#[test]
fn every_message_and_malformed_inventory_is_rejected() {
    let (n,width,initial)=(3u32,13u32,71u128);
    let increments = vec![1,4,16,64,256,1024,4096,8191];
    let mut state=initial; let mut outputs=Vec::new();
    for &v in &increments { state^=v;outputs.push(state); }
    let mut seed=567;
    let p=point(7,&mut seed);
    let requests=vec![StateRequest{output:true,value:mpoly::mle_eval256(&bits(&outputs,width),&p),point:p}];
    let (proofs,_) = vs::prove(&mut Transcript::new("state-consumer-tamper"),n,width,
        initial,&increments,&requests).unwrap();
    let delta=random(&mut seed);
    let accepts = |pf: &[vs::StateEvaluationProof]| vs::verify(
        &mut Transcript::new("state-consumer-tamper"),n,width,initial,&requests,pf)
        .map(|c|auth(&increments,width,&c)).unwrap_or(false);
    for round in 0..n as usize {
        for coefficient in 0..3 {
            let mut bad=proofs.clone();bad[0].rounds[round][coefficient]=bad[0].rounds[round][coefficient]+delta;
            assert!(!accepts(&bad));
        }
    }
    let mut bad=proofs.clone();bad[0].increment_value=bad[0].increment_value+delta;
    assert!(!accepts(&bad));
    let mut bad=proofs.clone();bad[0].rounds.pop();assert!(!accepts(&bad));
    assert!(!accepts(&[]));
    assert!(vs::verify(&mut Transcript::new("state-consumer-tamper"),n,width,initial,&[],&[]).is_err());
    let mut wrong=requests.clone();wrong[0].point.pop();
    assert!(vs::verify(&mut Transcript::new("state-consumer-tamper"),n,width,initial,&wrong,&proofs).is_err());
}

#[test]
fn public_initial_requests_need_no_virtual_or_increment_opening() {
    let (n,width,initial)=(5u32,47u32,0x912387abcu128);
    let mut seed=917;
    let mut p=point(6,&mut seed);p.resize(6+n as usize,F::ZERO);
    let repeated=vec![initial;1usize<<n];
    let request=StateRequest{output:false,value:mpoly::mle_eval256(&bits(&repeated,width),&p),point:p};
    let increments=vec![137u128;1usize<<n];
    let (proofs,claims)=vs::prove(&mut Transcript::new("initial-state-consumer"),n,width,
        initial,&increments,&[request.clone()]).unwrap();
    assert!(claims.is_empty());assert!(proofs[0].rounds.is_empty());
    assert_eq!(proofs[0].increment_value,F::ZERO);
    assert!(vs::verify(&mut Transcript::new("initial-state-consumer"),n,width,
        initial,&[request.clone()],&proofs).unwrap().is_empty());
    let mut changed=proofs.clone();changed[0].increment_value=F::ONE;
    assert!(vs::verify(&mut Transcript::new("initial-state-consumer"),n,width,
        initial,&[request],&changed).is_err());
}
