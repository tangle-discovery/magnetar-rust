//! Native evidence for the conditional full-oracle extraction lemma.
#[path = "../../../artifacts/noninteractive-b/extractor.rs"]
mod extractor;

use mfield::{K, tower256::F256};
use mpcs::{commit::encode_matrix_basis, evalarg::split_table, rs::{self, PcsBasis}, tower};
use extractor::{decode_column, extract_table};

fn table(n: usize) -> Vec<K> {
    (0..n).map(|i| K((i as u128 + 5) * 0x1000000000000000000000031)).collect()
}
fn rows(t: &[K], mu: u32, nu: u32, e: u32, basis: PcsBasis) -> Vec<Vec<K>> {
    let m = encode_matrix_basis(t,mu,nu,e,basis);
    (0..m.rows_total()).map(|q| m.row(q)).collect()
}

#[test]
fn recovers_native_bases_at_unique_radius() {
    let mut cases=0;
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        for mu in 0..=3 {
            for e in 1..=3 {
                let t=table(2usize << mu);
                let mut r=rows(&t,mu,1,e,basis);
                let radius=(r.len()-(1usize<<mu))/2;
                for (i,row) in r.iter_mut().take(radius).enumerate() {
                    for (j,v) in row.iter_mut().enumerate() { *v=*v+K((3+i+j) as u128); }
                }
                assert_eq!(extract_table(&r,mu,e,basis,radius),Some(t));
                cases+=1;
            }
        }
    }
    println!("EXTRACTION_RECOVERY_CASES={cases}");
}

#[test]
fn recovers_native_component_split_with_shared_row_errors() {
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        let t: Vec<F256>=(0..16).map(|i|F256{lo:K(3+i),hi:K(123+7*i)}).collect();
        let split=split_table(&t);
        let mut r=rows(&split,2,3,3,basis);
        for (i,row) in r.iter_mut().take(14).enumerate() {
            // Change low and high components differently, with only one bad-row set.
            for (j,x) in row.iter_mut().enumerate() { *x=*x+K(1+i as u128+91*j as u128); }
        }
        let recovered=extract_table(&r,2,3,basis,14).unwrap();
        assert_eq!(recovered,split);
        let joined: Vec<F256>=recovered.chunks_exact(2).map(|c|F256{lo:c[0],hi:c[1]}).collect();
        assert_eq!(joined,t);
    }
}

#[test]
fn component_split_commutes_with_extension_field_linear_combination() {
    let a=F256{lo:K(91),hi:K(19)};
    let b=F256{lo:K(22),hi:K(31)};
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        let u: Vec<F256>=(0..4).map(|i|F256{lo:K(17+i),hi:K(101+3*i)}).collect();
        let v: Vec<F256>=(0..4).map(|i|F256{lo:K(49+7*i),hi:K(5+i)}).collect();
        let mix: Vec<F256>=u.iter().zip(&v).map(|(&u,&v)|a*u+b*v).collect();
        let ur=rows(&split_table(&u),2,1,3,basis);
        let vr=rows(&split_table(&v),2,1,3,basis);
        let mr=rows(&split_table(&mix),2,1,3,basis);
        for i in 0..mr.len() {
            let uc=F256{lo:ur[i][0],hi:ur[i][1]};
            let vc=F256{lo:vr[i][0],hi:vr[i][1]};
            assert_eq!(F256{lo:mr[i][0],hi:mr[i][1]},a*uc+b*vc);
        }
    }
}

#[test]
fn refuses_columnwise_proximity_without_joint_row_proximity() {
    let t=table(8);
    let mut r=rows(&t,2,1,3,PcsBasis::Tensor);
    for row in &mut r[..8] { row[0]=row[0]+K::ONE; }
    for row in &mut r[8..15] { row[1]=row[1]+K::ONE; }
    // Each column separately decodes inside radius14; their union is15 rows.
    assert_eq!(extract_table(&r,2,3,PcsBasis::Tensor,14),None);
}

#[test]
fn refuses_outside_radius_and_malformed_oracles() {
    let xs: Vec<K>=(0..8).map(|i|tower::point(3,i)).collect();
    let mut ys=vec![K::ZERO;8];
    ys[..4].fill(K::ONE); // radius3 from every repetition codeword
    assert_eq!(decode_column(&xs,&ys,1,3),None);
    assert_eq!(decode_column(&xs,&ys,1,4),None); // unsupported radius
    let mut duplicate=xs.clone();duplicate[7]=duplicate[0];
    assert_eq!(decode_column(&duplicate,&ys,1,3),None);
    assert_eq!(extract_table(&[],2,3,PcsBasis::Tensor,14),None);
    let mut r=rows(&table(8),2,1,3,PcsBasis::Tensor);r[0].pop();
    assert_eq!(extract_table(&r,2,3,PcsBasis::Tensor,14),None);
}

#[test]
fn independent_lagrange_reencoding_checks_recovered_tensor_message() {
    let t=table(8);
    let r=rows(&t,2,1,3,PcsBasis::Tensor);
    let recovered=extract_table(&r,2,3,PcsBasis::Tensor,14).unwrap();
    assert_eq!(recovered,t);
    for c in 0..2 {
        let msg: Vec<K>=(0..4).map(|i|t[2*i+c]).collect();
        // Independent Vandermonde evaluation using the public tensor row.
        let first: Vec<K>=(0..4).map(|i| {
            rs::tensor_row(tower::point(2,i),2).iter().zip(&msg)
                .fold(K::ZERO,|a,(&x,&y)|a+x*y)
        }).collect();
        let check=rs::rs_extend_rate(&first,3);
        for i in 0..32 { assert_eq!(check[i],r[i][c]); }
    }
}

#[test]
fn fixed_pair_selector_is_an_invertible_row_map() {
    // The actual ring-switch point starts with a CONSTANT selector. Pairing
    // F128 columns first leaves nu0-1 genuinely random F256 coordinates.
    let (point,a)=mpcs::ringswitch::pair_fold_claim(&[],F256::ONE);
    let c=point[0];
    let tau=F256{lo:K::ZERO,hi:K::ONE};
    assert_eq!(a,F256::ONE+c);
    assert_eq!(a*tau,c);
    for basis in [PcsBasis::Lagrange,PcsBasis::Tensor] {
        let t=table(16);
        let r=rows(&t,2,2,3,basis);
        for row in &r {
            for pair in row.chunks_exact(2) {
                let packed=F256{lo:pair[0],hi:pair[1]};
                let selected=(F256::ONE+c)*F256::from_k(pair[0])+c*F256::from_k(pair[1]);
                assert_eq!(selected,a*packed);
                assert_eq!(selected*a.inv(),packed);
            }
        }
    }
}

#[test]
fn native_parameter_geometries_b() {
    // The Python ledger reads these actual native outputs as data; it never
    // supplies expected schedules or its own verdict to this test binary.
    for n in 6..=36 {
        let p=mpcs::params::params_for_log_len(n);
        let dims=p.dims.iter().map(|(m,v)|format!("[{m},{v}]")).collect::<Vec<_>>().join(",");
        println!("NATIVE_PARAMS_B {{\"n\":{n},\"queries\":{},\"rate_log\":{},\"dims\":[{}]}}",p.queries,p.log_inv_rate,dims);
    }
}
