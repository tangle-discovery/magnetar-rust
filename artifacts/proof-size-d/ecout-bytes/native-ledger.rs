//! Diagnostic only. Uses frozen production rlibs and byte-identical ECOUT source.
use mfield::{tower256::F256, K};
pub use marith::{cols, constraints, layout, r1cs, s1, visa};
pub use mprove::{memshape256, memstages, memwire256};
#[path = "source/ecout_constraints.rs"] mod ecout_constraints;
#[path = ".build/ecout_instrumented.rs"] mod read;
use std::{env, fs};

fn f(x: usize) -> F256 { F256 { lo: K(x as u128), hi: K((x as u128) << 64) } }
fn main() {
    let mut codec_bad = 0;
    for n in 1..=24 {
        let p = read::ReadProof {
            a1_values: (0..64).map(f).collect(),
            sumcheck: memstages::ScProof {
                rounds: (0..n).map(|j| (0..5).map(|k| f(100+5*j+k)).collect()).collect(),
                finals: (0..4).map(|k| f(300+k)).collect(),
            },
        };
        let b = read::to_bytes(&p, n).unwrap();
        assert_eq!(b.len(), 8+32*(64+5*n+4));
        let p2 = read::from_bytes(&b, n).unwrap();
        assert_eq!(read::to_bytes(&p2, n).unwrap(), b);
        fs::write(format!("{}/read-{n}.bin", env::args().nth(1).unwrap()), &b).unwrap();
        for case in 0..6 {
            let mut bad = b.clone();
            match case {
                0 => { bad.pop(); }, 1 => bad.push(0), 2 => bad[0] ^= 1,
                3 => bad[4] ^= 1, 4 => bad.truncate(7), _ => bad.clear(),
            }
            assert!(read::from_bytes(&bad, n).is_err()); codec_bad += 1;
        }
        for case in 0..7 {
            let mut bad = p.clone();
            match case {
                0 => { bad.a1_values.pop(); }, 1 => bad.a1_values.push(f(1)),
                2 => { bad.sumcheck.rounds.pop(); }, 3 => bad.sumcheck.rounds.push(vec![f(1);5]),
                4 => { bad.sumcheck.rounds[0].pop(); },
                5 => bad.sumcheck.rounds[0].push(f(1)), _ => { bad.sumcheck.finals.pop(); },
            }
            assert!(read::to_bytes(&bad,n).is_err()); codec_bad += 1;
        }
        // Scalar mutation is structurally valid. A codec is not a verifier.
        let mut changed = b.clone(); changed[8] ^= 1;
        assert!(read::from_bytes(&changed, n).is_ok());
        println!("CODEC {n} {}",b.len());
    }
    assert!(read::from_bytes(&[],0).is_err());
    assert!(read::from_bytes(&[],25).is_err());
    println!("CODEC_REJECT {codec_bad}");
    for a in 1..=16 {
        let l=layout::Layout::new(a,30,16);
        let c=cols::Cols::new(l.clone());
        let z=r1cs::ZCols::new(a,l.total_cols());
        let mut s=s1::build_s1(&c,&visa::MachineConfig::FULL,&z);
        let before=s.mats.rows.len();
        let b=mprove::protocol3::convert_marith(&mprove::protocol3::widen_s1(&s.mats),&z).unwrap();
        ecout_constraints::extend_s1(&mut s,&c,&z).unwrap();
        assert_eq!(s.mats.rows.len(),before+61);
        let after=mprove::protocol3::convert_marith(&mprove::protocol3::widen_s1(&s.mats),&z).unwrap();
        assert_eq!(b.log_m,after.log_m);
        assert_eq!(b.w_vars,after.w_vars);
        assert!(ecout_constraints::extend_s1(&mut s,&c,&z).is_err());
        let fld=marith::s2::build_s2(&c,&visa::MachineConfig::FULL,&z);
        println!("R1CS {a} {before} {} {} {} {} {}",s.mats.rows.len(),fld.mats.rows.len(),l.total_cols(),b.log_m,b.m());
    }
    let l=layout::Layout::new(6,30,16);
    let seg=mprove::protocol3::segment_layout_from(&l).unwrap();
    let vp=mspartan::VirtualProof {
        outer: [vec![vec![F256::ZERO;4];29],vec![vec![F256::ZERO;4];29]],
        v:[[F256::ZERO;3];2], inner:vec![vec![F256::ZERO;3];13],
        v_w:F256::ZERO,v_seg:vec![F256::ZERO;seg.segments.len()],
    };
    let vb=mprove::protocol3::vs_proof_to_bytes(&vp);
    let parsed=mprove::protocol3::vs_proof_from_bytes(&vb).unwrap();
    assert_eq!(mprove::protocol3::vs_proof_to_bytes(&parsed),vb);
    println!("VS_SIZE {} {}",vb.len(),seg.segments.len());
    for n in [22,7,6,18] {
        let p=mpcs::params::params_for_log_len(n);
        println!("PARAM {n} {} {} {:?}",p.queries,p.log_inv_rate,p.dims);
    }
    let extras: Vec<(u32,usize)>=fs::read_to_string(env::args().nth(2).unwrap()).unwrap().lines()
        .map(|s|{let x:Vec<_>=s.split_whitespace().collect();(x[0].parse().unwrap(),x[1].parse().unwrap())}).collect();
    let (ml,codes,glog)=mprove::pcs::mosaic_layout_for(6,16,&extras).unwrap();
    let r:Vec<_>=(0..16).map(|i| f(10+i)).collect();
    let q:Vec<_>=(0..6).map(|i| f(30+i)).collect();
    let rho:Vec<_>=(0..16).map(|i| f(50+i)).collect();
    let values:Vec<_>=(0..64).map(|i| f(70+i)).collect();
    let finals:Vec<_>=(0..4).map(|i| f(140+i)).collect();
    let leaves=read::ledger_leaves(&l,&ml,&codes,&r,&q,&rho,&values,&finals).unwrap();
    assert_eq!(leaves.len(),67);
    let c=cols::Cols::new(l.clone());
    for (i,x) in leaves.iter().enumerate() {
        if i<64 {
            let col=c.a(visa::alu_bits::EC_A1,i as u32) as u64;
            let cube=&l.seg_subcubes()[x.component];
            assert_eq!(cube.id,Some(layout::SegId::Alu));
            assert_eq!(&x.point[cube.log_len as usize..],r.as_slice());
            for k in 0..cube.log_len as usize {
                assert_eq!(x.point[k],F256::from_k(K((((col-cube.start)>>k)&1)as u128)));
            }
            assert_eq!(x.value,values[i]);
        } else if i<66 {
            assert_eq!(&x.point[3..],rho.as_slice());
            assert_eq!(x.value,finals[i-63]);
        } else {
            assert_eq!(&x.point[..6],q.as_slice());
            assert_eq!(&x.point[6..],rho.as_slice());
            assert_eq!(x.value,finals[3]);
        }
        println!("LEAF {i} {} {} {} {} {}",x.component,x.code,x.point.len(),ml.suffix(x.component),ml.suffix_len(x.component));
    }
    let mut c_bad=codes.clone(); c_bad[leaves[0].component]^=1;
    assert!(read::ledger_leaves(&l,&ml,&c_bad,&r,&q,&rho,&values,&finals).is_err());
    assert!(read::ledger_leaves(&l,&ml,&codes,&r,&q,&rho,&values[..63],&finals).is_err());
    assert!(read::ledger_leaves(&l,&ml,&codes,&r,&q,&rho,&values,&finals[..3]).is_err());
    let mut alias_pairs=0;
    for i in 0..ml.n_components(){ for j in 0..i {
        if codes[i]==11 && codes[i]==codes[j] && ml.log_len(i)==ml.log_len(j) {alias_pairs+=1;}
    }}
    assert!(alias_pairs>0);
    println!("GEOMETRY {} {glog} {alias_pairs} {}",ml.n_components(),c.a(visa::alu_bits::EC_A1,0));
    println!("ECOUT_SOURCE_NATIVE_PASS codec_shapes=24 r1cs_shapes=16 leaves=67 production_activation=UNKNOWN");
}
