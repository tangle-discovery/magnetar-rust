// Independent audit executable; links the incumbent's libraries without modifying them.
use mfield::{K, tower256::F256 as F};
use mspartan::{R1cs, SparseMat, SimdR1cs, DualRelations, Segment, SegmentLayout, PolyId,
    VirtualProof, Rel, ChallengeSource, virtual_spartan_verify};
use mhash::Transcript;

fn unsat_probe() {
    // The binary relation contains 0*0=1 at row zero. No witness satisfies it.
    let z = SparseMat::zero(2,2);
    let c = SparseMat::from_entries(2,2,vec![(0,1,K::ONE)]);
    let impossible = R1cs::new(z.clone(),z.clone(),c,1,0).unwrap();
    assert!(!impossible.sat(&[K::ZERO], &[]));
    let trivial = R1cs::new(z.clone(),z.clone(),z,1,0).unwrap();
    let dual = DualRelations::new(SimdR1cs::new(impossible,0).unwrap(),
                                 SimdR1cs::new(trivial,0).unwrap()).unwrap();
    let layout = SegmentLayout::new(vec![Segment{id:PolyId::Segment(0),log_len:0,suffix:0,padding:false}]).unwrap();
    let mut predict = Transcript::new("independent-unsat-audit");
    let _tb = ChallengeSource::challenge_field256(&mut predict,mspartan::dom::VS_TAU_BIN);
    let _tf = ChallengeSource::challenge_field256(&mut predict,mspartan::dom::VS_TAU_FLD);
    let rb = ChallengeSource::challenge_field256(&mut predict,mspartan::dom::VS_RROW_BIN);
    let _rf = ChallengeSource::challenge_field256(&mut predict,mspartan::dom::VS_RROW_FLD);
    let a:Vec<F>=(0..6).map(|_| ChallengeSource::challenge_field256(&mut predict,mspartan::dom::VS_ALPHA)).collect();
    let ry = ChallengeSource::challenge_field256(&mut predict,mspartan::dom::VS_INNER);
    // Six fake outer terminals are zero. At the inner terminal the public
    // C polynomial is (1-rb)*ry, and z(ry)=ry for witness zero.
    let terminal = a[2]*(F::ONE-rb)*ry*ry;
    // p(X)=k*(X^2+X) has p(0)+p(1)=0, but p(known ry)=terminal.
    let k=terminal*(ry*ry+ry).inv();
    let proof=VirtualProof{outer:[vec![vec![F::ZERO;4]],vec![vec![F::ZERO;4]]],
        v:[[F::ZERO;3];2],inner:vec![vec![F::ZERO,k,k]],v_w:F::ZERO,v_seg:vec![F::ZERO]};
    let accepted=virtual_spartan_verify(&dual,&layout,&mut Transcript::new("independent-unsat-audit"),&[],&proof).is_ok();
    println!("UNSAT_VIRTUAL_SPARTAN_ACCEPTED={accepted}");
    assert!(accepted,"probe no longer reproduces; investigate transcript fix");
    let mut damaged=proof.clone(); damaged.inner[0][1]=damaged.inner[0][1]+F::ONE;
    assert!(virtual_spartan_verify(&dual,&layout,&mut Transcript::new("independent-unsat-audit"),&[],&damaged).is_err());
    println!("DAMAGED_PROBE_REJECTED=true");
}

fn main() {
    unsat_probe();
    let path=std::env::args().nth(1).unwrap_or("guests/scale/bin/fibonacci-scale.e20.elf".into());
    let bytes=std::fs::read(&path).expect("supply existing workload ELF path");
    let prog=mvm::elf::load(&bytes).unwrap();
    let exp=mvm::virt::expand(&prog).unwrap();
    println!("workload={path} a_rom={} rom_rows={} config_threads={}",exp.a_rom,exp.rows.len(),mspartan::engine_threads());
    let (records,output)=mprove::protocol3::run_guest_with_end(&prog,&exp,[0u8;32],1<<20).unwrap();
    let halt=records.iter().position(|r|r.halted).unwrap();
    let retired=records[halt].retired;
    println!("execution input=zero32 padded_virtual_cycles={} real_virtual_rows={} retired={} virtual_per_retired={:.9} output_bytes={} static_blocks={} static_expanded_rows={}",records.len(),halt+1,retired,(halt+1) as f64/retired as f64,output.len(),exp.blocks.len(),exp.rows.len());
    let log_l2=output.len().max(1).next_power_of_two().trailing_zeros();
    drop(records);
    let log_t=20;
    let (dual,seg,wv)=mprove::protocol3::build_dual_relation(exp.a_rom,log_t).unwrap();
    let q=1u64<<dual.log_q(); let m=1u64<<dual.log_m();
    println!("q={q} m={m} w_vars={wv} outer_rounds={} inner_rounds={} segments={}",dual.log_q()+dual.log_m(),dual.log_m(),seg.segments.len());
    for rel in [Rel::Bin,Rel::Fld] {
        let base=&dual.rel(rel).base;
        let mats=[&base.a,&base.b,&base.c];
        let rows:std::collections::BTreeSet<_>=mats.iter().flat_map(|a|a.entries.iter().map(|e|e.0)).collect();
        println!("rel={rel:?} union_rows={} nnz={},{},{} nnz_total={} matrix_entry_bytes={}",rows.len(),base.a.nnz(),base.b.nnz(),base.c.nnz(),mats.iter().map(|a|a.nnz()).sum::<usize>(),std::mem::size_of::<(u32,u32,K)>());
        for r in 0..dual.log_q() {println!("outer_instance rel={rel:?} round={r} pairs={} union_row_pairs={}",q>>(r+1),(q>>(r+1))*rows.len() as u64);}
        for r in 0..dual.log_m() {println!("outer_row rel={rel:?} round={r} pairs={} degree=3",m>>(r+1));}
    }
    for r in 0..dual.log_m() {println!("inner round={r} pairs={} degree=2",m>>(r+1));}
    println!("packed_w_bytes={} lazy_instance_repeated_scan_bytes={} repeated_scan_passes={} dense_z_K_bytes={} dense_ABC_F256_bytes={}",q*wv as u64/8,(dual.log_q() as u64-1)*q*wv as u64/8,dual.log_q()-1,q*m*16,q*m*32*6);
    let layout=marith::layout::Layout::new(exp.a_rom,30,log_t);
    let cols=marith::cols::Cols::new(layout.clone());
    let zc=marith::r1cs::ZCols::new(exp.a_rom,layout.total_cols());
    let s1=marith::s1::build_s1(&cols,&marith::visa::MachineConfig::FULL,&zc);
    let s2=marith::s2::build_s2(&cols,&marith::visa::MachineConfig::FULL,&zc);
    println!("constraints_bin={} constraints_fld={} next_rows_bin={} next_rows_fld={} step_record_bytes={}",s1.mats.rows.len(),s2.mats.rows.len(),s1.mats.next_rows.len(),s2.mats.next_rows.len(),std::mem::size_of::<mvm::micro::StepRecord>());
    let extras=mprove::c3::stage_extra_lens(log_t,log_l2,exp.a_rom);
    let (ml,codes,l)=mprove::pcs::mosaic_layout_for(exp.a_rom,log_t,&extras).unwrap();
    let segbits:u64=layout.seg_subcubes().iter().map(|s|1u64<<s.log_len).sum();
    let content:u64=(0..ml.n_components()).map(|i|1u64<<ml.log_len(i)).sum();
    println!("mosaic l={l} components={} content_bits={content} allocated_bits={} allocated_bytes={} witness_component_bits={} extras={} output_lq={log_l2}",ml.n_components(),1u64<<l,1u64<<(l-3),segbits*q,extras.len());
    for (i,code) in codes.iter().enumerate(){println!("component i={i} code={code} log_bits={} bytes={}",ml.log_len(i),1u64<<(ml.log_len(i)-3));}
    for s in &layout.segs {println!("segment name={} width={} alloc={} base={}",s.id.name(),s.width,s.alloc,s.base);}
    for n in [17,24,25,26,33,34,35,36] {let p=mpcs::params::params_for_log_len(n); println!("PCS n={n} dims={:?}",p.dims);}
}
