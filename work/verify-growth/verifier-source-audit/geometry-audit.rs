//! Exact verifier Ligerito work units, no trace or proof materialization.
fn main(){
    println!("a_rom,logT,log_output_padded,mosaic_log_bits,G_params_log,dims,queries_total,row_K_elements,merkle_parent_hashes,tensor_factor_steps,proof_ligerito_bytes");
    for a in [6,15] {
        for lt in 3..=24 {
            for lo in [0,3,13,16,20] {
                let extra=mprove::c3::stage_extra_lens(lt,lo,a);
                let (_,_,l)=mprove::pcs::mosaic_layout_for(a,lt,&extra).unwrap();
                let p=mpcs::params::params_for_log_len((l-7) as u32);
                let(mut sq,mut sk,mut sh,mut sf)=(0,0,0,0);
                for (i,&(mu,nu)) in p.dims.iter().enumerate(){
                    let s=p.queries.min(1usize<<(mu+p.log_inv_rate));
                    sq+=s;sk+=s*(1usize<<(nu+if i==0 {0}else{1}));
                    sh+=s*(mu+p.log_inv_rate) as usize;
                    sf+=s*mu as usize;
                }
                let b=16*sk+32*sh+96*p.dims[0].0 as usize+32*(p.dims.len()-1)+32;
                println!("{a},{lt},{lo},{l},{},\"{:?}\",{sq},{sk},{sh},{sf},{b}",(l-7),p.dims);
            }
        }
    }
    println!("GEOMETRY_PASS supported_logT=3..24 a_rom=6,15 output_logs=0,3,13,16,20 count=220");
    for a in [6,15] {for lt in [3,20] {
        let (d,_,w)=mprove::protocol3::build_dual_relation(a,lt).unwrap();
        let mut nnz=0;
        for t in [&d.bin,&d.fld] {for m in [mspartan::r1cs::Mat::A,mspartan::r1cs::Mat::B,mspartan::r1cs::Mat::C] {nnz+=t.base.mat(m).entries.len();}}
        println!("BASE_MATRIX a_rom={a} logT={lt} m={} w_vars={w} six_matrix_nnz={nnz} verifier_shared_eq_elements={}",d.bin.base.m(),3*d.bin.base.m());
    }}
}
