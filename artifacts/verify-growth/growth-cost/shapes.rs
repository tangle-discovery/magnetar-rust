//! Calls production geometry/parameter code only; never allocates witness tables.
use mpcs::params;
use mprove::{c3,pcs,protocol3};
fn main() {
    let args:Vec<String>=std::env::args().collect();
    if args.get(1).map(String::as_str)==Some("domain") {
        let n:u32=args[2].parse().unwrap();let p=params::params_for_log_len(n);
        let rows=1usize<<(p.dims[0].0+p.log_inv_rate);
        println!("QUERY_DOMAIN n={n} rows={rows} narrowed={}",rows as u32);
        let mut tr=mhash::Transcript::new("growth-cost-domain");
        // Exactly the conversion used by evalarg::sample_queries.
        tr.challenge_u32(mhash::dom::PCS,rows as u32);
        println!("QUERY_DOMAIN_OK");return;
    }
    println!("a_rom,log_t,log_output,l,packed_n,components,base_log_m,nnz");
    for ar in [1,6,8,15,24,30] {
        let (dual,_,_)=protocol3::build_dual_relation(ar,12).unwrap();
        let nnz:usize=[&dual.bin.base,&dual.fld.base].iter().map(|r|r.a.entries.len()+r.b.entries.len()+r.c.entries.len()).sum();
        for lt in [3,8,12,14,20,22,24] {
            for lq in [0,3,12,16,20] {
                let extra=c3::stage_extra_lens(lt,lq,ar);
                let (ml,_,l)=pcs::mosaic_layout_for(ar,lt,&extra).unwrap();
                println!("{ar},{lt},{lq},{l},{},{},{},{nnz}",l-7,ml.n_components(),dual.log_m());
            }
        }
    }
    println!("n,dims,partial,modeled_bytes,top_rows");
    for n in 6..=36 {
        let p=params::params_for_log_len(n);
        println!("{n},{:?},{},{},{}",p.dims,params::partial_levels(&p),params::modeled_bytes_per_opening(&p),1u64<<(p.dims[0].0+p.log_inv_rate));
    }
    println!("GEOMETRY_AUDIT_COMPLETE");
}
