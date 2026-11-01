//! Apply the director's byte-walk method to the isolated composition's PCS.
use mprove::pcs;
pub fn describe(proof:&pcs::total::TotalPcsProof, bytes:&[u8], a_rom:u32, log_t:u32,
    extra:&[(u32,usize)], rom_n:u32, ram_n:u32) -> (String,String) {
    let mut spans=String::from("name\toffset\tbytes\tsha256\n");
    let mut pos=0;
    let mut take=|name:&str,n:usize| {
        let slice=&bytes[pos..pos+n];
        let hash:String=mhash::sha256(slice).iter().map(|x|format!("{x:02x}")).collect();
        spans+=&format!("{name}\t{pos}\t{n}\t{hash}\n");pos+=n;
    };
    take("cm_G",32);take("version",8);
    for (name,batch,rs) in [("G",&proof.witness.batch,&proof.witness.rs),
        ("ROM",&proof.rom.batch,&proof.rom.rs),("RAM0",&proof.ram0.batch,&proof.ram0.rs)] {
        take(&format!("{name}.batch_point"),batch.r_G.len()*32);
        take(&format!("{name}.batch_value"),32);
        take(&format!("{name}.batch_rounds"),batch.round_msgs.len()*96);
        take(&format!("{name}.ring_switch"),rs.to_bytes().len());
    }
    take("joint.version",8);take("joint.folded_root",32);
    for (label,top) in ["G","ROM","RAM0"].iter().zip(&proof.evaluation.top) {
        for (i,(row,path)) in top.rows.iter().zip(&top.paths).enumerate() {
            take(&format!("{label}.row{i}"),row.len()*16);
            take(&format!("{label}.path{i}"),path.len()*32);
        }
    }
    take("joint.rounds",proof.evaluation.rounds.len()*96);take("joint.terminal_value",32);
    let terminal=&proof.evaluation.terminal;
    take("terminal.recursive_roots",terminal.roots.len()*32);
    for (i,rows) in terminal.rows.iter().enumerate() {
        take(&format!("terminal.level{i}.rows"),rows.iter().map(|r|r.len()*16).sum());
    }
    for (i,paths) in terminal.paths.iter().enumerate() {
        take(&format!("terminal.level{i}.paths"),paths.iter().map(|p|p.len()*32).sum());
    }
    take("terminal.rounds",terminal.rounds.len()*96);
    take("terminal.disclosed_bottom_oracle",terminal.terminal.len()*32);take("terminal.w",32);
    assert_eq!(pos,bytes.len(),"all common PCS bytes accounted");
    let (_,_,gbits)=pcs::mosaic_layout_for(a_rom,log_t,extra).unwrap();
    let tp=pcs::total::terminal_parameters(a_rom,log_t,extra,rom_n,ram_n).unwrap();
    let mut codewords=String::from("name\tlevel\tmu\tnu\tencoded_rows\tcolumns_F128\tallocation_B\twire_rows_B\twire_paths_B\n");
    for (name,param) in [("G",mpcs::params::params_for_log_len((gbits-7) as u32)),
        ("ROM",mpcs::params::params_for_log_len_lagrange(rom_n)),
        ("RAM0",mpcs::params::params_for_log_len_lagrange(ram_n)),("terminal",tp)] {
        let levels=if name=="terminal" {param.dims.len()} else {1};
        for i in 0..levels {
            let (mu,nu)=param.dims[i];let rows=1usize<<(mu+param.log_inv_rate);
            let cols=1usize<<(nu+u32::from(i!=0));let q=param.queries.min(rows);
            codewords+=&format!("{name}\t{i}\t{mu}\t{nu}\t{rows}\t{cols}\t{}\t{}\t{}\n",
                rows*cols*16,q*cols*16,q*(mu+param.log_inv_rate) as usize*32);
        }
    }
    (spans,codewords)
}
