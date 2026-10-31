//! Independent audit harness. Links the repository libraries; no primitive fork.
use std::{collections::{BTreeMap, BTreeSet}, fs, path::Path};
use mfield::{K, tower256::F256};
use mhash::{Transcript, dom};
use mpcs::{commit::commit, evalarg::{LigeritoProof,LigeritoProver,verify}, params::params_for_log_len};
use mprove::{c3::{c3_from_bytes,stage_extra_lens}, pcs, wire::Vk};

fn paths(p:&LigeritoProof)->Vec<[u8;32]> { p.paths.iter().flatten().flatten().copied().collect() }
// Encoding prototype only: first-use ordered digest dictionary. Every original
// path equation is restored byte for byte before invoking the existing verifier.
fn pack(v:&[[u8;32]])->Vec<u8> {
    let mut map=BTreeMap::new(); let mut dict=Vec::new(); let mut ids=Vec::new();
    assert!(v.len()<65536);
    for x in v { let id=if let Some(i)=map.get(x) {*i} else {let i=dict.len() as u16;map.insert(*x,i);dict.push(*x);i};ids.push(id); }
    let mut b=b"MPD1".to_vec();b.extend_from_slice(&(dict.len() as u32).to_le_bytes());
    for x in dict {b.extend_from_slice(&x);} for i in ids {b.extend_from_slice(&i.to_le_bytes());} b
}
fn unpack(b:&[u8], n:usize)->Option<Vec<[u8;32]>> {
    if n>=65536 || b.get(..4)?!=b"MPD1" {return None;}
    let k=u32::from_le_bytes(b.get(4..8)?.try_into().ok()?) as usize;
    if k>n || b.len()!=8+32*k+2*n {return None;}
    let dict:Vec<[u8;32]>=b[8..8+32*k].chunks_exact(32).map(|x|x.try_into().unwrap()).collect();
    if dict.iter().collect::<BTreeSet<_>>().len()!=k {return None;}
    let mut used=0;let mut v=Vec::new();
    for x in b[8+32*k..].chunks_exact(2) {let id=u16::from_le_bytes(x.try_into().ok()?) as usize;
        if id>used || id>=k {return None;} if id==used {used+=1;} v.push(dict[id]);}
    if used!=k {return None;} Some(v)
}
fn codec_tests(v:&[[u8;32]]) {
    let b=pack(v);assert_eq!(unpack(&b,v.len()).unwrap(),v);
    assert!(unpack(&b[..b.len()-1],v.len()).is_none());
    let mut extra=b.clone();extra.push(0);assert!(unpack(&extra,v.len()).is_none());
    let mut invalid=b.clone();let k=u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize;
    invalid[8+32*k..10+32*k].copy_from_slice(&u16::MAX.to_le_bytes());assert!(unpack(&invalid,v.len()).is_none());
    if k>1 {let mut duplicate=b.clone();duplicate[40..72].copy_from_slice(&b[8..40]);assert!(unpack(&duplicate,v.len()).is_none());
        let mut order=b.clone();order[8+32*k..10+32*k].copy_from_slice(&1u16.to_le_bytes());assert!(unpack(&order,v.len()).is_none());}
}
fn pcs_test(n:u32) {
    let p=params_for_log_len(n);let t:Vec<K>=(0..1usize<<n).map(|x|K((x as u128)*7919+1)).collect();
    let r=vec![F256::from_k(K(7));n as usize];let v=mpoly::mle_eval256(&t,&r);
    let (cm,em)=commit(&t,&p);let mut prover=LigeritoProver::with_matrix(p.clone(),t,em);
    let init=|| {let mut tr=Transcript::new("independent-opening-audit");tr.absorb_bytes(dom::PCS,&cm);tr};
    let proof=prover.open(&mut init(),&r,v);assert!(verify(&p,&cm,&r,v,&proof,&mut init()));
    let b=proof.to_bytes(&p);assert!(LigeritoProof::from_bytes(&b[..b.len()-1],&p).is_none());
    let mut extra=b.clone();extra.push(0);assert!(LigeritoProof::from_bytes(&extra,&p).is_none());
    let mut bad=proof.clone();bad.rows[0][0][0]=bad.rows[0][0][0]+K::ONE;assert!(!verify(&p,&cm,&r,v,&bad,&mut init()));
    let mut bad=proof.clone();bad.paths[0][0][0][0]^=1;assert!(!verify(&p,&cm,&r,v,&bad,&mut init()));
    let mut bad=proof.clone();bad.rows[0].swap(0,1);assert!(!verify(&p,&cm,&r,v,&bad,&mut init()));
    assert!(!verify(&p,&cm,&r,v+F256::ONE,&proof,&mut init()));
    let mut other=cm;other[0]^=1;assert!(!verify(&p,&other,&r,v,&proof,&mut init()));
    codec_tests(&paths(&proof));
    let mut wire=pack(&paths(&proof));wire[8]^=1;let decoded=unpack(&wire,paths(&proof).len()).unwrap();
    let mut changed=proof.clone();let mut it=decoded.into_iter();for path in changed.paths.iter_mut().flatten(){for x in path{*x=it.next().unwrap();}}
    assert!(!verify(&p,&cm,&r,v,&changed,&mut init()));
    println!("PCS n={n} honest+malformed+row/path/order/value/root+dictionary-tamper PASS");
}
fn main(){
    std::panic::set_hook(Box::new(|_|{}));
    let argv:Vec<_>=std::env::args().collect();
    if argv.get(1).map(String::as_str)==Some("--corner") {let n:u32=argv[2].parse().unwrap();let p=params_for_log_len(n);let rr=p.dims.len()-1;let mu=p.dims[0].0;
        let proof=LigeritoProof{roots:vec![[0;32];rr],rows:vec![vec![];rr+1],paths:vec![vec![];rr+1],rounds:vec![[F256::ZERO;3];mu as usize],w:F256::ZERO};
        println!("QUERY_DOMAIN n={n} mu0={mu} rows={}",1u64<<(mu+p.log_inv_rate));
        let _=verify(&p,&[0;32],&vec![F256::ZERO;n as usize],F256::ZERO,&proof,&mut Transcript::new("corner"));return;}
    pcs_test(12);pcs_test(19);
    let a:Vec<_>=std::env::args().collect();if a.len()<5{return;}
    let proof=fs::read(&a[1]).unwrap();let vk=Vk::from_bytes(&fs::read(&a[2]).unwrap()).unwrap();
    let outlen:usize=a[3].parse().unwrap();let outdir=Path::new(&a[4]);fs::create_dir_all(outdir).unwrap();
    let c3=c3_from_bytes(&proof).unwrap();let logl2=outlen.max(1).next_power_of_two().trailing_zeros();
    let extra=stage_extra_lens(c3.log2_t,logl2,vk.log_rows_rom);let (_,_,l)=pcs::mosaic_layout_for(vk.log_rows_rom,c3.log2_t,&extra).unwrap();
    let len=pcs::pcs_wire_len(&c3.mosaic_section,l,0).unwrap();let g=pcs::pcs_proof_from_bytes(&c3.mosaic_section[..len],c3.log2_t,vk.log_rows_rom,&extra).unwrap();
    let rombits=((1usize<<vk.log_rows_rom)*(vk.cols_rom as usize).next_power_of_two()).max(1<<13).trailing_zeros();
    let romlen=u32::from_le_bytes(c3.mosaic_section[len..len+4].try_into().unwrap()) as usize;
    let rom=pcs::bit_table_opening_from_bytes(&c3.mosaic_section[len+4..len+4+romlen],rombits-7,rombits as usize).unwrap();
    let ram=pcs::bit_table_opening_from_bytes(&c3.mosaic_section[len+4+romlen..],vk.log_words_ram-1,(vk.log_words_ram+6) as usize).unwrap();
    let opens=[("G",g.lig,(l-7) as u32),("ROM",rom.lig,rombits-7),("RAM0",ram.lig,vk.log_words_ram-1)];let mut saved=0;
    for (name,lig,n) in opens {let p=params_for_log_len(n);let v=paths(&lig);codec_tests(&v);let b=pack(&v);saved+=v.len()*32-b.len();
        fs::write(outdir.join(format!("{name}.paths.mpd")),&b).unwrap();
        let decoded=unpack(&b,v.len()).unwrap();let mut restored=lig.clone();let mut it=decoded.into_iter();for path in restored.paths.iter_mut().flatten(){for x in path{*x=it.next().unwrap();}}
        assert_eq!(restored.to_bytes(&p),lig.to_bytes(&p));
        let rows=lig.rows.iter().flatten().map(|r|r.len()*16).sum::<usize>();
        println!("OPEN {name} n={n} dims={:?} partial={} roots={} rows={rows} paths_before={} paths_after={} rounds={} terminal=32 total_before={} total_after={}",p.dims,mpcs::params::partial_levels(&p),lig.roots.len()*32,v.len()*32,b.len(),lig.rounds.len()*96,lig.to_bytes(&p).len(),lig.to_bytes(&p).len()-(v.len()*32-b.len()));
    }
    // 32-byte Twist serialization carries only a 128-bit field value.
    let twist=mprove::memwire::twist_stage_from_bytes(&c3.regs_section).unwrap();let b=mprove::memwire::twist_stage_to_bytes(&twist);assert_eq!(b,c3.regs_section);
    fn price_twist(b:&[u8])->usize {let p=mprove::memwire::twist_stage_from_bytes(b).unwrap();
        let deg=|s:&mprove::memstages_stages::BoundSc| s.sc.rounds.iter().map(|r|r.0.len()-1).sum::<usize>();
        p.i2.iter().map(&deg).sum::<usize>()+deg(&p.i3)+p.i1.iter().map(&deg).sum::<usize>()+
        p.onehot.iter().flatten().map(|x|deg(&x.sc)).sum::<usize>()+
        p.nonempty.iter().flatten().map(&deg).sum::<usize>()+
        p.bitbind.iter().map(|x|deg(&x.sc)).sum::<usize>()}
    let regs_deg=price_twist(&c3.regs_section);let ram_deg=price_twist(&c3.ram_section);let scan_deg=price_twist(&c3.scan_section);
    let state=mprove::memwire_stages::state_stage_from_bytes(&c3.state_section).unwrap();
    let shift=mprove::memwire_stages::shift_stage_from_bytes(&c3.shift_section).unwrap();let store=mprove::memwire_stages::store_stage_from_bytes(&c3.store_section).unwrap();
    let shift_deg=shift.sc.sc.rounds.iter().map(|r|r.0.len()-1).sum::<usize>();let store_deg=store.sc.sc.rounds.iter().map(|r|r.0.len()-1).sum::<usize>();
    println!("FIELD128_SC_DEGREES regs={regs_deg} ram={ram_deg} scan={scan_deg} state={} shift={shift_deg} store={store_deg} subtotal={}",state.rounds.len(),regs_deg+ram_deg+scan_deg+state.rounds.len()+shift_deg+store_deg);
    let mut hi=b.clone();hi[16]=1;assert!(mprove::memwire::twist_stage_from_bytes(&hi).is_err());
    assert!(mprove::memwire::twist_stage_from_bytes(&b[..b.len()-1]).is_err());let mut tail=b.clone();tail.push(0);assert!(mprove::memwire::twist_stage_from_bytes(&tail).is_err());
    // Locate fresh-tag by parsing through existing get_sc (shared decoder).
    let mut sr=mprove::wire::SectionReader::new(&b);sr.fields256(6).unwrap();let nj=sr.u32().unwrap();sr.fields256(nj as usize).unwrap();let np=sr.u32().unwrap();sr.fields256(np as usize).unwrap();
    // Walk the deterministic public stage's lengths with a small structural reader.
    fn sc(s:&mut mprove::wire::SectionReader){let n=s.u32().unwrap();for _ in 0..n{let m=s.u32().unwrap();s.fields256(m as usize).unwrap();}let n=s.u32().unwrap();for _ in 0..n{s.u32().unwrap();s.field256().unwrap();}let n=s.u32().unwrap();s.fields256(n as usize).unwrap();}
    let n=sr.u32().unwrap();for _ in 0..n{sc(&mut sr);}sc(&mut sr);let n=sr.u32().unwrap();for _ in 0..n{sc(&mut sr);}let n=sr.u32().unwrap();sr.fields256(n as usize).unwrap();let n=sr.u32().unwrap();for _ in 0..n{let m=sr.u32().unwrap();sr.fields256(m as usize).unwrap();}
    let pos=sr.pos;assert_eq!(sr.u32().unwrap(),0);let mut tag=b.clone();tag[pos..pos+4].copy_from_slice(&2u32.to_le_bytes());
    let accepts=mprove::memwire::twist_stage_from_bytes(&tag).is_ok();assert!(accepts);println!("TWIST noncanonical_fresh_tag=2 accepted=true offset={pos} original_tag=0");
    fs::write(outdir.join("regs.noncanonical-tag.bin"),&tag).unwrap();
    println!("PROOF T={} retired={} bytes_before={} prototype_bytes_after={} saved={saved}",1u64<<c3.log2_t,c3.retired,proof.len(),proof.len()-saved);
    println!("AUDIT_HARNESS PASS (security derivation remains GAP)");
}
