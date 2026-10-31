#!/usr/bin/env python3
"""Run the exact root continuity module/C3 mapper/PCS G builder without mprove.

The full mprove build remains mandatory. This scoped native probe works while
its unrelated pure memory-aux interface is pending. Functions are extracted
byte-for-byte from the current owned sources, not reimplemented as protocols.
The G MLE evaluator below is an independent bit-coordinate oracle.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def item(text, start):
    pos = text.index(start)
    opening = text.index("{", pos)
    depth = 1
    for end in range(opening + 1, len(text)):
        depth += (text[end] == "{") - (text[end] == "}")
        if not depth:
            return text[pos:end + 1]
    raise ValueError("unclosed source item " + start)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[3])
    args = ap.parse_args()
    repo = args.repo.resolve()
    out = repo / "artifacts/prover-rate/algebra/continuity-native"
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, MAGNETAR_THREADS="8", RAYON_NUM_THREADS="8")
    env.pop("RUSTC_WRAPPER", None)
    def run(name, argv, expect=0):
        with (out / (name + ".stdout")).open("wb") as stdout, (out / (name + ".stderr")).open("wb") as stderr:
            p = subprocess.run([str(a) for a in argv], cwd=repo, env=env, stdout=stdout, stderr=stderr, timeout=240)
        if (expect == 0 and p.returncode != 0) or (expect != 0 and p.returncode == 0):
            raise RuntimeError(f"{name} unexpected exit {p.returncode}; see {out}")
        return p.returncode
    run("library-build", ["cargo", "build", "--release", "--offline", "--locked", "-p", "marith", "-p", "mspartan", "-p", "mpcs"])
    c3 = (repo / "crates/mprove/src/c3.rs").read_text()
    pcs = (repo / "crates/mprove/src/pcs.rs").read_text()
    module = repo / "crates/mprove/src/state_continuity.rs"
    selected = [item(pcs, "pub fn mosaic_layout_for("), item(pcs, "pub enum ExtraTab"), item(pcs, "impl ExtraTab"),
                item(pcs, "pub fn build_g_direct("), item(c3, "fn continuity_claims_to_pcs("),
                item(c3, "fn committed_state_words(")]
    source = 'use mfield::{K, tower256::F256};\nuse mhash::{Transcript, dom};\nuse mpcs::mosaic::MosaicLayout;\n'
    source += '#[path=' + json.dumps(str(module)) + '] mod state_continuity;\n'
    source += "\n\n".join(selected) + r'''
fn main() {
    let a_rom=6; let log_t=3; let width=a_rom+33; let initial=17u128;
    let layout=marith::layout::Layout::new(a_rom,30,log_t);
    let outs: Vec<u128>=(0..8).map(|i| (i*7+3) as u128 | ((i as u128)<<20) | (1u128<<38)).collect();
    let mut ins=vec![initial];ins.extend_from_slice(&outs[..7]);
    let witness_of=|input:&[u128],output:&[u128]| {
        let mut rows=vec![vec![0u8;layout.total_cols() as usize];8];
        for (seg,words) in [(marith::layout::SegId::StateIn,input),(marith::layout::SegId::StateOut,output)] {
            let base=layout.col_base(seg) as usize;
            for (r,&word) in words.iter().enumerate() {for b in 0..width as usize {rows[r][base+b]=((word>>b)&1) as u8;}}
        }
        mspartan::WitnessBits::from_bits(&rows,layout.total_cols() as usize)
    };
    let witness=witness_of(&ins,&outs);
    assert_eq!(committed_state_words(&witness,&layout,marith::layout::SegId::StateIn,width).unwrap(),ins);
    assert_eq!(committed_state_words(&witness,&layout,marith::layout::SegId::StateOut,width).unwrap(),outs);
    let (ml,codes,l)=mosaic_layout_for(a_rom,log_t,&[]).unwrap();
    let (g,_)=build_g_direct(&witness,a_rom,log_t,vec![],&ml).unwrap();
    let params=mpcs::params::params_for_log_len((l-7) as u32);
    let (cm,_)=mpcs::commit::commit(&g,&params);
    let mut tp=Transcript::new("C3-continuity-G-seam-native");tp.absorb_bytes(dom::PCS,&cm);
    let (proof,raw)=state_continuity::prove(&mut tp,width,initial,&ins,&outs).unwrap();
    let mut tv=Transcript::new("C3-continuity-G-seam-native");tv.absorb_bytes(dom::PCS,&cm);
    assert_eq!(raw,state_continuity::verify(&mut tv,log_t,width,initial,&proof).unwrap());
    let mapped=continuity_claims_to_pcs(raw.clone(),log_t,width).unwrap();
    let eval=|code:u32,point:&[F256]| {
        let ci=codes.iter().position(|&c|c==code).unwrap();assert_eq!(ml.log_len(ci),point.len());
        let base=ml.block_start(ci);let mut sum=F256::ZERO;
        for i in 0..1usize<<point.len() {
            if (g[(base+i)>>7].0>>((base+i)&127))&1==1 {
                let mut weight=F256::ONE;
                for (b,&r) in point.iter().enumerate(){weight=weight.mul(if(i>>b)&1==1{r}else{F256::ONE.add(r)});}
                sum=sum.add(weight);
            }
        }
        sum
    };
    let checking=if std::env::args().any(|a|a=="--degraded-unrotated"){&raw}else{&mapped};
    for (code,point,value) in checking {assert_eq!(eval(*code,point),*value,"actual packed-G MLE");}
    let wrong=raw.iter().filter(|(c,p,v)|eval(*c,p)!=*v).count();assert!(wrong>=1);
    assert!(mapped.iter().any(|(_,p,v)|v.hi!=K::ZERO||p.iter().any(|r|r.hi!=K::ZERO)));
    let encoded=proof.to_bytes();assert_eq!(encoded.len(),64+96*log_t as usize);
    let decoded=state_continuity::StateContinuityProof::from_bytes(&encoded,log_t).unwrap();
    assert_eq!(decoded.input_value,proof.input_value);assert_eq!(decoded.output_value,proof.output_value);
    assert!(state_continuity::StateContinuityProof::from_bytes(&encoded[..encoded.len()-1],log_t).is_err());
    let mut bad_in=ins.clone();let mut bad_out=outs.clone();bad_in[4]^=1;bad_out[4]^=1;
    for i in 0..8 {assert_eq!(ins[i]^outs[i],bad_in[i]^bad_out[i]);}
    let bad_w=witness_of(&bad_in,&bad_out);let (bad_g,_)=build_g_direct(&bad_w,a_rom,log_t,vec![],&ml).unwrap();
    let (bad_cm,_)=mpcs::commit::commit(&bad_g,&params);
    let mut bad_ts=Transcript::new("C3-continuity-G-seam-native");bad_ts.absorb_bytes(dom::PCS,&bad_cm);
    assert!(state_continuity::prove(&mut bad_ts,width,initial,&bad_in,&bad_out).is_err());
    println!("CONTINUITY_G_ORDER_PASS mapped=2 raw_wrong={} broken_telescope_preserving_edges=REJECT fullF256=true codec_bytes={}",wrong,encoded.len());
}
'''
    src = out / "probe.rs"
    src.write_text(source)
    deps = repo / "target/release/deps"
    externs = []
    for name in ["mfield", "mhash", "mpcs", "mpoly", "marith", "mspartan", "msumcheck"]:
        libs = sorted(deps.glob(f"lib{name}-*.rlib"), key=lambda p:p.stat().st_mtime)
        if not libs: raise RuntimeError("missing release dependency " + name)
        externs.extend(["--extern", f"{name}={libs[-1]}"])
    binary = out / "probe"
    run("compile", ["rustc", "--edition=2021", "-O", "-C", "panic=abort", "-L", f"dependency={deps}", *externs, src, "-o", binary])
    good = run("native", [binary])
    bad = run("degraded", [binary, "--degraded-unrotated"], expect=1)
    (out / "receipt.json").write_text(json.dumps({"scope":"exact source-extracted continuity/mapper/G-builder native seam, not a full mprove/C3 build",
        "good_exit":good,"degraded_exit":bad,
        "rustc":subprocess.check_output(["rustc","--version","--verbose"],env=env,text=True),
        "product_code_matches_commit":subprocess.run(["git","diff","--quiet","HEAD","--","crates/mprove/src/c3.rs","crates/mprove/src/pcs.rs","crates/mprove/src/state_continuity.rs"],cwd=repo).returncode==0,
        "commit":subprocess.check_output(["git","rev-parse","HEAD"],cwd=repo,text=True).strip(),
        "sources":{str(p.relative_to(repo)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [repo/"crates/mprove/src/c3.rs",repo/"crates/mprove/src/pcs.rs",module]},
        "generated_source_sha256":hashlib.sha256(src.read_bytes()).hexdigest(),"binary_sha256":hashlib.sha256(binary.read_bytes()).hexdigest()},indent=2)+"\n")
    print((out / "native.stdout").read_text().strip())
    print("CONTINUITY_G_ORACLE_CALIBRATED unrotated-control-rejected")

if __name__ == "__main__": main()
