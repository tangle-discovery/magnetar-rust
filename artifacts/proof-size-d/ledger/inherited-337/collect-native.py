#!/usr/bin/env python3
"""Compile a read-only diagnostic from exact current verifier shape functions.

The protocol files are never edited. Extracted Rust functions keep their bodies;
wrappers only expose private geometry and print data. Python ledger independently
reconstructs their degree arrays. This diagnostic does not prove an execution.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "artifacts/proof-size-d/ledger"
EXCERPTS = {}


def source(path):
    return (ROOT / path).read_text()


def function(path, name):
    s = source(path)
    m = re.search(r"(?:pub(?:\(crate\))?\s+)?fn " + re.escape(name) + r"(?:<[^\n]*?>)?\s*\(", s)
    if not m:
        raise ValueError(f"function missing: {path}:{name}")
    opening = s.index("{", m.end())
    depth, end = 1, opening + 1
    while depth:
        depth += (s[end] == "{") - (s[end] == "}")
        end += 1
    text = s[m.start():end]
    EXCERPTS[path + "::" + name] = {
        "path": path, "function": name, "line": s[:m.start()].count("\n") + 1,
        "end_line": s[:end].count("\n") + 1,
        "file_sha256": hashlib.sha256(s.encode()).hexdigest(),
        "text": text, "sha256": hashlib.sha256(text.encode()).hexdigest(),
    }
    return text


tape_path = "crates/mprove/src/memstages.rs"
shape_path = "crates/mprove/src/memshape256.rs"
mem_path = "crates/mprove/src/memwire256.rs"
router_path = "crates/mprove/src/memwire_stages256.rs"

tape_names = ["pubtab_positions", "sc_round_degs", "tape_sc_kinds", "tape_sc_tabs",
              "tape_sc_num_vars", "pow2_i_tab", "succ_delta_tab", "corner_delta_tab",
              "len_sel_tab", "len_zero_hi_tab", "pow2_64_tab", "i6_zero_tab",
              "i6_32_tab", "i0_delta_tab", "j_bit_tab", "lt4_tab"]
parts = ["#![allow(dead_code,unused_imports,unused_variables)]", "mod tape {",
         "use mprove::memstages::*; use mfield::{K,tower256::F256}; use mhash::Transcript;"]
parts += [function(tape_path, n) for n in tape_names]
parts += [r'''
pub fn degrees(kinds: &[Vec<FacKind>], n: usize) -> Vec<usize> {
    sc_round_degs(kinds,n,n,&[])
}
pub fn rows(lt:usize,lq:usize,alloc:usize) -> Vec<Vec<usize>> {
    let st = TapeStage::new(lt as u32,lq as u32,1usize<<lq);
    let kinds=tape_sc_kinds(&st,alloc,9999);
    let mut tr=Transcript::new("ledger-d-shape-only");
    (0..9).map(|i| {
        let tabs=tape_sc_tabs(i,&st,alloc,1usize<<lq,&mut tr);
        let n=tape_sc_num_vars(i,&st,alloc);
        sc_round_degs(&kinds[i],n,n,&tabs)
    }).collect()
}
}
mod mem {
use mprove::memshape256::*;
''']
parts += [function(shape_path, "round_degree")]
parts += [function(mem_path, n) for n in ["ph_expand", "ph_j", "i2_inst_v", "i3_inst_v", "i1_inst_v", "bitbind_inst_v"]]
parts += [r'''
pub fn rows(a:usize,d:usize,n:usize) -> Vec<Vec<usize>> {
    let r=vec![K::ZERO;n]; let k=vec![K::ZERO;a];
    [i2_inst_v(a,d,n,&r,K::ZERO),i3_inst_v(a,d,n,&r,K::ZERO),
     i1_inst_v(a,d,n,&k,K::ZERO),bitbind_inst_v(a,d,n,&r,K::ZERO)]
    .iter().map(|s|(0..s.num_vars).map(|v|round_degree(s,v)).collect()).collect()
}
pub fn degree(s: &SumcheckInstance) -> Vec<usize> {
    (0..s.num_vars).map(|v|round_degree(s,v)).collect()
}
}
mod router {
use mprove::memshape256::*;
''']
parts += [function(router_path, "ph")]
for name in ["shift_stage_verify", "store_stage_verify"]:
    f = function(router_path, name)
    start = f.index("let jj =")
    end = f.index("let rho = sc_verify_bound", start)
    inst = f[start:end].replace("proof.y_claim", "K::ZERO")
    parts += [f"pub fn {name}(n:usize)->Vec<usize>{{ let r_o=vec![K::ZERO;6];let r_j=vec![K::ZERO;n];let fj=vec![K::ZERO;n];let claim=K::ZERO; {inst} super::mem::degree(&inst) }}"]
parts += ["}", "mod shout {", "use mprove::memstages::*; use mfield::{K,tower256::F256}; use mhash::{dom,Transcript}; use mprove::wire::{put_u32,SectionReader};"]
parts += [source("crates/mprove/src/shout_stage.rs")]
parts += [r'''
pub fn rows(lt:usize,la:usize,lw:usize,pc_alloc:usize)->Vec<Vec<usize>> {
    let st=ShoutStage{lt,la,lw};
    let collision=collision_spec(&st,vec![],vec![],vec![F256::ZERO;lt],F256::ONE);
    let lookup=lookup_spec(&st,pc_alloc,lw,9997,9998,F256::ONE,
        &vec![F256::ONE;la],&vec![F256::ONE;1<<lw],vec![F256::ZERO;lt],None);
    [collision,lookup].iter().map(|s| {
        let kinds:Vec<_>=s.sc.products.iter().map(|p|p.iter().map(|f|f.kind.clone()).collect()).collect();
        super::tape::degrees(&kinds,s.sc.num_vars)
    }).collect()
}
}
fn main(){
    let args:Vec<usize>=std::env::args().skip(1).map(|v|v.parse().unwrap()).collect();
    let (lt,lq,ar,lw)=(args[0],args[1],args[2],args[3]);
    let layout=marith::layout::Layout::new(ar as u32,30,lt as u32);
    let seg=|id|layout.segs.iter().find(|s|s.id==id).unwrap().alloc.trailing_zeros() as usize;
    let alloc=seg(marith::layout::SegId::Tape);
    let pc_alloc=seg(marith::layout::SegId::Pc);
    let width=mvm::rom::RomRow::width_bits(ar as u32);
    let rom_log=(ar+width.next_power_of_two().trailing_zeros() as usize).max(13);
    let extra=mprove::c3::stage_extra_lens(lt as u32,lq as u32,ar as u32);
    let (ml,codes,l)=mprove::pcs::mosaic_layout_for(ar as u32,lt as u32,&extra).unwrap();
    let (dual,_,_)=mprove::protocol3::build_dual_relation(ar as u32,lt as u32).unwrap();
    println!("{{\"log_t\":{},\"log_output\":{},\"a_rom\":{},\"log_words_ram\":{},\"tape_alloc\":{},\"pc_alloc\":{},\"rom_width\":{},\"log_m\":{},\"mosaic_l\":{},\"component_count\":{},",lt,lq,ar,lw,alloc,pc_alloc,width,dual.log_m(),l,codes.len());
    println!("\"tape\":{:?},\"regs\":{:?},\"ram\":{:?},\"scan\":{:?},",tape::rows(lt,lq,alloc),mem::rows(6,2,lt),mem::rows(27,3,lt),mem::rows(1,1,lt));
    println!("\"shift\":{:?},\"store\":{:?},\"shout\":{:?},",router::shift_stage_verify(lt),router::store_stage_verify(lt),shout::rows(lt,ar,width.next_power_of_two().trailing_zeros() as usize,pc_alloc));
    print!("\"pcs\":[");
    for (i,n) in [l-7,rom_log-7,lw-1].iter().enumerate(){
        let p=mpcs::params::params_for_log_len(*n as u32);
        let ds:Vec<_>=p.dims.iter().map(|&(a,b)|vec![a,b]).collect();
        if i>0{print!(",");}
        print!("{{\"n\":{},\"dims\":{:?},\"partial_levels\":{},\"modeled_bytes\":{}}}",n,ds,mpcs::params::partial_levels(&p),mpcs::params::modeled_bytes_per_opening(&p));
    }
    println!("]}}");
}
''']
native = OUT / "shape-probe.rs"
native.write_text("\n".join(parts))
(OUT / "source-excerpts.json").write_text(json.dumps(EXCERPTS, indent=2) + "\n")
deps = ROOT / "target/release/deps"
command = [str(Path.home()/".cargo/bin/rustc"), "--edition=2021", "-O", "-Cpanic=abort", "-Awarnings", str(native),
           "-L", "dependency="+str(deps), "-o", str(OUT/"shape-probe")]
for crate in ["mprove", "mfield", "mhash", "msumcheck", "mpoly", "marith", "mvm", "mpcs", "mspartan"]:
    libs = list(deps.glob("lib" + crate + "-*.rlib"))
    if len(libs) != 1:
        raise ValueError(f"ambiguous or missing dependency {crate}: {libs}")
    command.extend(["--extern", crate+"="+str(libs[0])])
(OUT/"probe-compile-argv.json").write_text(json.dumps(command,indent=2)+"\n")
subprocess.run(command, check=True)
cases = [[6,3,6,7], [12,3,6,7], [20,3,6,7], [20,20,6,7],
         [20,20,16,16], [24,20,16,16], [20,0,6,7], [12,7,15,20]]
rows = []
for case in cases:
    argv = [str(OUT/"shape-probe"), *map(str, case)]
    result = subprocess.run(argv, check=True, capture_output=True, text=True)
    rows.append({"argv": argv, "dimensions": json.loads(result.stdout)})
(OUT/"native-shapes.json").write_text(json.dumps(rows,indent=2)+"\n")
print(f"NATIVE_SHAPES_OK cases={len(rows)} source_functions={len(EXCERPTS)}")
