#!/usr/bin/env python3
"""Two arbitrary SHA siblings packed into independent RV64I 32-bit lanes."""
from pathlib import Path
import re,json
HERE=Path(__file__).resolve().parent; BASE=HERE/'rotated-dag'; OUT=HERE/'packed';OUT.mkdir(exist_ok=True)
text=(BASE/'words.rs').read_text()
k=[int(v,16) for v in re.search(r'static K: \[u32;128\] = \[(.*?)\];',text,re.S)[1].split(',')][:64]
helper='''
// PACK32 carries are corrected explicitly: subtract the low-lane overflow
// from the high lane after the full64 sum. These are ordinary RV64I ops.
#[inline(always)] fn packed_add(a:u64,b:u64)->u64 {
    let out:u64;
    unsafe { core::arch::asm!(
        "addw {lo}, {a}, {b}", "addiw {alow}, {a}, 0",
        "sltu {carry}, {lo}, {alow}", "slli {carry}, {carry}, 32",
        "add {result}, {a}, {b}", "sub {result}, {result}, {carry}",
        a=in(reg)a,b=in(reg)b,lo=out(reg)_,alow=out(reg)_,
        carry=out(reg)_,result=out(reg)out, options(pure,nomem,nostack)); }
    out
}
#[inline(always)] fn packed_rr(x:u64,n:u32)->u64 {
    let mask = (0xffffffffu64>>n) | ((0xffffffffu64>>n)<<32);
    ((x>>n)&mask) | ((x<<(32-n))&!mask)
}
#[inline(always)] fn packed_shr(x:u64,n:u32)->u64 {
    let mask = (0xffffffffu64>>n) | ((0xffffffffu64>>n)<<32);
    (x>>n)&mask
}
#[inline(always)] fn ps0(x:u64)->u64 { packed_rr(x,7)^packed_rr(x,18)^packed_shr(x,3) }
#[inline(always)] fn ps1(x:u64)->u64 { packed_rr(x,17)^packed_rr(x,19)^packed_shr(x,10) }
#[inline(always)] fn pS0(x:u64)->u64 { packed_rr(x,2)^packed_rr(x,13)^packed_rr(x,22) }
#[inline(always)] fn pS1(x:u64)->u64 { packed_rr(x,6)^packed_rr(x,11)^packed_rr(x,25) }
#[inline(always)] fn pack_same(x:u32)->u64 {
    let out:u64;
    unsafe { core::arch::asm!("slli {out}, {src}, 32", "srli {tmp}, {out}, 32", "or {out}, {out}, {tmp}", src=in(reg)x, out=out(reg)out, tmp=out(reg)_, options(pure,nomem,nostack)); }
    out
}
#[link_section=".rodata.packed"] static PACKED_K:[u64;64] = [
'''+','.join(f'0x{v:08x}{v:08x}' for v in k)+'''];
#[inline(never)]
pub fn hash_siblings(seed:&[u32;8],prefix:&[u32;8])->[[u32;8];2] {
'''
lines=[helper]
for i in range(16):lines.append(f'let mut w{i} = '+(f'pack_same(seed[{i}])' if i<8 else '0x0180000000800000u64' if i==8 else 'pack_same(264)' if i==15 else '0u64')+';')
lines.append('let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h] = [pack_same(prefix[0]),pack_same(prefix[1]),pack_same(prefix[2]),pack_same(prefix[3]),pack_same(prefix[4]),pack_same(prefix[5]),pack_same(prefix[6]),pack_same(prefix[7])];')
zero=set(range(9,15))
for t in range(8,64):
    if t>=16:
        q,x,y,j=t%16,(t-15)%16,(t-2)%16,(t-7)%16
        terms=[] if q in zero else [f'w{q}']
        for idx,fn in [(x,'ps0'),(j,None),(y,'ps1')]:
            if idx not in zero:terms.append(f'{fn}(w{idx})' if fn else f'w{idx}')
        expr=terms[0]
        for v in terms[1:]:expr=f'packed_add({expr},{v})'
        lines.append(f'w{q} = {expr};');zero.discard(q)
    expr='packed_add(h,pS1(e))'
    expr=f'packed_add({expr}, g ^ (e & (f ^ g)))'
    expr=f'packed_add({expr},unsafe {{ core::ptr::read_volatile(PACKED_K.as_ptr().add({t})) }})'
    if t%16 not in zero:expr=f'packed_add({expr},w{t%16})'
    lines += [f'let t = {expr};','let u = packed_add(pS0(a), (a&b) | (c&(a|b)));','h=g;g=f;f=e;e=packed_add(d,t);d=c;c=b;b=a;a=packed_add(t,u);']
lines+=['let s = [a,b,c,d,e,f,g,h];','let mut out = [[0u32;8];2];','for i in 0..8 { let r=packed_add(s[i],pack_same(IV[i])); out[0][i]=r as u32; out[1][i]=(r>>32) as u32; }','out','}']
(OUT/'words.rs').write_text(text+'\n'+'\n'.join(lines)+'\n')
text=(BASE/'main.rs').read_text().replace('    let mut h = words::hash_seed(&seed, &prefix, 0x80000000, 256);','    let siblings = words::hash_siblings(&seed, &prefix);\n    let mut h = words::hash_seed(&seed, &prefix, 0x80000000, 256);').replace('let s = words::hash_seed(&seed, &prefix, (i << 24) | 0x00800000, 264);','let s = siblings[i as usize];')
(OUT/'main.rs').write_text(text);(OUT/'pair.S').write_bytes((BASE/'pair.S').read_bytes())
print(OUT)
