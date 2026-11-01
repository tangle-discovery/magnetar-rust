#!/usr/bin/env python3
"""Memoize the small-Sigma pair at each schedule DAG node, not seed outputs.

For a64-word SHA256 schedule, sigma0 needs words1..48 and sigma1 needs
words14..61. The overlap14..48 has35 words. W uses a16-word ring;
sigma0's last use is15 steps later and sigma1's is2 steps later.
"""
from pathlib import Path
HERE=Path(__file__).resolve().parent
source=(HERE.parent/'wide-word/word_sha.rs').read_text()
start=source.index('macro_rules! extend {')
end=source.index('#[inline(never)]\npub fn compress(',start)
new='''// The two small-Sigmas share one input duplication when both are needed.
#[inline(always)]
fn small_both(x:u32)->[u32;2] {
    let d=wide(x);
    [((d>>7)^(d>>18)^((x>>3) as u64)) as u32,
     ((d>>17)^(d>>19)^((x>>10) as u64)) as u32]
}
macro_rules! extend {
    ($w:ident,$z0:ident,$z1:ident,$i:literal) => {{
        let next=$w[$i&15]
            .wrapping_add($z0[($i+1)&15])
            .wrapping_add($w[($i+9)&15])
            .wrapping_add($z1[$i&1]);
        $w[$i&15]=next;
        if $i<=48 {
            let pair=small_both(next);
            $z0[$i&15]=pair[0]; $z1[$i&1]=pair[1];
        } else if $i<=61 {$z1[$i&1]=small1(next);}
    }};
}
'''
init='    let mut z0=[0u32;16]; let mut z1=[0u32;2];\n'
for i in range(1,14):
    init+=f'    z0[{i}]=small0(w[{i}]);\n'
for i in [14,15]:
    init+=f'    {{let s=small_both(w[{i}]);z0[{i}]=s[0];z1[{i&1}]=s[1];}}\n'
s=source[:start]+new+source[end:]
s=s.replace('    let mut w=block;\n','    let mut w=block;\n'+init)
s=s.replace('w[8]=word8; w[15]=bits;\n','w[8]=word8; w[15]=bits;\n'+init)
s=s.replace('extend!(w,','extend!(w,z0,z1,')
(HERE/'word_sha.rs').write_text(s)
main=(HERE.parent/'wide-word/main.rs').read_text()
(HERE/'main.rs').write_text(main)
print('SIGMA_CACHE_SOURCE_GENERATED')
