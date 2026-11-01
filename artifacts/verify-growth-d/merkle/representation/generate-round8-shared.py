#!/usr/bin/env python3
"""Share round8's runtime state DAG across all three seed hashes."""
from pathlib import Path
HERE=Path(__file__).resolve().parent
s=(HERE/'generate-rotated.py').read_text()
s=s.replace("OUT = HERE / 'rotated-dag'", "OUT = HERE / 'round8-shared'")
s=s.replace('for t in range(8,64):','for t in range(9,64):')
needle="    for i,r in enumerate(S): emit(f'lw {r}, {4*i}(a2)')"
assert s.count(needle)==1
s=s.replace(needle,needle+"\n    emit(f'addw {S[0]}, {S[0]}, a3\\naddw {S[4]}, {S[4]}, a3')")
# Execute the same clean-room generator with its own __file__ mount.
exec(compile(s,str(HERE/'generate-round8-shared.py'),'exec'),{'__file__':str(HERE/'generate-round8-shared.py'),'__name__':'__main__'})
p=HERE/'round8-shared/words.rs';text=p.read_text()
old='[a,b,c,d,e,f,g,z]\n}'
assert text.count(old)==1
new='''// All three hashes share this round's runtime T1 without W8 and T2.
let shared_t = z.wrapping_add(sigma1(e)).wrapping_add(g ^ (e & (f ^ g))).wrapping_add(unsafe { core::ptr::read_volatile(K.as_ptr().add(8)) });
let shared_u = sigma0(a).wrapping_add((a & b) | (c & (a | b)));
// Assembly adds each runtime W8 to positions0 and4 before round9.
[shared_t.wrapping_add(shared_u),a,b,c,d.wrapping_add(shared_t),e,f,g]
}'''
p.write_text(text.replace(old,new))
