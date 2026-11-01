#!/usr/bin/env python3
"""Specialize fixed message sizes and level bytes, never seed or digest data."""
from pathlib import Path
base = Path(__file__).resolve().parent / 'registers'
out = base.parent / 'specialized'
out.mkdir(exist_ok=True)
w = (base/'words.rs').read_text().replace(
    'pub fn hash_seed(seed: &[u32;8], prefix: &[u32;8], word8: u32, bitlen: u32)',
    'pub fn hash_seed<const WORD8: u32, const BITLEN: u32>(seed: &[u32;8], prefix: &[u32;8])'
).replace('= word8;', '= WORD8;').replace('= bitlen;', '= BITLEN;')
(out/'words.rs').write_text(w)
(out/'pair.S').write_bytes((base/'pair.S').read_bytes())
m = (base/'main.rs').read_text().replace(
    'words::hash_seed(&seed, &prefix, 0x80000000, 256)',
    'words::hash_seed::<0x80000000,256>(&seed, &prefix)')
start = m.index('    for i in 0..2 {')
end = m.index('    for i in 0..4 {', start)
body = m[start:end]
expanded = ''
for i in range(2):
    expanded += body.replace('for i in 0..2 {', '{').replace(
        'words::hash_seed(&seed, &prefix, (i << 24) | 0x00800000, 264)',
        f'words::hash_seed::<{(i<<24)|0x00800000},264>(&seed, &prefix)'
    ).replace('(input[0] >> i)', f'(input[0] >> {i})')
(out/'main.rs').write_text(m[:start]+expanded+m[end:])
