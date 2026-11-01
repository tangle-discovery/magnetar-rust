#!/usr/bin/env python3
"""Adjacent-round majority cache: change the state DAG and register lifetimes.

The sixteen message registers remain live. x10/x31 alternate holding a^b;
the next round consumes that register as b^c. Padding's table pointer moves
to dead message register x14. No seed or hash result is generated here.
"""
from pathlib import Path
import argparse
import json
import re

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
SOURCE = HERE / 'baseline'

def generate(out, corrupt=False, prefix_cache=False, split_pair=False, swap_pair=False):
    out.mkdir(parents=True, exist_ok=False)
    main = (SOURCE / 'main.rs').read_text().replace('../common/mod.rs', '../../../../../guests/src/common/mod.rs')
    words = (SOURCE / 'words.rs').read_text()
    if prefix_cache:
        words = words.replace('(a & b) | (c & (a | b))', 'b ^ ((a ^ b) & (b ^ c))')
    if split_pair:
        main = main.replace('        let mut pair = [0u32;16];\n', '')
        main = main.replace('        pair[..8].copy_from_slice(left);\n        pair[8..].copy_from_slice(right);\n        let mut state = words::compress_pair(&pair);', '        let state = words::compress_pair(left, right);')
        words = words.replace('fn merkle_pair_registers(out: *mut u32, message: *const u32);', 'fn merkle_pair_registers(out: *mut u32, left: *const u32, right: *const u32);')
        words = words.replace('pub fn compress_pair(m: &[u32;16])', 'pub fn compress_pair(left: &[u32;8], right: &[u32;8])')
        call = 'right.as_ptr(),left.as_ptr()' if swap_pair else 'left.as_ptr(),right.as_ptr()'
        words = words.replace('merkle_pair_registers(out.as_mut_ptr(),m.as_ptr())', f'merkle_pair_registers(out.as_mut_ptr(),{call})')
    (out / 'main.rs').write_text(main)
    (out / 'words.rs').write_text(words)
    text = (SOURCE / 'pair.S').read_text()
    assert text.count('x31') == 12
    text = text.replace('x31', 'x14')
    for marker in ['# round 0\n', '.Lmerkle_padding_loop:\n', '# seed round 9\n']:
        assert text.count(marker) == 1
        # x22..x29 are a..h at all three entry points. Initialization goes
        # outside the padding loop, whose eight-round body preserves parity.
        init = 'xor x10, x23, x24\n'
        text = text.replace(marker, init + marker)
    pattern = re.compile(r'xor x3, (x\d+), (x\d+)\nand x4, \1, \2\nand x3, x3, (x\d+)\nxor x3, x3, x4')
    n = 0
    def replace(m):
        nonlocal n
        prev, cur = ('x10', 'x31') if n % 2 == 0 else ('x31', 'x10')
        a, b, c = m.groups()
        # 64 pair rounds and 8 padding rounds both restore cache parity.
        n += 1
        return f'xor {cur}, {a}, {b}\nand x3, {cur}, {prev}\nxor x3, x3, {c if corrupt else b}'
    text = pattern.sub(replace, text)
    assert n == 127, n
    if split_pair:
        head, tail = text.split('# round 0', 1)
        head = head.replace('addi x30, a1, 0', 'addi x30, a1, 0\naddi x31, a2, 0')
        w = [f'x{i}' for i in [5,6,7,8,9,11,12,13,14,15,16,17,18,19,20,21]]
        for i in range(8,16):
            old = f'lw {w[i]}, {4*i}(x30)'
            assert head.count(old) == 1
            head = head.replace(old, f'lw {w[i]}, {4*(i-8)}(x31)')
        text = head + '# round 0' + tail
    (out / 'pair.S').write_text(text)
    (out / 'generation.json').write_text(json.dumps({'family':'adjacent-round-majority-cache','static_sites':n,'corrupt':corrupt,'state_cache_registers':['x10','x31'],'padding_pointer':'x14','message_registers':16,'unchanged_sigma':True,'prefix_cache':prefix_cache,'split_pair':split_pair,'swap_pair_canary':swap_pair},indent=2)+'\n')

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--corrupt', action='store_true')
    ap.add_argument('--prefix-cache', action='store_true')
    ap.add_argument('--split-pair', action='store_true')
    ap.add_argument('--swap-pair', action='store_true')
    a = ap.parse_args()
    assert not a.swap_pair or a.split_pair
    generate(a.out, a.corrupt, a.prefix_cache, a.split_pair, a.swap_pair)
