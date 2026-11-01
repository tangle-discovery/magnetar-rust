#!/usr/bin/env python3
"""Materialize a tying cross-round XOR shear from synth-linear.py.

U0=A0 xor A5 saves one theta parity XOR. The next theta decodes A0 by
XORing U0 with the already-updated A5. Its encoder costs one XOR per
boundary. All input values remain runtime dependent, including U0.
"""
import pathlib
D=pathlib.Path(__file__).resolve().parent
s=(D.parent/'continuation/gen-final.py').read_text()
s=s.replace("OUT = Path(__file__).resolve().parent / 'final-main.rs'",
            "OUT = Path(__file__).resolve().parent / 'shear-main.rs'")
s=s.replace("got = [v ^ (MASK if k in COMPLEMENT else 0) for k, v in enumerate(lane_state())]",'''vals = lane_state()
    if BASIS_ACTIVE: vals[0] ^= vals[5]
    got = [v ^ (MASK if k in COMPLEMENT else 0) for k, v in enumerate(vals)]''')
s=s.replace('round0()\ncheck(0, state)',
'''BASIS_ACTIVE = False
round0()
emit(f'xor {LOC[0]}, {LOC[0]}, {LOC[5]}')
BASIS_ACTIVE = True
check(0, state)''')
s=s.replace("emit(f'xor {h}, {LOC[x]}, {LOC[x+5]}')\n        for y in range(2,5):emit(f'xor {h}, {h}, {LOC[x+5*y]}')",
'''if x == 0:
            emit(f'xor {h}, {LOC[x]}, {LOC[x+10]}')
            for y in range(3,5): emit(f'xor {h}, {h}, {LOC[x+5*y]}')
        else:
            emit(f'xor {h}, {LOC[x]}, {LOC[x+5]}')
            for y in range(2,5): emit(f'xor {h}, {h}, {LOC[x+5*y]}')''')
s=s.replace("for y in range(5):\n            lane=col+5*y; reg=old_loc[lane]\n            emit(f'xor {reg}, {reg}, {dst}')\n            amt=(64-rot_of(lane))%64\n            if amt:emit(f'rori {reg}, {reg}, {amt}')",
'''if col == 0:
            emit(f'xor {old_loc[5]}, {old_loc[5]}, {dst}')
            emit(f'xor {old_loc[0]}, {old_loc[0]}, {old_loc[5]}')
            # A0 has rotation zero. A5 must remain unrotated until decode.
            amt=(64-rot_of(5))%64
            emit(f'rori {old_loc[5]}, {old_loc[5]}, {amt}')
            ys=range(2,5)
        else: ys=range(5)
        for y in ys:
            lane=col+5*y; reg=old_loc[lane]
            emit(f'xor {reg}, {reg}, {dst}')
            amt=(64-rot_of(lane))%64
            if amt: emit(f'rori {reg}, {reg}, {amt}')''')
s=s.replace("iota(rnd)\n    check(rnd,state)",
'''iota(rnd)
    BASIS_ACTIVE = rnd < 23
    if BASIS_ACTIVE: emit(f'xor {LOC[0]}, {LOC[0]}, {LOC[5]}')
    check(rnd,state)''')
ns={'__file__':str(D/'generated-shear-generator.py')}
exec(compile(s,'generated-shear-generator','exec'),ns)
