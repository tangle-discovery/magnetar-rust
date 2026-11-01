#!/usr/bin/env python3
"""Executable cross-round column-parity basis discriminator.

Replace one lane per column with that column's five-lane XOR. This is an
invertible GF(2) linear basis change. In this basis theta's column parity
is already present. Generate all five D words before destroying those
coordinates, decode the replaced lanes, rotate/pi/chi, and encode again.
The identity basis and a deliberately omitted inverse are retained controls.
The production guest is never overwritten by this experiment.
"""
import argparse, json, pathlib

D = pathlib.Path(__file__).resolve().parent
ap = argparse.ArgumentParser()
ap.add_argument('--row', type=int, default=4, choices=range(5))
ap.add_argument('--columns', type=int, default=31, choices=range(32))
ap.add_argument('--degraded', action='store_true')
args = ap.parse_args()
text = (D.parent/'continuation/gen-final.py').read_text()
text = text.replace("OUT = Path(__file__).resolve().parent / 'final-main.rs'",
                    "OUT = Path(__file__).resolve().parent / 'basis-main.rs'")
if args.columns == 0:
    ns = {'__file__':str(D/'generated-parity-generator.py')}
    exec(compile(text, 'identity-generator', 'exec'), ns)
    print(json.dumps({'basis':'identity','row':args.row,'columns':0,
                      'logical':ns['sim'].ops,'source':str(ns['OUT'])}))
    raise SystemExit(0)
text = text.replace("got = [v ^ (MASK if k in COMPLEMENT else 0) for k, v in enumerate(lane_state())]",
'''vals = lane_state()
    if BASIS_ACTIVE:
        for x in BASIS_COLS:
            vals[x+5*BASIS_ROW] ^= vals[x+5*((BASIS_ROW+1)%5)] ^ vals[x+5*((BASIS_ROW+2)%5)] ^ vals[x+5*((BASIS_ROW+3)%5)] ^ vals[x+5*((BASIS_ROW+4)%5)]
    got = [v ^ (MASK if k in COMPLEMENT else 0) for k, v in enumerate(vals)]''')
text = text.replace('round0()\ncheck(0, state)',
'''BASIS_ROW = ARGS.row
BASIS_COLS = [x for x in range(5) if (ARGS.columns>>x)&1]
BASIS_ACTIVE = False
def basis_convert():
    for x in BASIS_COLS:
        dest = LOC[x+5*BASIS_ROW]
        for y in range(5):
            if y != BASIS_ROW: emit(f'xor {dest}, {dest}, {LOC[x+5*y]}')

round0()
basis_convert()
BASIS_ACTIVE = True
check(0, state)''')
start = text.index('# ---- rounds 1..23;')
end = text.index('# ---- epilogue:', start)
text = text[:start] + '''# ---- cross-round basis transition; D uses encoded parities directly.
for rnd in range(1,24):
    ROT_SCR = SCR
    c = {}
    for x in range(5):
        if x in BASIS_COLS:
            c[x] = LOC[x+5*BASIS_ROW]
        else:
            c[x] = HOMES[x]
            emit(f'xor {c[x]}, {LOC[x]}, {LOC[x+5]}')
            for y in range(2,5): emit(f'xor {c[x]}, {c[x]}, {LOC[x+5*y]}')
    # For partial bases, D cannot overwrite a still-live C. Use zero RAM
    # for D outputs, retaining those costs in the native discriminator.
    # The all-five-column basis has five free homes and needs no spills.
    if len(BASIS_COLS) == 5:
        for x in range(5):
            emit(f'rori {HOMES[x]}, {c[(x+1)%5]}, 63')
            emit(f'xor {HOMES[x]}, {HOMES[x]}, {c[(x+4)%5]}')
    else:
        for x in range(5):
            # x7 is rotate scratch, so use a free RAM-backed temporary.
            # Retain C at 1104..1136 to permit sequential D materialization.
            emit(f'sd {c[x]}, {1104+8*x}(x0)')
        for x in range(5):
            emit(f'ld {HOMES[x]}, {1104+8*((x+1)%5)}(x0)')
            emit(f'rori {HOMES[x]}, {HOMES[x]}, 63')
            emit(f'ld {SCR}, {1104+8*((x+4)%5)}(x0)')
            emit(f'xor {HOMES[x]}, {HOMES[x]}, {SCR}')
    if not ARGS.degraded: basis_convert()
    BASIS_ACTIVE = False
    old_loc = LOC.copy()
    for x in range(5):
        for y in range(5):
            lane=x+5*y; reg=old_loc[lane]
            emit(f'xor {reg}, {reg}, {HOMES[x]}')
            amt=(64-rot_of(lane))%64
            if amt: emit(f'rori {reg}, {reg}, {amt}')
    LOC = {inv[v]:old_loc[v] for v in range(25)}
    chi(after_linear(COMPLEMENT))
    iota(rnd)
    if rnd < 23:
        basis_convert()
        BASIS_ACTIVE = True
    check(rnd,state)
    state=ref_round(state,rnd)

''' + text[end:]
ns = {'__file__':str(D/'generated-parity-generator.py'), 'ARGS':args}
exec(compile(text, 'generated-parity-generator', 'exec'), ns)
print(json.dumps({'basis':'column-parity replacement','row':args.row,
                  'columns':args.columns,'logical':ns['sim'].ops,
                  'inverse_omitted':args.degraded,'source':str(ns['OUT'])}))
