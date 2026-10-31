#!/usr/bin/env python3
"""Exact source/workload/native-binary bound proof accounting; never estimates."""
import argparse, hashlib, json, pathlib, platform, struct

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def u32(b, offset):
    return struct.unpack_from('<I', b, offset)[0]

def shout(b):
    n = u32(b, 0)
    at, rows = 4, []
    for i in range(n):
        size = u32(b, at)
        at += 4
        sc = b[at:at + size]
        assert len(sc) == size
        p, coeffs, degrees = 4, 0, []
        for _ in range(u32(sc, 0)):
            m = u32(sc, p)
            p += 4 + 32 * m
            coeffs += m
            degrees.append(m - 1)
        finals = u32(sc, p)
        p += 4 + 32 * finals
        assert p == size
        rows.append(dict(stage=f'H{i + 1}', bytes=size, rounds=len(degrees),
                         degrees=degrees, coefficient_fields=coeffs, final_fields=finals,
                         scalar_bytes=32 * (coeffs + finals), framing_bytes=size-32*(coeffs+finals)))
        at += size
    assert at == len(b)
    assert 4 + sum(4 + r['bytes'] for r in rows) == len(b)
    return rows

def measure(directory, source, program):
    directory = pathlib.Path(directory)
    proof = (directory / 'proof.bin').read_bytes()
    assert proof[:4] == b'MAGP'
    names = ['VS', 'TwistRegs', 'TwistRam', 'Tape', 'TapeScan', 'State', 'Shift', 'Store', 'Shout', 'Mosaic']
    at, sections = 16, {}
    shout_rows = []
    for name in names:
        n = u32(proof, at)
        at += 4
        body = proof[at:at+n]
        assert len(body) == n
        sections[name] = n
        if name == 'Shout':
            shout_rows = shout(body)
        at += n
    assert at == len(proof)
    assert 16 + 4*len(names) + sum(sections.values()) == len(proof)
    return dict(source=source, program_sha256=digest(program), seed_sha256=digest(directory/'seed.bin'),
                public=json.loads((directory/'public.json').read_text()),
                native_binary_sha256={b:digest(directory/b) for b in ['magnetar-preprocess','magnetar-prove','magnetar-verify']},
                requested_cycles=4096, actual_log_t=u32(proof,8), retired=u32(proof,12),
                proof_bytes=len(proof), proof_sha256=hashlib.sha256(proof).hexdigest(),
                sections=sections, shout=shout_rows, codec_field_bytes=32,
                header_bytes=16, section_frame_bytes=40)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--before',required=True)
    p.add_argument('--after',required=True)
    p.add_argument('--source-before',required=True)
    p.add_argument('--source-after',required=True)
    p.add_argument('--program',type=pathlib.Path,required=True)
    a=p.parse_args()
    before=measure(a.before,a.source_before,a.program)
    after=measure(a.after,a.source_after,a.program)
    for key in ['program_sha256','seed_sha256','public','requested_cycles','actual_log_t','retired']:
        assert before[key] == after[key], key
    delta=after['proof_bytes']-before['proof_bytes']
    ds={k:after['sections'][k]-before['sections'][k] for k in before['sections']}
    assert sum(ds.values()) == delta
    report=dict(kind='source-bound-native-proof-bytes',hardware=platform.platform(),
                before=before,after=after,delta_bytes=delta,section_deltas=ds,
                note='Unsafe-baseline diagnostic: security_bits remains0; no whole-system120-bit claim.')
    print(json.dumps(report,indent=2,sort_keys=True))
if __name__=='__main__':
    main()
