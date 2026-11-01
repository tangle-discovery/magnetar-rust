#!/usr/bin/env python3
"""Read-only source-derived geometry. Sizes are MODEL until proof-bound.

The sources in source/ are frozen at freeze.json's commit. No protocol,
field, transcript, or PCS implementation is changed by this diagnostic.
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

def ceil_log(x):
    return (max(1, x) - 1).bit_length()

def tape_shape(lt, lq, alloc=7):
    assert lt >= 1 and 0 <= lq <= 20
    # Each tuple is (variable block width, individual degree). Derived from
    # tape_sc_kinds + tape_sc_tabs + sc_round_degs, frozen verbatim nearby.
    blocks = [
        [(lt, 2), (5, 2)],
        [(lt, 3), (5, 4), (5, 3)],
        [(lt, 2), (5 + alloc, 3)],
        [(lq, 2), (3 + lt, lq + 1), (4, 2)],
        [(lq, 3), (3, 2), (3 + lt, lq + 3), (4, 2)],
        [(lt + 3, 2), (1, 2 if lq else 1), (5, 3)],
        [(lt + 3, 3), (5, 4), (5, 3)],
        [(lt, 3), (4, 2), (5, 2)],
        [(lt + 6, 2)],
    ]
    finals = [12, 22, 9, lq + 6, 2 * lq + 12, 9 * lq + 9, 22, 22, 20]
    names = ['S1v', 'S1c', 'S1t', 'S2n', 'S3n', 'S4b', 'S4c', 'S6', 'S7']
    rows = []
    for name, bs, nf in zip(names, blocks, finals):
        degrees = [d for n, d in bs for _ in range(n)]
        nr = len(degrees)
        coeffs = sum(d + 1 for d in degrees)
        # A u32 frame, rounds u32, one coefficient-count u32 per round,
        # terminal-count u32. Scalars and coefficients are all full F256.
        framing = 12 + 4 * nr
        payload = 32 * (coeffs + nf)
        rows.append(dict(name=name, rounds=nr, degrees=degrees,
                         degree_sum=sum(degrees), coefficients=coeffs,
                         finals=nf, framing_bytes=framing,
                         F256_bytes=payload, total_bytes=framing + payload))
    return dict(classification='DESIGN/MODEL: source-derived codec shape',
                log_t=lt, log_output=lq, tape_alloc=alloc,
                d4_F256_bytes=32, sumcheck_count_u32_bytes=4,
                rounds=sum(r['rounds'] for r in rows),
                degree_sum=sum(r['degree_sum'] for r in rows),
                finals=sum(finals), sumchecks=rows,
                framing_bytes=4 + sum(r['framing_bytes'] for r in rows),
                F256_bytes=32 + sum(r['F256_bytes'] for r in rows),
                total_bytes=36 + sum(r['total_bytes'] for r in rows))

def schedules(n):
    def extend(dims):
        for nu in range(3, 6):
            mu = dims[-1][0] - nu
            dd = dims + [(mu, nu)]
            if mu <= 15:
                yield dd
            else:
                yield from extend(dd)
    for nu0 in range(6, 9):
        if nu0 > n:
            continue
        mu0 = n - nu0
        for dims in ([[(mu0, nu0)]] if mu0 <= 12 else extend([(mu0, nu0)])):
            if len(dims) <= (4 if n >= 34 else 3):
                yield dims

def opening_cost(dims, queries=149, log_inv_rate=3, terminal=True):
    levels = []
    for i, (mu, nu) in enumerate(dims):
        q = min(queries, 1 << (mu + log_inv_rate))
        cols = 1 << (nu + (i > 0))
        levels.append(dict(level=i, mu=mu, nu=nu, queries=q,
                           leaf_count=1 << (mu + log_inv_rate),
                           columns_F128=cols, row_bytes=q * cols * 16,
                           path_depth=mu + log_inv_rate,
                           path_bytes=q * (mu + log_inv_rate) * 32))
    totals = dict(opened_rows_F128=sum(l['row_bytes'] for l in levels),
                  merkle_paths=sum(l['path_bytes'] for l in levels),
                  folded_roots=32 * (len(dims) - 1),
                  sumcheck_F256=3 * 32 * dims[0][0],
                  terminal_oracle_F256=(32 << dims[-1][0]) if terminal else 0,
                  final_w_F256=32)
    return dict(dims=[list(d) for d in dims], queries=queries,
                log_inv_rate=log_inv_rate, levels=levels,
                codec_bytes=totals, total_bytes=sum(totals.values()))

def params(n):
    assert 6 <= n <= 36
    dims = min(schedules(n), key=lambda d: (opening_cost(d)['total_bytes'], d))
    return dict(n=n, **opening_cost(dims))

def extra_lens(lt, lq, a_rom):
    tape = [(101, lt+5), (102, lt+5), (110, lt+5), (111, lt+5),
            (105, lt+6), (106, lq+3), (108, lt+4), (112, lt+8),
            (113, lt+6), (114, lt+6)] + [(120+k, lt+4) for k in range(lq)]
    names = ['OFF', 'OFFS', 'LF5', 'CL', 'PB8', 'Q8', 'LH', 'CJ', 'OFFW', 'OFFSW']
    out = [(name, code, ll, 'tape') for name, (code, ll) in zip(names, tape[:10])]
    out += [(f'EQM_{k}', code, ll, 'tape') for k, (code, ll) in enumerate(tape[10:])]
    out += [('OHF', 109, lt+a_rom, 'fetch')]
    out += [(f'OH_REG_{s}_{k}', 110+s*2+k, lt+3, 'register')
            for s in range(3) for k in range(2)]
    out += [('INC_REGS', 122, lt+6, 'register')]
    out += [(f'OH_RAM_{s}_{k}', 124+s*3+k, lt+9, 'RAM')
            for s in range(2) for k in range(3)]
    out += [('INC_RAM', 123, lt+6, 'RAM')]
    out += [('OH_SCAN_READ', 124, lt+1, 'scan'),
            ('OH_SCAN_WRITE', 125, lt+1, 'scan'), ('INC_SCAN', 150, lt+6, 'scan')]
    return out

def registry(lt, lq, a_rom=6, log_words_ram=7, cols_rom=None):
    # EXACT production Layout::new(a_rom,30,lt), including currently
    # committed virtual segments. This is not a proposed virtual discharge.
    widths = [a_rom,214+2*a_rom,64,64,64,64,30,64,64,
              a_rom+33,a_rom+33,1743,48,128,5,69,a_rom+33]
    names = ['pc','fetch','rs1v','rs2v','rdv','ram_r','ram_wa','ram_wv',
             'shift_out','state_in','state_out','alu','flags','store_copy',
             'lowbits','tape','inc.state']
    pinned = {0,1,6,9,10,15,16}
    cursor=0
    segments=[]
    components=[]
    for code, (name, w) in enumerate(zip(names, widths)):
        alloc=1 << ceil_log(w)
        gran=alloc if code in pinned or alloc <= 128 else 128
        base=((cursor+gran-1)//gran)*gran
        end=base+(alloc if code in pinned else w)
        segments.append(dict(code=code,name=name,width=w,alloc=alloc,base=base,
                             owned_columns=end-base,pinned=code in pinned,
                             virtual=code<11))
        p=base
        while p < end:
            k=0
            while p % (1 << (k+1)) == 0 and p+(1 << (k+1)) <= end:
                k+=1
            components.append(dict(name=name,code=code,log_len=lt+k,
                                   origin='segment',W_first_column=p,
                                   used_columns=max(0,min(p+(1<<k),base+w)-p)))
            p+=1 << k
        cursor=end
    total_cols=1 << ceil_log(cursor)
    for name,code,ll,origin in extra_lens(lt,lq,a_rom):
        components.append(dict(name=name,code=code,log_len=ll,origin=origin))
    l=max(lt+ceil_log(total_cols), max(c['log_len'] for c in components))
    volume=sum(1 << c['log_len'] for c in components)
    while volume > (1 << l):
        l+=1
    # Equivalent canonical decreasing-size/first-free suffix assignment.
    # Blocks are dyadic and decreasing, so the first free aligned position
    # is the accumulated volume of the previous (larger/equal) blocks.
    offset=0
    for i in sorted(range(len(components)), key=lambda i:(-components[i]['log_len'],i)):
        c=components[i];ll=c['log_len'];assert offset % (1 << ll)==0
        c.update(component_index=i,volume_bits=1<<ll,packed_storage_bytes=(1<<ll)//8,
                 block_start=offset,block_end=offset+(1<<ll),suffix=offset>>ll,
                 suffix_len=l-ll)
        offset+=1 << ll
    collisions=[]
    for i,a in enumerate(components):
        for b in components[:i]:
            if a['code']==b['code']:
                collisions.append(dict(code=a['code'],a=[a['name'],a['log_len']],
                                       b=[b['name'],b['log_len']],
                                       ambiguous_key=a['log_len']==b['log_len']))
    if cols_rom is None:
        cols_rom=214+2*a_rom
    rom_bits=max(13,a_rom+ceil_log(cols_rom))
    return dict(classification='DESIGN/MODEL: source-derived registry',log_t=lt,
                log_output=lq,a_rom=a_rom,proof_RAM_address_bits=30,
                full_ABI_certified=False,W_total_columns=total_cols,
                W_owned_columns=sum(s['owned_columns'] for s in segments),
                W_used_columns=sum(widths),segments=segments,components=components,
                components_count=len(components),component_volume_bits=volume,
                G_log_bits=l,G_capacity_bits=1<<l,G_zero_padding_bits=(1<<l)-volume,
                packed_G_F128_slots=1<<(l-7),packed_G_bytes=1<<(l-3),
                G_opening=params(l-7),ROM_opening=params(rom_bits-7),
                RAM0_opening=params(log_words_ram-1),code_collisions=collisions,
                leaf_interface='(component_index, code, log_len, suffix_len, suffix); point LSB-first local coordinates then Boolean suffix')

if __name__=='__main__':
    print(json.dumps(dict(tape=tape_shape(16,3),registry=registry(16,3)),indent=2))
