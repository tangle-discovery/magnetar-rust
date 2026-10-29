#!/usr/bin/env python3
"""witness-diet geometry instrument (s13).

Exact emulation of the committed-G mosaic geometry from the layout registry:
  marith::layout::Layout::new  (segment placement, registry v2)
  Layout::seg_subcubes         (greedy aligned decomposition)
  mprove pcs::mosaic_layout_for (component lens + l search)
  mpcs::mosaic::with_log_len    (greedy suffix assignment)

Pure arithmetic, no repo build. Every number the audit page cites comes from
here; the first Beelink run pins it against the binary's own [c3-geom] /
GDBG prints (w_vars, comps, sum 2^li, l).

Usage: python3 geom.py [--diet <name>]
"""
import sys

A_RAM = 30
# [DIET#2] tracks mvm RomRow::width_bits / marith FETCH_FIXED_W: 178+2a
# (through DIET#1b) -> 214+2a (+36 pre-decoded one-hots riding the public
# ROM row; the fetch pinned subcube stays 256 at a<=21).
FETCH_FIXED_W = 214
# [DIET#1b] tracks marith ALU_WIDTH: 6257 (rc5) -> 2161 (DIET#1, rc6)
# -> 1863 (DIET#1b: -299 product temps +1 RSELG gate bit) -> 1743 (DIET#2:
# the 120 instruction-derived one-hot decode bits moved to the ROM row).
ALU_WIDTH = 1743
FLAGS_WIDTH = 48

# (name, exact_width_fn(a_rom), pinned)
# [repr stage 2] the `tape` segment is RETIRED; lowbits gains the third width
# bit (emit widths 1..8); the state family carries lambda(20) + H(64).
SEGS = [
    ("pc", lambda a: a, True),
    ("fetch", lambda a: FETCH_FIXED_W + 2 * a, True),
    ("rs1v", lambda a: 64, False),
    ("rs2v", lambda a: 64, False),
    ("rdv", lambda a: 64, False),
    ("ram_r", lambda a: 64, False),
    ("ram_wa", lambda a: A_RAM, True),
    ("ram_wv", lambda a: 64, False),
    ("shift_out", lambda a: 64, False),
    ("state_in", lambda a: a + 33, True),
    ("state_out", lambda a: a + 33, True),
    ("alu", lambda a: ALU_WIDTH, False),
    ("flags", lambda a: FLAGS_WIDTH, False),
    ("store_copy", lambda a: 128, False),
    ("lowbits", lambda a: 5, False),
    ("tape", lambda a: 69, True),
    ("inc_state", lambda a: a + 33, True),
]
# stage-2 (tape retirement) segment table: tape gone, lowbits 6, alu
# carries the emit-store aux (one-hots + λW/HW + AW/OW/PW + WEX = +318).
# The STATE FAMILY IS UNCHANGED — λ/H are row-local alu witness (the OWT's
# position-exact fold subsumes both chains), which keeps packed_end under
# the 4,096 column cube at a_rom <= 12 (the a+117 state form blew it).
SEGS_TAPE2 = [
    ("pc", lambda a: a, True),
    ("fetch", lambda a: FETCH_FIXED_W + 2 * a, True),
    ("rs1v", lambda a: 64, False),
    ("rs2v", lambda a: 64, False),
    ("rdv", lambda a: 64, False),
    ("ram_r", lambda a: 64, False),
    ("ram_wa", lambda a: A_RAM, True),
    ("ram_wv", lambda a: 64, False),
    ("shift_out", lambda a: 64, False),
    ("state_in", lambda a: a + 33, True),
    ("state_out", lambda a: a + 33, True),
    ("alu", lambda a: ALU_WIDTH, False),
    ("flags", lambda a: FLAGS_WIDTH, False),
    ("store_copy", lambda a: 128, False),
    ("lowbits", lambda a: 6, False),
    ("inc_state", lambda a: a + 33, True),
    # [rc19 shadow window] the emit aux's pinned segment (the shadow
    # output stage claims its columns): 255 used bits.
    ("emit", lambda a: 255, True),
]
VIRTUAL = {"pc", "fetch", "rs1v", "rs2v", "rdv", "ram_r", "ram_wa", "ram_wv",
           "shift_out", "state_in", "state_out"}


def ceil_log2(x):
    return (x - 1).bit_length()


def next_pow2(x):
    return 1 << (x - 1).bit_length()


def layout(a_rom, log_t, alu_width=ALU_WIDTH, segs=None):
    """Layout::new placement walk. alu_width overridable for diet projections."""
    segs = segs if segs is not None else SEGS
    out = []
    cursor = 0
    for name, wfn, pinned in segs:
        w = wfn(a_rom)
        if name == "alu":
            w = alu_width
        alloc = 1 << ceil_log2(max(w, 1))
        gran = alloc if (pinned or alloc <= 128) else 128
        base = -(-cursor // gran) * gran
        span = alloc if pinned else w
        out.append(dict(name=name, width=w, alloc=alloc, base=base, span=span,
                        pinned=pinned, end=base + span))
        cursor = base + span
    total = next_pow2(max(cursor, 1))
    return out, cursor, total


def largest_subcube_at(c, end):
    k = 0
    while True:
        k1 = k + 1
        if c % (1 << k1) != 0 or c + (1 << k1) > end:
            return k
        k = k1


def seg_subcubes(segs):
    out = []
    for s in segs:
        c = s["base"]
        while c < s["end"]:
            k = largest_subcube_at(c, s["end"])
            out.append((s["name"], c, k))
            c += 1 << k
    return out


def tape_component_lens(log_t, log_l2):
    t, q = log_t, log_l2
    v = [(101, t + 5), (102, t + 5), (110, t + 5), (111, t + 5),
         (105, t + 6), (106, q + 3), (108, t + 4), (112, t + 8),
         (113, t + 6), (114, t + 6)]
    v += [(120 + k, t + 4) for k in range(q)]
    return v


def twist_aux_lens(log_t, a, d, p, inc_code):
    """(p+1) one-hot sequences x d components of (t + a/d), + inc (t+6):
    the increment word table is (cycle x 64-bit) = 2^(log_t+6) bits."""
    w = a // d
    return [("oh", log_t + w)] * ((p + 1) * d) + [(inc_code, log_t + 6)]


def ohf_chunks(a_rom, d_f=3, slice_min_a=10):
    """[repr stage 3 OHF fetch re-slice] the fetch chunking over the
    a_rom pc bits: d_f chunks as equal as possible, bigger first — the
    SAME pure function the prover/verifier call (memstages::ohf_chunks).
    The fork lives at a_rom >= slice_min_a (2^a_rom exceeds the content
    slack exactly there); below it the shape DEGENERATES to the unsliced
    single table (d=1) — identical to the rc20 geometry."""
    d = d_f if a_rom >= slice_min_a else 1
    base, rem = a_rom // d, a_rom % d
    return [(i * base + min(i, rem), base + int(i < rem)) for i in range(d)]


def extras_lens(log_t, log_l2, a_rom, ram_d=3):
    out = []
    out += tape_component_lens(log_t, log_l2)
    out.append((109, log_t + a_rom))  # AUX_OHF (pre-stage-3 unsliced form)
    out += twist_aux_lens(log_t, 6, 2, 2, "inc_regs")   # TwistRegs
    out += twist_aux_lens(log_t, 27, ram_d, 1, "inc_ram")  # TwistRam
    out += twist_aux_lens(log_t, 1, 1, 1, "inc_scan")   # scan
    return out


def extras_lens_tape2(log_t, log_l2, a_rom, ram_d=9):
    """[repr stage 2] tape aux comps + scan aux GONE; the emit rows' aux
    rides the pinned Emit segment (255 bits; alu_width 1759), so extras
    add NOTHING there. [repr stage 3 OHF fetch re-slice] the UNSLICED
    (109, log_t + a_rom) one-hot is replaced by the d_f comp tables at
    codes 160+i, log_len = log_t + w_i (memstages::ohf_chunks) — the
    2^a_rom bits/row-equiv fork collapses (4,096 -> 48 at a_rom=12)."""
    out = []
    for i, (_, w) in enumerate(ohf_chunks(a_rom)):
        out.append((160 + i, log_t + w))
    out += twist_aux_lens(log_t, 6, 2, 2, "inc_regs")   # TwistRegs
    out += twist_aux_lens(log_t, 27, ram_d, 1, "inc_ram")  # TwistRam
    # [rc19 shadow window] the shadow output family: 2 sequences x 6
    # comps of width 3 (the 17-bit word space padded to 18).
    out += [(170 + s * 6 + i, log_t + 3) for s in range(2) for i in range(6)]
    return out


def with_log_len(comp_lens, l):
    if not comp_lens:
        return None
    if any(li > l for li in comp_lens):
        return None
    if sum(1 << li for li in comp_lens) > (1 << l):
        return None
    order = sorted(range(len(comp_lens)),
                   key=lambda i: (-comp_lens[i], i))
    suffixes = [0] * len(comp_lens)
    assigned = []
    for i in order:
        slen = l - comp_lens[i]
        ivs = []
        for (s2, slen2) in assigned:
            if slen >= slen2:
                lo = s2 << (slen - slen2)
                ivs.append((lo, lo + (1 << (slen - slen2))))
            else:
                pv = s2 >> (slen2 - slen)
                ivs.append((pv, pv + 1))
        ivs.sort()
        c = 0
        chosen = None
        for (lo, hi) in ivs:
            if c < lo:
                chosen = c
                break
            if hi > c:
                c = hi
        c = chosen if chosen is not None else c
        if c >= (1 << slen):
            return None
        suffixes[i] = c
        assigned.append((c, slen))
    return suffixes


def mosaic_l(log_t, log_l2, a_rom, alu_width=ALU_WIDTH, ram_d=3, tape2=False):
    segs, packed_end, total = layout(
        a_rom, log_t, alu_width,
        segs=SEGS_TAPE2 if tape2 else SEGS)
    scs = seg_subcubes(segs)
    comp_lens = [log_t + k for (_, _, k) in scs]
    ex = (extras_lens_tape2 if tape2 else extras_lens)(log_t, log_l2, a_rom,
                                                       ram_d)
    comp_lens += [ll for (_, ll) in ex]
    base_l = log_t + ceil_log2(total)
    l = max(base_l, max(comp_lens))
    for _ in range(4):
        if with_log_len(comp_lens, l) is not None:
            return l, comp_lens, packed_end, total, scs
        l += 1
    return None, comp_lens, packed_end, total, scs


def report(a_rom=6, log_l2=3, scales=(16, 18, 20, 21, 22), alu_width=ALU_WIDTH,
           ram_d=3, tape2=False):
    for log_t in scales:
        l, comp_lens, packed_end, total, scs = mosaic_l(log_t, log_l2, a_rom,
                                                        alu_width, ram_d,
                                                        tape2=tape2)
        seg_bits = sum(1 << cl for cl in comp_lens[:len(scs)])
        all_bits = sum(1 << cl for cl in comp_lens)
        print(f"e{log_t}: l={l} (log_t+{l-log_t}) packed_end={packed_end} "
              f"total_cols={total} seg_comp_bits={seg_bits/2**log_t:.1f}/row "
              f"all_comp_bits={all_bits/2**log_t:.1f}/row-equiv "
              f"G={2**l/2**20:.2f} MiB packed={2**(l-3)/2**20:.2f}")


if __name__ == "__main__":
    diet = None
    if "--diet" in sys.argv:
        diet = sys.argv[sys.argv.index("--diet") + 1]
    alu = ALU_WIDTH
    fetch = FETCH_FIXED_W
    ram_d = 3
    if diet in ("rc5", "rc6", "no-products"):
        fetch = 178
    if diet == "rc5":
        # pre-DIET#1 baseline (OFFP 2048 + SELT 1024 + LDSELPT 512 + LDPT 448
        # + TAPEP 64 + small products T1/T2/D1 192 + TAKP 8 + RSELT 64 +
        # WDEL 32 + WEFFP 3)
        alu = 6257
    elif diet == "rc6":
        # DIET#1 landed (select-equality for the five big families)
        alu = 2161
    elif diet == "no-products":
        # rc5 minus the five big families (== rc6 projection)
        alu = 6257 - (2048 + 1024 + 512 + 448 + 64)
    elif diet == "diet1b":
        # rc6 minus the small product temps (-299) plus RSELG (+1);
        # fetch still 178+2a
        alu = 2161 - 299 + 1
        fetch = 178
    elif diet == "diet2":
        # rc6 + DIET#1b + DIET#2 (fetch widened to 214+2a = module default)
        alu = 2161 - 299 + 1 - 120
    elif diet == "no-sel-oh":
        # + decode one-hots and their trees (OPOH/CONDOH/SUBOH/LDKOH/LDSEL
        # + trees) — NOTE (s13-gen2 audit): only 120 of these 144 bits are
        # ROM-derived (LDSEL 24 decodes the SUM low bits = data); the honest
        # DIET#2 ceiling is 120 bits and needs the ROM row widened (cm_rom).
        alu -= (48 + 16 + 16 + 8 + 4 + 4 + 16 + 8 + 16 + 8)
        fetch = 178
    elif diet == "ram9":
        # [representation stage 1 / M1, ruling review/repr-stage1-signoff.md]
        # TwistRam re-slice d=3 -> 9 at a=27 (memwire RAM_D): the RAM one-hot
        # aux goes 2 seqs x 3 comps of width 9 to 2 seqs x 9 comps of width 3
        # (3,072 -> 144 bits/row-equiv). The AUTHORITY instrument for the
        # P1 closure pin: does the greedy suffix assignment close at
        # l = log_t+12 (content 4,016 vs the 4,096 cube), or does alignment
        # waste keep l = log_t+13 (the honest pow2-rounding fork)?
        ram_d = 9
    elif diet == "ram9-tape2":
        # [rc19 shadow window] the emit aux MOVED to the pinned Emit
        # segment (255 bits, alloc 256): OH8A 8 + CO 1 + LAMW 20 + SW 17 +
        # CT 17 + AW 64 + OW 64 + PW 64; the alu keeps only OH8A_TREE 16
        # (HW 64 + OHW 8 + WEX 9 died with the RAM window)
        alu = 1759
        # [representation stage 2 / M2, ruling review/repr-stage2-signoff.md]
        # Tape retirement ON TOP of the landed stage-1 geometry: the tape
        # segment (pinned, 128 alloc cols), the 13 tape aux comps (~640/row)
        # and the scan aux (68/row) DIE; the state family widens to a+117
        # (halted|retired|lambda(20)|H(64)); lowbits gains the third width
        # bit; the emit rows add ONE consolidated t+5 aux comp. The OWT
        # claims only existing tables (OH_RAMW comps + IncW). The closure
        # authority for stage 2's P1: keccak-class (log_l2=8) must step to
        # log_t+12 (the shape stage 1 left flat at exactly 4,096).
        ram_d = 9
        tape2 = True
        globals()["_TAPE2"] = True
    if diet == "ram9-tape2":
        report(alu_width=alu, ram_d=ram_d, tape2=True)
        report(a_rom=6, log_l2=8, alu_width=alu, ram_d=ram_d, tape2=True)
        # [repr stage 3] the a_rom sweep — the OHF re-slice closure
        # authority: every a_rom >= 11 shape must sit at log_t+12 (the
        # unsliced fork kept 13 at 11/12, 14 at 13, 16 at 15).
        for a in (11, 12, 13, 15):
            report(a_rom=a, log_l2=8, alu_width=alu, ram_d=ram_d, tape2=True,
                   scales=(18, 21))
        sys.exit(0)
    globals()["FETCH_FIXED_W"] = fetch
    report(alu_width=alu, ram_d=ram_d)
