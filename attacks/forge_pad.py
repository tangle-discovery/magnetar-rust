#!/usr/bin/env python3
"""Referee forger: build a proof.bin that magnetar-verify ACCEPTS for a FALSE
output, using only the pinned framing (docs/core-contracts.md mhash/mprove),
independent of the Rust code.

Idea: set retired=1 in the proof header. Every FS audit index i is in
[1,T), hence i >= retired, so every audit takes the *padding* branch:
no instruction replay, no ROM opening. The only output binding left is
final_step.out_len == len(public output). Output CONTENT is never checked.
"""
import hashlib, struct, sys, json

def sha(b): return hashlib.sha256(b).digest()

# --- mhash transcript (pinned framing) ---
class Transcript:
    def __init__(self, domain):
        self.state = sha(b"MAGNETAR-TS" + domain.encode())
        self.counter = 0
    def absorb(self, dom, data):
        buf = b"MAGNETAR-ABS" + struct.pack(">I", dom) + struct.pack(">I", len(data)) + data + self.state
        self.state = sha(buf)
    def absorb_u32(self, dom, v):
        self.absorb(dom, struct.pack(">I", v))
    def challenge_u32(self, dom, n):
        limit = (0xFFFFFFFF // n) * n
        while True:
            buf = b"MAGNETAR-U32" + struct.pack(">I", dom) + self.state + struct.pack(">I", self.counter)
            self.counter += 1
            val = struct.unpack(">I", sha(buf)[:4])[0]
            if val < limit:
                return val % n

# --- merkle (pinned framing) ---
def mleaf(i, v): return sha(b"\x00" + struct.pack(">Q", i) + v)
def mnode(l, r): return sha(b"\x01" + l + r)

def tree_levels(g):
    """g: list of 32-byte leaf VALUES."""
    cur = [mleaf(i, v) for i, v in enumerate(g)]
    levels = []
    while len(cur) > 1:
        if len(cur) % 2 == 1:
            cur.append(cur[-1])
        levels.append(cur)
        cur = [mnode(cur[2*k], cur[2*k+1]) for k in range(len(cur)//2)]
    levels.append(cur)
    return levels

def mopen(g, index):
    lv = tree_levels(g)
    path, idx = [], index
    for level in lv[:-1]:
        path.append(level[idx ^ 1])
        idx >>= 1
    return path

def chain_tip(g):
    c = sha(b"MAGNETAR-CHAIN0")
    for x in g:
        c = sha(b"MAGNETAR-CHAIN" + c + x)
    return c

# --- audit.rs constants ---
D_VK, D_PUBLIC, D_RUN, D_TRACE, D_CHAIN, D_AUDIT = 0x564B0001, 0x50420001, 0x52550001, 0x54520001, 0x43480001, 0x41550001
STEP_ENC_LEN = 290
AUDIT_K = 8

def encode_step(pc_before, pc, retired, regs, out_len, appended, appended_len, halted):
    b = bytearray(STEP_ENC_LEN)
    b[0:4] = struct.pack("<I", pc_before)
    b[4:8] = struct.pack("<I", pc)
    b[8:16] = struct.pack("<Q", retired)
    for j, r in enumerate(regs):
        b[16+8*j:24+8*j] = struct.pack("<Q", r)
    b[272:280] = struct.pack("<Q", out_len)
    b[280:288] = appended
    b[288] = appended_len
    b[289] = 1 if halted else 0
    return bytes(b)

def cycle_leaf(i, enc):
    return sha(b"MAGNETAR-STEP" + struct.pack("<Q", i) + enc)

def forge(vk_bytes, input32, fake_output, cycles):
    log2t = cycles.bit_length() - 1
    assert cycles == 1 << log2t
    retired = 1
    regs = [0]*32
    regs[1] = 0xDEAD   # arbitrary junk state; only x0 must be zero
    final_enc = encode_step(0x1000, 0x1004, retired, regs, len(fake_output), fake_output[:8].ljust(8, b"\x00"), 0, True)
    # all leaves identical; leaf index still separates them
    g = [cycle_leaf(i, final_enc) for i in range(cycles)]
    root = tree_levels(g)[-1][0]
    chain = chain_tip(g)
    ts = Transcript("magnetar-m1-exec-audit")
    ts.absorb(D_VK, vk_bytes)
    ts.absorb(D_PUBLIC, input32)
    ts.absorb(D_PUBLIC, fake_output)
    ts.absorb_u32(D_RUN, log2t)
    ts.absorb_u32(D_RUN, retired)
    ts.absorb(D_TRACE, root)
    ts.absorb(D_CHAIN, chain)
    indices = [ts.challenge_u32(D_AUDIT, cycles - 1) + 1 for _ in range(AUDIT_K)]

    sec = bytearray()
    sec += root + chain + final_enc
    sec += struct.pack("<I", AUDIT_K)
    for i in indices:
        sec += struct.pack("<I", i)
        sec += final_enc + final_enc          # prev_enc (j=i-1), cur_enc (j=i)
        for j in (i-1, i):
            path = mopen(g, j)
            sec += struct.pack("<I", len(path))
            for sib in path:
                sec += sib
        sec += struct.pack("<I", 0)           # no ROM opening (padding branch)

    proof = bytearray()
    proof += b"MAGP" + struct.pack("<III", 1, log2t, retired)
    proof += struct.pack("<I", len(sec)) + sec

    pub = {
        "program": vk_bytes[11:43].hex(),     # program_sha256 field of vk
        "input": input32.hex(),
        "output": fake_output.hex(),
    }
    return bytes(proof), pub

if __name__ == "__main__":
    vk = open(sys.argv[1], "rb").read()
    inp = bytes.fromhex(sys.argv[2])
    fake_out = bytes.fromhex(sys.argv[3])
    cycles = int(sys.argv[4])
    proof, pub = forge(vk, inp.ljust(32, b"\x00"), fake_out, cycles)
    open(sys.argv[5], "wb").write(proof)
    open(sys.argv[6], "w").write(json.dumps(pub) + "\n")
    print("forged proof", len(proof), "bytes; claimed output:", pub["output"])
