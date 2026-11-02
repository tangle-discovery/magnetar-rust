#!/usr/bin/env python3
"""Independent Python reference for all 15 Table-1 workloads, written from the
commission text alone (docs/WORKLOADS.md), never from guest sources. Reuses the
referee's 11 models (scripts/referee/models.py) and adds the four token/EVM rows.
Usage: workload-reference.py <workload> <seed-hex-64>  -> prints expected output hex."""
import os, struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "referee"))
from models import MODELS as BASE, le64  # noqa: E402

M256 = (1 << 256) - 1

def le256(x):
    return (x & M256).to_bytes(32, "little")

def token_state(s):
    rot = lambda k: s[k:] + s[:k]
    return [int.from_bytes(rot(k), "little") for k in (0, 8, 16, 24)]  # from,to,amount,allowance

def checked(frm, to, amt):
    return frm >= amt and to + amt < (1 << 256)

def m_erc20_transfer(s):
    frm, to, amt, _ = token_state(s)
    ok = checked(frm, to, amt)
    if ok:
        frm, to = frm - amt, to + amt
    return le64(1 if ok else 0) + le256(frm) + le256(to)

def m_erc20_transfer_from(s):
    frm, to, amt, alw = token_state(s)
    ok = checked(frm, to, amt) and alw >= amt
    if ok:
        frm, to, alw = frm - amt, to + amt, alw - amt
    return le64(1 if ok else 0) + le256(frm) + le256(to) + le256(alw)

def m_erc20_mixed_block(s):
    bal = token_state(s)
    mask = 0
    for i in range(8):
        v, src, dst = s[i], i % 4, (i + 1) % 4
        if checked(bal[src], bal[dst], v):
            bal[src] -= v
            bal[dst] += v
            mask |= 1 << i
    return le64(mask) + b"".join(le256(b) for b in bal)

def m_evm_erc20_transfer(s):
    frm, to, amt, _ = token_state(s)
    ok = frm >= amt  # the fixed bytecode reverts on insufficient balance
    slot0, slot1 = (frm - amt, (to + amt) & M256) if ok else (frm, to)
    return le64(1 if ok else 0) + le256(slot0) + le256(slot1)

MODELS = dict(BASE)
MODELS.update({
    "erc20-transfer": m_erc20_transfer,
    "erc20-transfer-from": m_erc20_transfer_from,
    "erc20-mixed-block": m_erc20_mixed_block,
    "evm-erc20-transfer": m_evm_erc20_transfer,
})

if __name__ == "__main__":
    print(MODELS[sys.argv[1]](bytes.fromhex(sys.argv[2])).hex())
