#!/usr/bin/env python3
"""Read-only C3 Twist wire accounting; optional canonical rejection probes.

This independent parser mirrors the live memwire and memstages codecs. It
does not verify a proof or infer its source, input, host, or security level.
Each input byte belongs to exactly one leaf in the emitted JSON report.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct


SECTIONS = (
    "VS", "TwistRegs", "TwistRam", "TwistTape", "TapeScan", "TwistState",
    "RouterShift", "RouterStore", "Shout", "Mosaic",
)


class DecodeError(ValueError):
    pass


class Reader:
    def __init__(self, data, start=0, end=None, leaves=None):
        self.data = data
        self.pos = start
        self.end = len(data) if end is None else end
        self.leaves = [] if leaves is None else leaves
        self.fresh_flags = []
        self.claim_lists = []

    def take(self, n, path, category):
        if n < 0 or n > self.end - self.pos:
            raise DecodeError(f"{path}: truncated at {self.pos}, need {n}")
        start = self.pos
        self.pos += n
        if n:
            self.leaves.append(dict(path=path, offset=start, bytes=n, category=category))
        return self.data[start:self.pos]

    def u32(self, path, category="framing"):
        return struct.unpack("<I", self.take(4, path, category))[0]

    def count(self, path, minimum):
        n = self.u32(path)
        if n > (self.end - self.pos) // minimum:
            raise DecodeError(f"{path}: impossible count {n}")
        return n

    def fields(self, n, path, category, subfield=True):
        if n > (self.end - self.pos) // 32:
            raise DecodeError(f"{path}: impossible field count {n}")
        for i in range(n):
            if subfield:
                self.take(16, f"{path}[{i}].lo", category)
                if any(self.take(16, f"{path}[{i}].hi", "K_embedding_zero_bytes")):
                    raise DecodeError(f"{path}[{i}]: non-canonical K embedding")
            else:
                self.take(32, f"{path}[{i}]", category)

    def vec(self, path, category):
        self.fields(self.count(path + ".len", 32), path, category)

    def bound_sc(self, path):
        nr = self.count(path + ".rounds.len", 4)
        for i in range(nr):
            rp = f"{path}.rounds[{i}]"
            self.fields(self.count(rp + ".len", 32), rp, "round_coefficients")
        nc = self.count(path + ".claims.len", 36)
        claims = []
        last = -1
        for i in range(nc):
            cp = f"{path}.claims[{i}]"
            off = self.pos
            ident = self.u32(cp + ".id", "table_claim_ids")
            if ident <= last:
                raise DecodeError(f"{cp}: claim ids must strictly increase")
            last = ident
            self.fields(1, cp + ".value", "table_claim_values")
            claims.append(dict(id=ident, offset=off, bytes=36))
        self.claim_lists.append(dict(path=path, records=claims))
        self.vec(path + ".rho", "challenge_echoes")

    def mem(self, path):
        self.fields(6, path + ".q", "challenge_echoes")
        self.vec(path + ".r_j", "challenge_echoes")
        self.vec(path + ".prior", "prover_evaluations")
        for i in range(self.count(path + ".i2.len", 12)):
            self.bound_sc(f"{path}.i2[{i}]")
        self.bound_sc(path + ".i3")
        for i in range(self.count(path + ".i1.len", 12)):
            self.bound_sc(f"{path}.i1[{i}]")
        self.vec(path + ".ram0_iota", "prover_evaluations")
        for i in range(self.count(path + ".incw_bits.len", 4)):
            self.vec(f"{path}.incw_bits[{i}]", "prover_evaluations")
        off = self.pos
        tag = self.u32(path + ".fresh.tag")
        self.fresh_flags.append(dict(path=path, offset=off, value=tag))
        if tag not in (0, 1):
            raise DecodeError(f"{path}.fresh: invalid option tag {tag}")
        if tag:
            self.fields(6, path + ".fresh.q", "challenge_echoes")
            self.vec(path + ".fresh.j", "challenge_echoes")
            self.fields(1, path + ".fresh.value", "prover_evaluations")
            self.fields(64, path + ".fresh.bits", "prover_evaluations")
        for i in range(self.count(path + ".onehot.len", 4)):
            pp = f"{path}.onehot[{i}]"
            for j in range(self.count(pp + ".len", 48)):
                qp = f"{pp}[{j}]"
                nr = self.count(qp + ".r.len", 64)
                self.fields(nr, qp + ".r", "challenge_echoes")
                self.fields(nr, qp + ".r_prime", "derived_echoes")
                self.fields(1, qp + ".big_c", "derived_echoes")
                self.bound_sc(qp + ".sc")
        for i in range(self.count(path + ".nonempty.len", 4)):
            pp = f"{path}.nonempty[{i}]"
            for j in range(self.count(pp + ".len", 12)):
                self.bound_sc(f"{pp}[{j}]")
        for i in range(self.count(path + ".bitbind.len", 20)):
            pp = f"{path}.bitbind[{i}]"
            self.vec(pp + ".gamma", "challenge_echoes")
            self.vec(pp + ".bits", "prover_evaluations")
            self.bound_sc(pp + ".sc")
        self.done(path)

    def tape(self, path):
        self.take(16, path + ".d4", "prover_evaluations")
        for i in range(self.count(path + ".scs.len", 12)):
            pp = f"{path}.scs[{i}]"
            n = self.u32(pp + ".bytes")
            if n > self.end - self.pos:
                raise DecodeError(f"{pp}: impossible byte count {n}")
            sub = Reader(self.data, self.pos, self.pos + n, self.leaves)
            nr = sub.count(pp + ".rounds.len", 4)
            for j in range(nr):
                rp = f"{pp}.rounds[{j}]"
                sub.fields(sub.count(rp + ".len", 32), rp, "round_coefficients", False)
            sub.fields(sub.count(pp + ".finals.len", 32), pp + ".finals", "table_claim_values", False)
            sub.done(pp)
            self.pos += n
        self.done(path)

    def done(self, path):
        if self.pos != self.end:
            raise DecodeError(f"{path}: trailing bytes at {self.pos}")


def audit(data):
    r = Reader(data)
    if r.take(4, "header.magic", "proof_header") != b"MAGP":
        raise DecodeError("not MAGP")
    if r.u32("header.version", "proof_header") != 1:
        raise DecodeError("unsupported version")
    log_t = r.u32("header.log2_t", "proof_header")
    retired = r.u32("header.retired", "proof_header")
    if log_t > 24 or retired > 1 << log_t:
        raise DecodeError("invalid trace shape")
    sections, flags, claim_lists = [], [], []
    for name in SECTIONS:
        length = r.u32(name + ".bytes", "section_framing")
        start = r.pos
        end = start + length
        if end > len(data):
            raise DecodeError(name + ": truncated")
        sub = Reader(data, start, end, r.leaves)
        if name in ("TwistRegs", "TwistRam", "TapeScan"):
            sub.mem(name)
        elif name == "TwistTape":
            sub.tape(name)
        else:
            sub.take(length, name, "other_sections")
        flags.extend(sub.fresh_flags)
        claim_lists.extend(sub.claim_lists)
        sections.append(dict(name=name, offset=start, payload_B=length,
                             framing_B=4, categories_B=dict(Counter_sum(
                                 leaf for leaf in r.leaves if start <= leaf["offset"] < end))))
        r.pos = end
    r.done("proof")
    pos = 0
    for leaf in r.leaves:
        if leaf["offset"] != pos:
            raise DecodeError(f"non-disjoint accounting at {pos}")
        pos += leaf["bytes"]
    if pos != len(data):
        raise DecodeError("accounting does not conserve file length")
    return dict(proof_sha256=hashlib.sha256(data).hexdigest(), total_B=len(data),
                padded_cycles=1 << log_t, retired_cycles=retired, sections=sections,
                categories_B=dict(Counter_sum(r.leaves)), leaves=r.leaves,
                fresh_flags=flags, claim_lists=claim_lists,
                verification="UNKNOWN: parser is not a cryptographic verifier",
                measurement_provenance="UNKNOWN: supply native source/build/input/host receipt")


def Counter_sum(leaves):
    result = Counter()
    for leaf in leaves:
        result[leaf["category"]] += leaf["bytes"]
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("proof", type=Path)
    p.add_argument("--mutations", type=Path, help="write canonical rejection probes")
    args = p.parse_args()
    data = args.proof.read_bytes()
    report = audit(data)
    if args.mutations:
        args.mutations.mkdir(parents=True, exist_ok=True)
        mutations = []
        flag = next(x for x in report["fresh_flags"] if x["path"] == "TwistRegs")
        if flag["value"] != 0:
            raise DecodeError("register proof has fresh payload")
        for tag in (2, 256, 65536, 16777216):
            bad = bytearray(data)
            struct.pack_into("<I", bad, flag["offset"], tag)
            path = args.mutations / f"regs-fresh-{tag}.bin"
            path.write_bytes(bad)
            mutations.append(dict(path=str(path), offset=flag["offset"], tag=tag,
                                  sha256=hashlib.sha256(bad).hexdigest()))
        claims = next(x for x in report["claim_lists"]
                      if x["path"].startswith("TwistRegs.") and len(x["records"]) >= 2)
        a, b = (c["offset"] for c in claims["records"][:2])
        bad = bytearray(data)
        bad[a:a + 36], bad[b:b + 36] = data[b:b + 36], data[a:a + 36]
        path = args.mutations / "regs-claim-permutation.bin"
        path.write_bytes(bad)
        mutations.append(dict(path=str(path), offsets=[a, b],
                              sha256=hashlib.sha256(bad).hexdigest()))
        report["mutations"] = mutations
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except DecodeError as exc:
        raise SystemExit(f"REJECT: {exc}")
