#!/usr/bin/env python3
"""Independent raw-byte accounting, guarded by provenance and active decoders.

Offsets are half-open proof.bin offsets. Every byte belongs to one leaf.
The native decoder supplies statement geometry, never byte partitions.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ARTIFACT_ROOT = Path(__file__).resolve().parents[3]
ROOT = Path(os.environ.get("ACCOUNTING_SOURCE_ROOT", str(ARTIFACT_ROOT))).resolve()
BASE = Path(__file__).resolve().parent
NAMES = ["RequestedCycles", "VS", "TwistRegs", "TwistRAM", "Tape", "TapeScan", "State", "RouterShift", "RouterStore", "Shout", "Mosaic"]

class Reject(ValueError):
    pass

def need(ok, why):
    if not ok:
        raise Reject(why)

def digest(path):
    b = Path(path).read_bytes()
    return {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}

class Reader:
    def __init__(self, data, start, end, leaves, label):
        self.data, self.pos, self.end = data, start, end
        self.leaves, self.label = leaves, label
        self.rounds = 0

    def take(self, n, kind, label=""):
        need(isinstance(n, int) and 0 <= n <= self.end-self.pos,
             f"truncated {self.label}/{label} at {self.pos} needs {n}")
        p = self.pos
        self.pos += n
        if n:
            self.leaves.append({"start": p, "end": self.pos, "bytes": n,
                                "kind": kind, "label": self.label+"/"+label})
        return self.data[p:self.pos]

    def u32(self, label="count"):
        return struct.unpack("<I", self.take(4, "internal_framing", label))[0]

    def fields(self, n, width=32, label="values"):
        self.take(n*width, f"field{width*8}", label)

    def vec(self, label="values"):
        self.fields(self.u32(label+".count"), label=label)

    def child(self, n, label):
        need(0 <= n <= self.end-self.pos, "truncated child "+label)
        child = Reader(self.data, self.pos, self.pos+n, self.leaves, self.label+"/"+label)
        self.pos += n
        return child

    def done(self):
        need(self.pos == self.end, f"trailing {self.label}: {self.end-self.pos}")

def rounds(r, label):
    n = r.u32(label+".round_count")
    need(n <= (r.end-r.pos)//4, "impossible round count")
    for i in range(n):
        r.vec(f"{label}.round[{i}]")
    r.rounds += n

def bound_sc(r, label):
    rounds(r, label)
    n = r.u32(label+".claims")
    need(n <= (r.end-r.pos)//36, "impossible claim count")
    for _ in range(n):
        r.u32(label+".claim_id")
        r.fields(1, label=label+".claim_value")
    r.vec(label+".rho")

def plain_sc(r):
    rounds(r, "sumcheck")
    r.vec("finals")
    r.done()

def sc_list(r):
    n = r.u32("sumcheck_count")
    need(n <= (r.end-r.pos)//4, "impossible sumcheck count")
    for i in range(n):
        sub = r.child(r.u32("sumcheck_bytes"), f"sc[{i}]")
        plain_sc(sub)
        r.rounds += sub.rounds

def twist(r):
    need(r.u32("F256_codec_version") == 2, "Twist F256 codec version")
    r.fields(6, label="q")
    r.vec("r_j")
    r.vec("prior")
    for i in range(r.u32("i2_count")):
        bound_sc(r, f"i2[{i}]")
    bound_sc(r, "i3")
    for i in range(r.u32("i1_count")):
        bound_sc(r, f"i1[{i}]")
    r.vec("ram0_iota")
    for _ in range(r.u32("incw_count")):
        r.vec("incw_bits")
    fresh = r.u32("fresh_flag")
    need(fresh in (0, 1), "noncanonical fresh flag")
    if fresh:
        r.fields(6, label="fresh.q")
        r.vec("fresh.r_j")
        r.fields(65, label="fresh.value_and_bits")
    for s in range(r.u32("onehot_count")):
        for c in range(r.u32("onehot_components")):
            n = r.u32("onehot_point_count")
            r.fields(2*n+1, label="onehot.r_rprime_c")
            bound_sc(r, f"onehot[{s},{c}]")
    for s in range(r.u32("nonempty_count")):
        for c in range(r.u32("nonempty_components")):
            bound_sc(r, f"nonempty[{s},{c}]")
    for i in range(r.u32("bitbind_count")):
        r.vec("bitbind.gamma")
        r.vec("bitbind.bits")
        bound_sc(r, f"bitbind[{i}]")

def lig(r, geom):
    dims, q, rate = geom["dims"], geom["queries"], geom["log_inv_rate"]
    roots = len(dims)-1
    r.take(32*roots, "hash", "roots")
    row_fields = path_nodes = 0
    for i, (mu, nu) in enumerate(dims):
        count = min(q, 1 << (mu+rate))
        fields = count*(1 << (nu+(i>0)))
        row_fields += fields
        r.fields(fields, 16, f"level[{i}].rows")
    for i, (mu, _) in enumerate(dims):
        count = min(q, 1 << (mu+rate))*(mu+rate)
        path_nodes += count
        r.take(32*count, "hash", f"level[{i}].merkle_paths")
    nround = dims[0][0]
    r.fields(3*nround, label="sumcheck.rounds")
    r.fields(1, label="w")
    r.rounds += nround
    for key, val in [("native_roots", roots), ("native_row_fields", row_fields),
                     ("native_path_nodes", path_nodes), ("native_rounds", nround)]:
        need(geom[key] == val, "native/Python Ligerito disagreement: "+key)
    r.done()

def opening(r, log, geom, commitment=False):
    if commitment:
        r.take(32, "hash", "cm_G")
    r.fields(log+1, label="batch.r_G_v_G")
    n = r.u32("batch.round_count")
    r.fields(3*n, label="batch.rounds")
    r.rounds += n
    rs = r.child(r.u32("ringswitch_bytes"), "ringswitch")
    # PACK_VARS=7, F256_PACK_SIZE=256 (two 128-coordinate halves).
    need(rs.end-rs.pos >= 8224 and (rs.end-rs.pos-8224) % 96 == 0, "ring-switch length")
    nr = (rs.end-rs.pos-8224)//96
    rs.fields(256, label="s")
    rs.fields(3*nr, label="rounds")
    rs.fields(1, label="final")
    rs.done()
    r.rounds += nr
    lp = r.child(r.u32("ligerito_bytes"), "ligerito")
    lig(lp, geom)
    r.rounds += lp.rounds

def parse(data, geometry):
    need(len(data) >= 16 and data[:4] == b"MAGP", "bad/truncated proof header")
    version, log_t, retired = struct.unpack_from("<III", data, 4)
    need(version == 1 and 0 <= log_t <= 24 and retired <= 1 << log_t, "unbound/unsupported proof header")
    leaves = [{"start": 0, "end": 16, "bytes": 16, "kind": "file_framing", "label": "header"}]
    allr = Reader(data, 16, len(data), leaves, "proof")
    sections = []
    requested_cycles = None
    for name in NAMES:
        p = allr.pos
        n = struct.unpack("<I", allr.take(4, "file_framing", name+".length"))[0]
        r = allr.child(n, name)
        start = r.pos
        if name == "RequestedCycles":
            need(n == 4, "budget payload width")
            requested_cycles = r.u32("requested_cycles")
            need(1 <= requested_cycles <= 1 << 24 and retired <= requested_cycles, "budget/retired range")
            need(geometry["requested_cycles"] == requested_cycles, "native budget mismatch")
        elif name == "VS":
            rounds(r, "outer_binary")
            rounds(r, "outer_extension")
            r.fields(6, label="v")
            rounds(r, "inner")
            r.fields(1, label="v_w")
            r.vec("v_seg")
        elif name in ("TwistRegs", "TwistRAM", "TapeScan"):
            twist(r)
        elif name in ("Tape", "Shout"):
            if name == "Tape":
                r.fields(1, 16, "d4")
            if name == "Shout":
                need(struct.unpack_from("<I", data, r.pos)[0] == 2, "Shout sumcheck count")
            sc_list(r)
        elif name == "State":
            need(r.u32("version") == 1, "state version")
            s = r.child(r.u32("final_xor_bytes"), "final_xor")
            need(s.u32("F256_codec_version") == 2, "StateFinal F256 codec version")
            nr = s.u32("round_count")
            s.fields(2*nr, label="rounds")
            s.vec("bits")
            s.done()
            c = r.child(r.u32("continuity_bytes"), "continuity")
            need(c.end-c.pos == 64+96*log_t, "continuity length")
            c.fields(1, label="input_value")
            c.fields(3*log_t, label="rounds")
            c.fields(1, label="output_value")
            c.done()
            r.rounds += nr+log_t
        elif name == "RouterShift":
            need(r.u32("F256_codec_version") == 2, "RouterShift F256 codec version")
            r.fields(1, label="y_claim")
            bound_sc(r, "router")
            r.fields(33, label="rs1v_and_lanes")
        elif name == "RouterStore":
            need(r.u32("F256_codec_version") == 2, "RouterStore F256 codec version")
            bound_sc(r, "router")
            r.fields(5, label="lb")
        else:
            opening(r, geometry["g_log"], geometry["G"], True)
            g_end = r.pos
            rom = r.child(r.u32("rom_opening_bytes"), "ROM")
            opening(rom, geometry["rom_log"], geometry["ROM"])
            rom.done()
            ram = r.child(r.end-r.pos, "RAM0")
            opening(ram, geometry["ram_log"], geometry["RAM0"])
            ram.done()
            r.rounds += rom.rounds+ram.rounds
            geometry["opening_ranges"] = {"G": [start, g_end], "ROM": [g_end+4, rom.end], "RAM0": [rom.end, ram.end]}
        r.done()
        sections.append({"name": name, "length_offset": p, "start": start,
                         "end": start+n, "bytes": n, "rounds": r.rounds})
    allr.done()
    ordered = sorted(leaves, key=lambda x:x["start"])
    pos = 0
    for leaf in ordered:
        need(leaf["start"] == pos and leaf["end"]-leaf["start"] == leaf["bytes"], "gap/overlap")
        pos = leaf["end"]
    need(pos == len(data), "sum-to-length failed")
    kinds = Counter()
    for leaf in leaves:
        kinds[leaf["kind"]] += leaf["bytes"]
    for row in sections:
        row["categories"] = dict(Counter())
        counter = Counter()
        for leaf in leaves:
            if row["start"] <= leaf["start"] < row["end"]:
                counter[leaf["kind"]] += leaf["bytes"]
        row["categories"] = dict(counter)
        need(sum(counter.values()) == row["bytes"], "section sum")
    return {"format": "MAGP/v1 C3 eleven-section budget-u32; state-wrapper-v1; six F256 inner-v2 tags; Shout-two-SC; exact pinned source required",
            "proof_bytes": len(data), "proof_KiB": len(data)/1024, "proof_KB": len(data)/1000,
            "log_t": log_t, "T": 1 << log_t, "retired": retired, "requested_cycles": requested_cycles,
            "sections": sections, "categories": dict(kinds), "leaves": ordered,
            "geometry": geometry, "sum_to_length": sum(kinds.values()) == len(data)}

def check_binding(receipt):
    need(receipt.get("schema") == "magnetar-proof-accounting-current-v2" and receipt.get("complete") is True, "missing/unbound complete receipt")
    need(re.fullmatch("[0-9a-f]{40}", receipt.get("commit", "")) is not None, "missing source commit")
    tree = subprocess.check_output(["git", "rev-parse", receipt["commit"]+"^{tree}"], cwd=ROOT, text=True).strip()
    need(tree == receipt.get("source_tree"), "source tree mismatch")
    expected_sources = subprocess.check_output(
        ["git", "ls-tree", "-r", "--name-only", receipt["commit"], "--", "crates", "Cargo.toml", "Cargo.lock", ".cargo", "vendor", "magnetar.json"],
        cwd=ROOT, text=True).splitlines()
    need(set(receipt.get("source_files", {})) == set(expected_sources), "missing/extra source binding")
    clean = subprocess.run(["git", "diff", "--quiet", receipt["commit"], "--", "crates", "Cargo.toml", "Cargo.lock", ".cargo", "vendor", "magnetar.json"], cwd=ROOT)
    need(clean.returncode == 0, "source differs from bound commit")
    need(set(receipt.get("binaries", {})) == {f"target/release/magnetar-{x}" for x in ("preprocess", "prove", "verify")}, "missing/extra native binary binding")
    for group in ("source_files", "binaries", "files"):
        need(bool(receipt.get(group)), "missing binding group "+group)
        for path, expected in receipt[group].items():
            root = ARTIFACT_ROOT if group == "files" else ROOT
            resolved = (root/path).resolve()
            need(resolved.is_relative_to(root), "path outside repository")
            need(resolved.is_file() and digest(resolved) == expected, "unbound bytes "+path)
    need(receipt.get("commands") and all(x["exit"] == 0 for x in receipt["commands"]), "incomplete native run")
    need(any(x["argv"][0].endswith("magnetar-verify") for x in receipt["commands"]), "missing native verification")
    mode = receipt.get("mode")
    need(mode in ("current-small", "lead-current-e20"), "unknown workload mode")
    folder = BASE/mode
    required_files = {receipt["guest_artifact"]} | {str((folder/n).relative_to(ARTIFACT_ROOT)) for n in ("proof.bin", "vk.bin", "seed.bin", "public.json")}
    need(set(receipt["files"]) == required_files, "missing/extra artifact binding")
    seed = (folder/"seed.bin").read_bytes()
    public = json.loads((folder/"public.json").read_text())
    need(seed.hex() == receipt["input_hex"] == public["input"], "input binding mismatch")
    need(receipt.get("decoder") == {"source": digest(BASE/"decode.rs"), "binary": digest(BASE/"decode")}, "unbound native decoder")
    need(receipt.get("parser_source") == digest(BASE/"account.py"), "unbound independent parser")
    need(receipt.get("requested_cycles") == next(int(x["argv"][x["argv"].index("--cycles")+1]) for x in receipt["commands"] if x["argv"][0].endswith("magnetar-verify")), "requested cycles binding")
    return True

def account(receipt_path, output=None):
    receipt = json.loads(Path(receipt_path).read_text())
    check_binding(receipt)
    folder = Path(receipt_path).resolve().parent
    need(digest(folder/"proof.bin") == receipt["files"][str((folder/"proof.bin").relative_to(ARTIFACT_ROOT))], "unbound proof argument")
    native = subprocess.run([str(BASE/"decode"), str(folder/"proof.bin"), str(folder/"vk.bin"), str(folder/"public.json")], capture_output=True, text=True)
    need(native.returncode == 0, "active decoder rejected: "+native.stderr[-500:])
    geom = {}
    header = next((s for s in native.stdout.splitlines() if s.startswith("ACCEPT_ROUNDTRIP ")), "")
    need(bool(header), "native result missing")
    for key, val in re.findall(r"(\w+)=(\d+)", header):
        geom[key] = int(val)
    for line in native.stdout.splitlines():
        if line.startswith(("G {", "ROM {", "RAM0 {")):
            key, val = line.split(" ", 1)
            geom[key] = json.loads(val)
    result = parse((folder/"proof.bin").read_bytes(), geom)
    result.update({"commit": receipt["commit"], "source_tree": receipt["source_tree"],
                   "proof_sha256": digest(folder/"proof.bin")["sha256"],
                   "vk_bytes": (folder/"vk.bin").stat().st_size,
                   "public_json_file_bytes": (folder/"public.json").stat().st_size,
                   "public_input_raw_bytes": len(bytes.fromhex(receipt["input_hex"])),
                   "security_bits": receipt["security_bits"], "classification": receipt["classification"],
                   "native_decoder_sha256": digest(BASE/"decode")["sha256"]})
    need(result["requested_cycles"] == receipt["requested_cycles"], "statement budget differs from receipt")
    result["field_slots"] = {"16_bytes": result["categories"].get("field128", 0)//16,
                             "32_bytes": result["categories"].get("field256", 0)//32}
    result["sumcheck_rounds"] = sum(s["rounds"] for s in result["sections"])
    result["round_message_field_slots_32_bytes"] = sum(
        x["bytes"]//32 for x in result["leaves"] if x["kind"] == "field256" and
        (".round[" in x["label"] or x["label"].endswith((".rounds", "/rounds"))))
    public = json.loads((folder/"public.json").read_text())
    result["public_raw_bytes"] = {k: len(bytes.fromhex(public[k])) for k in ("program", "input", "output")}
    result["external_file_total_bytes"] = result["proof_bytes"]+result["vk_bytes"]+result["public_json_file_bytes"]
    # Vk::to_bytes is fixed-size, independently partitioned in wire order.
    vk_parts = [("magic", 4), ("version", 4), ("security_bits_wire_field", 2), ("flags", 1),
                ("program_sha256", 32), ("cm_ROM", 32), ("log_rows_ROM", 4), ("cols_ROM", 4),
                ("cm_RAM0", 32), ("log_words_RAM", 4), ("entry_micro_pc", 4), ("machine_config_hash", 32)]
    pos = 0
    result["vk_partition"] = []
    for key, n in vk_parts:
        result["vk_partition"].append({"name": key, "start": pos, "end": pos+n, "bytes": n})
        pos += n
    need(pos == result["vk_bytes"], "VK sum-to-length")
    if output:
        Path(output).write_text(json.dumps(result, indent=2)+"\n")
    print(f"ACCOUNTED {result['proof_bytes']} bytes; sum-to-length PASS; T={result['T']} retired={result['retired']}")
    return result

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--receipt", required=True)
    p.add_argument("--output")
    args = p.parse_args()
    try:
        account(args.receipt, args.output)
    except (Reject, OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        print("REJECT accounting:", e, file=sys.stderr)
        sys.exit(1)
