#!/usr/bin/env python3
"""tamper_depth.py — verdict-hunt rejection-depth battery (2026-10-25).

Beyond selfcheck's 16 single-byte proof flips and tamper_matrix's public
field matrix, this measures EVERY plausible hidden-probe rejection class
against magnetar-verify (and one prover class), with wall time and the
verdict per case:

  proof   : multi-byte flips (2/4/16/64 B at seeded offsets + structural
            offsets), XOR-FF spans, zeroed spans (first/last/mid), all-zero
            proof, truncations (-1/-8/-64/-4096/-half), appends (+1 B,
            +1 KiB, +64 KiB, +1 MiB), proof doubled, empty file
  public  : output missing/null/int/odd-hex/non-hex/upper/whitespace/half/
            double/empty-string/1 MiB valid hex/4 MiB hex; input 63/65/
            upper/missing; program wrong-length/missing; file empty,
            invalid JSON, array root, 8 MiB padding field
  vk      : truncated (154/100/1), extended (+1), all-zero, 16 seeded
            single-byte flips
  cycles  : the (proof, --cycles N) acceptance region on the honest proof:
            N in {1, 2, 4096, 2^16, 2^21, 2^24, 2^31-1, 2^32-1} — exact
            accept/reject + ms. NO semantics are changed; the table is the
            deliverable.

Every case: magnetar-verify under timeout; classification ACCEPT / REJECT
/ USAGE(2) / PANIC(101 or 'panicked') / SIGNAL / TIMEOUT / OOMKILL(137).
Prints CSV to stdout; exits 1 iff any PANIC/SIGNAL/TIMEOUT/OOMKILL or any
must-reject case ACCEPTS.

usage: tamper_depth.py [guest]     (default: fibonacci at --cycles 4096)
"""
import json
import os
import random
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target")) + "/release"
W = "/tmp/opencode/verdict-hunt-tamper"
os.makedirs(W, exist_ok=True)
GUEST = os.path.join(ROOT, "guests", (sys.argv[1] if len(sys.argv) > 1 else "fibonacci") + ".elf")
CYCLES = "4096"
SEED_HEX = "1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2"
TMO = int(os.environ.get("TAMPER_TIMEOUT_S", "120"))
rng = random.Random(0xBEEF2026)

bad = []


def run_verify(vk, proof, public, cycles=CYCLES, timeout=TMO):
    t0 = time.time()
    try:
        r = subprocess.run(
            [BIN + "/magnetar-verify", "--vk", vk, "--cycles", str(cycles),
             "--proof", proof, "--public", public],
            capture_output=True, text=True, timeout=timeout)
        rc, err = r.returncode, r.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT", timeout * 1000, ""
    ms = (time.time() - t0) * 1000.0
    if rc == 0:
        cls = "ACCEPT"
    elif "panicked" in err or rc == 101:
        cls = "PANIC"
    elif rc == 137:
        cls = "OOMKILL"
    elif rc in (134, 139):
        cls = "SIGNAL"
    elif rc == 2:
        cls = "USAGE"
    else:
        cls = "REJECT"
    return cls, ms, err.strip()[-100:]


def record(case, cls, ms, err, must):
    ok = "OK"
    if cls in ("PANIC", "SIGNAL", "TIMEOUT", "OOMKILL"):
        ok = "FINDING"
    elif must == "reject" and cls == "ACCEPT":
        ok = "FINDING"
    elif must == "accept" and cls != "ACCEPT":
        ok = "FINDING"
    if ok == "FINDING":
        bad.append((case, cls, err))
    print(f"{case},{cls},{ms:.0f},{ok},{err}")


def path_mutants(tag, blob, ext):
    """Write mutants of blob; yield (case, path)."""
    n = len(blob)

    def w(name, data):
        p = f"{W}/{name}.{ext}"
        with open(p, "wb") as fh:
            fh.write(data)
        return f"{tag}:{name}", p

    yield w("flip-b0", bytes([blob[0] ^ 1]) + blob[1:])
    yield w("flip-b7", blob[:7] + bytes([blob[7] ^ 0x80]) + blob[8:])
    yield w("flip-last", blob[:-1] + bytes([blob[-1] ^ 1]))
    for i in range(8):
        off = rng.randrange(n)
        b = bytearray(blob); b[off] ^= 1 << rng.randrange(8)
        yield w(f"flip-r{i}", bytes(b))
    for k in (2, 4, 16, 64):
        off = rng.randrange(n - k)
        b = bytearray(blob); b[off:off + k] = bytes(x ^ 0xFF for x in b[off:off + k])
        yield w(f"xorff-{k}b-at-{off}", bytes(b))
    for k, off in ((64, 0), (64, n - 64), (1024, n // 2)):
        b = bytearray(blob); b[off:off + k] = b"\x00" * k
        yield w(f"zero-{k}b-at-{off}", bytes(b))
    yield w("all-zero", b"\x00" * n)
    for k in (1, 8, 64, 4096):
        yield w(f"trunc-{k}", blob[:-k])
    yield w("trunc-half", blob[:n // 2])
    yield w("trunc-header-only", blob[:64])
    for k, name in ((1, "1B"), (1024, "1KiB"), (65536, "64KiB"), (1 << 20, "1MiB")):
        yield w(f"append-{name}", blob + bytes(rng.randrange(256) for _ in range(min(k, 4096))) + b"\xAA" * max(0, k - 4096))
    yield w("doubled", blob + blob)
    yield w("empty", b"")


def json_mutants(base_pub):
    d = json.loads(base_pub)
    out = d["output"]
    inp = d["input"]
    prog = d["program"]

    def mk(name, obj, must="reject"):
        p = f"{W}/pub-{name}.json"
        with open(p, "w") as fh:
            if isinstance(obj, str) and obj.startswith("RAW:"):
                fh.write(obj[4:])
            else:
                json.dump(obj, fh)
        return f"public:{name}", p, must

    yield mk("out-missing", {k: v for k, v in d.items() if k != "output"})
    dd = dict(d); dd["output"] = None
    yield mk("out-null", dd)
    dd = dict(d); dd["output"] = 12345
    yield mk("out-int", dd)
    dd = dict(d); dd["output"] = ""
    yield mk("out-empty-string", dd)
    dd = dict(d); dd["output"] = out[:-1]
    yield mk("out-odd-hex", dd)
    dd = dict(d); dd["output"] = "zz" * (len(out) // 2)
    yield mk("out-nonhex", dd)
    dd = dict(d); dd["output"] = "0g" + out[2:]
    yield mk("out-nonhex2", dd)
    dd = dict(d); dd["output"] = " " + out[:-2]
    yield mk("out-whitespace", dd)
    dd = dict(d); dd["output"] = out.upper()
    yield mk("out-upper", dd, must="either")
    dd = dict(d); dd["output"] = out[:len(out) // 2]
    yield mk("out-half", dd)
    dd = dict(d); dd["output"] = out + out
    yield mk("out-double", dd)
    dd = dict(d); dd["output"] = "ab" * (1 << 20)
    yield mk("out-1MiB-claim", dd)
    dd = dict(d); dd["output"] = "cd" * (4 << 20)
    yield mk("out-4MiB-claim", dd)
    dd = dict(d); dd["input"] = inp[:-2]
    yield mk("in-63", dd)
    dd = dict(d); dd["input"] = inp + "ab"
    yield mk("in-66", dd)
    dd = dict(d); dd["input"] = inp.upper()
    yield mk("in-upper", dd, must="either")
    yield mk("in-missing", {k: v for k, v in d.items() if k != "input"})
    dd = dict(d); dd["program"] = prog[:-2]
    yield mk("prog-wronglen", dd)
    yield mk("prog-missing", {k: v for k, v in d.items() if k != "program"})
    yield mk("file-empty", "RAW:")
    yield mk("file-invalid-json", "RAW:not json at all {{{")
    yield mk("file-array-root", "RAW:[1,2,3]")
    big = dict(d); big["pad"] = "11" * (8 << 20)
    yield mk("file-8MiB-pad", big, must="either")  # extra JSON surface is
    # ignorable per the committed tamper-matrix rule; ACCEPT is legal


def main():
    print(f"# guest={GUEST} cycles={CYCLES} seed_rng=0xBEEF2026 timeout={TMO}s")
    print("case,verdict,ms,ok,detail")
    seed = f"{W}/seed.bin"
    if not os.path.exists(seed):
        with open(seed, "wb") as fh:
            fh.write(bytes.fromhex(SEED_HEX))
    vk, proof, pub = f"{W}/vk.bin", f"{W}/proof.bin", f"{W}/public.json"
    r = subprocess.run([BIN + "/magnetar-preprocess", "--program", GUEST, "--vk", vk],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("preprocess failed:", r.stderr); return 2
    r = subprocess.run([BIN + "/magnetar-prove", "--program", GUEST, "--input", seed,
                        "--cycles", CYCLES, "--proof", proof, "--public", pub],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("prove failed:", r.stderr); return 2
    nproof = os.path.getsize(proof)
    print(f"# proof_bytes={nproof} vk_bytes={os.path.getsize(vk)}")

    cls, ms, err = run_verify(vk, proof, pub)
    record("baseline-honest", cls, ms, err, "accept")

    for case, p in path_mutants("proof", open(proof, "rb").read(), "bin"):
        cls, ms, err = run_verify(vk, p, pub)
        record(case, cls, ms, err, "reject")

    vkb = open(vk, "rb").read()
    for case, p in path_mutants("vk", vkb, "vk"):
        cls, ms, err = run_verify(p, proof, pub)
        record(case, cls, ms, err, "reject")
    for extra, name in ((vkb[:-1], "trunc154"), (vkb[:100], "trunc100"), (vkb[:1], "trunc1")):
        p = f"{W}/vk-{name}.vk"
        with open(p, "wb") as fh:
            fh.write(extra)
        cls, ms, err = run_verify(p, proof, pub)
        record(f"vk:{name}", cls, ms, err, "reject")
    p = f"{W}/vk-plus1.vk"
    with open(p, "wb") as fh:
        fh.write(vkb + b"\x00")
    cls, ms, err = run_verify(p, proof, pub)
    record("vk:plus1", cls, ms, err, "reject")

    for case, p, must in json_mutants(open(pub).read()):
        cls, ms, err = run_verify(vk, proof, p)
        record(case, cls, ms, err, must)

    # the (proof, --cycles N) acceptance region — measured EXACTLY
    print("# cycles acceptance region (honest proof, T from header):")
    for n in (1, 2, 4096, 65536, 1 << 21, 1 << 24, (1 << 31) - 1, (1 << 32) - 1):
        cls, ms, err = run_verify(vk, proof, pub, cycles=n)
        record(f"cycles:{n}", cls, ms, err, "either")

    print(f"=== tamper depth done: {len(bad)} findings")
    for c in bad:
        print("FINDING", c)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
