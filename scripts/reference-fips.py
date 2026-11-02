#!/usr/bin/env python3
"""Compare the delivered hash guests with NIST SHA-256 and FIPS 202 Keccak-f[1600] vectors.

Oracles, none of them the check's own Python:
  nist      SHA256ShortMsg.rsp (CAVP byte-oriented vectors) and the XKCP
            KeccakF-1600-IntermediateValues.txt states, read from --vectors
  openssl   `openssl dgst -sha256` as a separate process
  rust      scripts/fips-oracle, a tiny program over the vendored RustCrypto
            sha2 and keccak crates, built offline from vendor/
  fips202   a Keccak-f[1600] written here from the FIPS 202 text: round
            constants from the rc(t) LFSR (§3.2.5), rotation offsets from the
            (x,y) -> (y, 2x+3y) walk (§3.2.2), lanes x+5y little-endian (§3.1.2)
  hashlib   Python's OpenSSL-backed SHA-256 and SHA3-256, listed for information

Before any guest runs, the oracles are validated against the NIST and XKCP
vectors (every CAVP SHA-256 message; both XKCP permutation examples; SHA3-256 of
sample messages through the fips202 sponge against hashlib.sha3_256). A guest case
passes only when the guest output equals every applicable oracle byte for byte.

How a vector is driven through the ABI: the guests read the 32-byte seed with
ECALL 2. sha256 hashes the seed itself, so a CAVP message of exactly 256 bits is
the seed. keccak-f1600 loads lanes 0..3 from the seed and zeroes lanes 4..24, so
the XKCP all-zero example is the zero seed; the second XKCP example starts from a
state with nonzero lanes beyond lane 3 and cannot be driven, it validates the
oracles instead. sha256-merkle-path derives its 33- and 64-byte messages
internally, so its vectors are the oracle compositions on the seed.

  python3 scripts/reference-fips.py --fresh-seeds artifacts/verify-growth/references/seeds.json \
      --out /tmp/fips/receipt.json

prints FIPS_GUESTS_PASS cases=... failed=0 when every case passes.
"""
import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOUNDARY_SEEDS = {"zero": "00" * 32, "ones": "ff" * 32, "ascending": bytes(range(32)).hex(),
                  "descending": bytes(reversed(range(32))).hex()}
M64 = (1 << 64) - 1


def sha(data):
    return hashlib.sha256(data).hexdigest()


# ---- FIPS 202 Keccak-f[1600] from the specification text -------------------

def _rc_bit(t):
    """FIPS 202 §3.2.5 Algorithm 5: rc(t) from the LFSR x^8 + x^6 + x^5 + x^4 + 1."""
    if t % 255 == 0:
        return 1
    r = 0b10000000  # R = 1 0000000, R[0] is the leftmost bit
    for _ in range(t % 255):
        r <<= 1  # R = 0 || R
        r8 = (r >> 0) & 1  # R[8], the bit shifted out on the right
        r ^= r8 << 8  # clear R[8] back out below after folding
        r ^= r8 << 4  # R[4] ^= R[8]  (bit positions counted from the left: R[0] is bit 8)
        r ^= r8 << 3  # R[5]
        r ^= r8 << 2  # R[6]
        r &= 0xFF
    return (r >> 7) & 1


def _rc_bit_ref(t):
    """The same LFSR written with explicit left-indexed bit lists, as in the spec."""
    if t % 255 == 0:
        return 1
    R = [1, 0, 0, 0, 0, 0, 0, 0]
    for _ in range(t % 255):
        R = [0] + R
        R[0] ^= R[8]
        R[4] ^= R[8]
        R[5] ^= R[8]
        R[6] ^= R[8]
        R = R[:8]
    return R[0]


def fips202_round_constants():
    rc = []
    for ir in range(24):
        v = 0
        for j in range(7):
            v |= _rc_bit_ref(j + 7 * ir) << ((1 << j) - 1)
        rc.append(v)
    return rc


def fips202_rho_offsets():
    off = {(0, 0): 0}
    x, y = 1, 0
    for t in range(24):
        off[(x, y)] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return off


RC = fips202_round_constants()
RHO = fips202_rho_offsets()


def rotl(v, n):
    n %= 64
    return ((v << n) | (v >> (64 - n))) & M64 if n else v


def keccak_f1600_fips202(lanes):
    """One Keccak-f[1600] on 25 lanes indexed x + 5*y (FIPS 202 §3.1.2 ordering)."""
    A = {(x, y): lanes[x + 5 * y] & M64 for x in range(5) for y in range(5)}
    for ir in range(24):
        C = {x: A[(x, 0)] ^ A[(x, 1)] ^ A[(x, 2)] ^ A[(x, 3)] ^ A[(x, 4)] for x in range(5)}
        D = {x: C[(x - 1) % 5] ^ rotl(C[(x + 1) % 5], 1) for x in range(5)}
        A = {(x, y): A[(x, y)] ^ D[x] for x in range(5) for y in range(5)}            # theta
        A = {(x, y): rotl(A[(x, y)], RHO[(x, y)]) for x in range(5) for y in range(5)}  # rho
        A = {(x, y): A[((x + 3 * y) % 5, x)] for x in range(5) for y in range(5)}       # pi
        A = {(x, y): A[(x, y)] ^ ((~A[((x + 1) % 5, y)] & M64) & A[((x + 2) % 5, y)])
             for x in range(5) for y in range(5)}                                       # chi
        A[(0, 0)] ^= RC[ir]                                                             # iota
    return [A[(x, y)] for y in range(5) for x in range(5)]


def lanes_from_bytes(b):
    assert len(b) == 200
    return [int.from_bytes(b[8 * i:8 * i + 8], "little") for i in range(25)]


def bytes_from_lanes(lanes):
    return b"".join(v.to_bytes(8, "little") for v in lanes)


def sha3_256_fips202(msg):
    """SHA3-256 = KECCAK[512](M || 01, 256): rate 1088 bits, pad10*1 with the 01 suffix (§6.1, §5.1)."""
    rate = 136
    padded = bytearray(msg) + b"\x06"
    while len(padded) % rate:
        padded += b"\x00"
    padded[-1] |= 0x80
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = bytes(padded[off:off + rate]) + bytes(200 - rate)
        state = [s ^ l for s, l in zip(state, lanes_from_bytes(block))]
        state = keccak_f1600_fips202(state)
    return bytes_from_lanes(state)[:32]


# ---- vectors ---------------------------------------------------------------

def parse_rsp(path):
    cases = []
    cur = {}
    for line in path.read_text().splitlines():
        m = re.match(r"^(Len|Msg|MD) = (\S*)$", line.strip())
        if not m:
            continue
        cur[m.group(1)] = m.group(2)
        if m.group(1) == "MD":
            n = int(cur["Len"])
            msg = bytes.fromhex(cur["Msg"]) if n else b""
            assert len(msg) * 8 == n, (cur, len(msg))
            cases.append((n, msg, cur["MD"].lower()))
            cur = {}
    return cases


def parse_xkcp(path):
    """The Keccak-f[1600] examples as (title, input lanes, output lanes).

    Each example block starts with "Input of permutation:" and ends with "State after
    permutation:"; both are followed by a "Same, with lanes as 64-bit words" block of
    five lines of five lanes (lane x+5y at row y, column x). The per-round
    intermediate states between them are skipped.
    """
    text = path.read_text().splitlines()

    def lanes_after(j):
        while not text[j].startswith("Same, with lanes as 64-bit words"):
            j += 1
        lanes = []
        for k in range(1, 6):
            lanes += [int(w, 16) for w in text[j + k].split()]
        assert len(lanes) == 25
        return lanes

    examples = []
    title = None
    inp = None
    for i, line in enumerate(text):
        if line.startswith("+++ Example"):
            title = line.strip("+ ")
        elif line.startswith("Input of permutation:") and title:
            inp = lanes_after(i)
        elif line.startswith("State after permutation:") and inp is not None:
            # the output is given as 200 bytes in memory order: lane x+5y is bytes 8(x+5y).. little-endian
            examples.append((title, inp, lanes_from_bytes(bytes.fromhex(text[i + 1].replace(" ", "")))))
            title, inp = None, None
    return examples


# ---- oracles ---------------------------------------------------------------

class Oracles:
    def __init__(self, binary):
        self.binary = binary
        self.openssl_version = subprocess.check_output(["openssl", "version"], text=True).strip()

    def rust(self, cmd, hexarg):
        p = subprocess.run([str(self.binary)], input=f"{cmd} {hexarg}\n", capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            raise RuntimeError(p.stderr)
        return p.stdout.strip()

    def rust_sha256(self, msg):
        return self.rust("sha256", msg.hex() if msg else "-")

    def rust_keccak(self, lanes):
        return lanes_from_bytes(bytes.fromhex(self.rust("keccakf1600", bytes_from_lanes(lanes).hex())))

    @staticmethod
    def openssl_sha256(msg):
        p = subprocess.run(["openssl", "dgst", "-sha256", "-r"], input=msg, capture_output=True, timeout=60)
        return p.stdout.decode().split()[0]


def build_oracle(target_dir):
    manifest = ROOT / "scripts/fips-oracle/Cargo.toml"
    subprocess.run(["cargo", "build", "--release", "--offline", "--locked", "--manifest-path", str(manifest),
                    "--target-dir", str(target_dir)], check=True, capture_output=True, text=True)
    return Path(target_dir) / "release/fips-oracle"


def run_guest(name, seed, budget=1048576):
    elf = ROOT / "guests" / (name + ".elf")
    cmd = [str(ROOT / "target/release/rvrun"), str(elf), seed.hex(), "--cycles", str(budget)]
    p = subprocess.run(cmd, text=True, capture_output=True, timeout=300)
    m = re.search(r"cycles: (\d+)", p.stderr)
    return {"command": cmd, "exit": p.returncode, "output": p.stdout.strip(),
            "retired": int(m.group(1)) if m else None, "stderr": p.stderr.strip()[-200:]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, default=ROOT)
    ap.add_argument("--out", type=Path, help="receipt JSON path")
    ap.add_argument("--vectors", type=Path, default=ROOT / "artifacts/verify-growth/references/fips/vectors",
                    help="directory holding SHA256ShortMsg.rsp, optional SHA256LongMsg.rsp and KeccakF-1600-IntermediateValues.txt")
    ap.add_argument("--fresh-seeds", type=Path, help="JSON object of named seeds added to the four boundary seeds")
    ap.add_argument("--derived", type=int, default=16, help="extra seeds sha256('magnetar-20261031f-fips:' || i)")
    ap.add_argument("--target-dir", type=Path, default=Path(os.environ.get("FIPS_ORACLE_TARGET", "/tmp/fips-oracle-target")))
    args = ap.parse_args()
    root = args.repo.resolve()

    # 1. vectors
    short_path = args.vectors / "SHA256ShortMsg.rsp"
    long_path = args.vectors / "SHA256LongMsg.rsp"
    xkcp_path = args.vectors / "KeccakF-1600-IntermediateValues.txt"
    cavp = parse_rsp(short_path) + (parse_rsp(long_path) if long_path.exists() else [])
    xkcp = parse_xkcp(xkcp_path)
    legacy = json.loads((root / "docs/sources/reference-vectors/fips.json").read_text())
    if sha(xkcp_path.read_bytes()) != legacy["keccak_f1600_zero"]["source_sha256"]:
        raise RuntimeError("XKCP vector file digest differs from docs/sources/reference-vectors/fips.json")

    # 2. oracles and their validation against the vectors
    oracle = Oracles(build_oracle(args.target_dir))
    validation = {"cavp_sha256": {"vectors": len(cavp), "hashlib": 0, "openssl": 0, "rust_sha2": 0, "failures": []},
                  "xkcp_keccak": {"examples": len(xkcp), "rust_keccak": 0, "fips202_python": 0, "failures": []},
                  "sha3_256_vs_hashlib": {"messages": 0, "agree": 0}}
    for n, msg, md in cavp:
        for label, got in (("hashlib", hashlib.sha256(msg).hexdigest()), ("openssl", oracle.openssl_sha256(msg)),
                           ("rust_sha2", oracle.rust_sha256(msg))):
            if got == md:
                validation["cavp_sha256"][label] += 1
            else:
                validation["cavp_sha256"]["failures"].append({"len_bits": n, "oracle": label, "got": got, "md": md})
    for title, inp, outp in xkcp:
        for label, got in (("rust_keccak", oracle.rust_keccak(inp)), ("fips202_python", keccak_f1600_fips202(inp))):
            if got == outp:
                validation["xkcp_keccak"][label] += 1
            else:
                validation["xkcp_keccak"]["failures"].append({"example": title, "oracle": label})
    for msg in [b"", b"abc", bytes(range(200)), b"magnetar" * 40]:
        validation["sha3_256_vs_hashlib"]["messages"] += 1
        validation["sha3_256_vs_hashlib"]["agree"] += sha3_256_fips202(msg) == hashlib.sha3_256(msg).digest()
    v = validation
    oracles_ok = (not v["cavp_sha256"]["failures"] and v["cavp_sha256"]["rust_sha2"] == len(cavp)
                  and v["cavp_sha256"]["openssl"] == len(cavp) and not v["xkcp_keccak"]["failures"]
                  and v["xkcp_keccak"]["rust_keccak"] == len(xkcp) == v["xkcp_keccak"]["fips202_python"]
                  and v["sha3_256_vs_hashlib"]["agree"] == v["sha3_256_vs_hashlib"]["messages"])

    # 3. seeds
    seeds = dict(BOUNDARY_SEEDS)
    if args.fresh_seeds:
        for k, s in json.loads(args.fresh_seeds.read_text()).items():
            assert len(bytes.fromhex(s)) == 32 and s not in seeds.values(), k
            seeds[k] = s
    for i in range(args.derived):
        seeds[f"derived{i}"] = hashlib.sha256(b"magnetar-20261031f-fips:" + bytes([i])).hexdigest()

    rows = []

    def case(guest, seed, vector_source, expected, oracles_used):
        r = run_guest(guest, seed)
        r.update(guest=guest, elf_sha256=sha((root / "guests" / (guest + ".elf")).read_bytes()), seed_hex=seed.hex(),
                 vector=vector_source, expected=expected, oracles=oracles_used,
                 pass_=(r["exit"] == 0 and r["output"] == expected and all(o == expected for o in oracles_used.values())))
        rows.append(r)

    # 3a. NIST vectors driven directly: CAVP messages of exactly 256 bits through sha256
    for n, msg, md in cavp:
        if n == 256:
            case("sha256", msg, f"NIST CAVP SHA256ShortMsg.rsp Len={n}", md,
                 {"openssl": oracle.openssl_sha256(msg), "rust_sha2": oracle.rust_sha256(msg),
                  "hashlib": hashlib.sha256(msg).hexdigest()})
    # 3b. XKCP all-zero example through keccak-f1600 (lanes 0..3 from the zero seed, lanes 4..24 zero)
    for title, inp, outp in xkcp:
        if all(v == 0 for v in inp):
            case("keccak-f1600", bytes(32), "XKCP KeccakF-1600-IntermediateValues.txt: " + title,
                 bytes_from_lanes(outp).hex(), {"rust_keccak": bytes_from_lanes(oracle.rust_keccak(inp)).hex(),
                                                 "fips202_python": bytes_from_lanes(keccak_f1600_fips202(inp)).hex()})
    # 3c. seeds through all three guests against the validated oracles
    for sname, shex in seeds.items():
        seed = bytes.fromhex(shex)
        case("sha256", seed, f"seed {sname}", oracle.rust_sha256(seed),
             {"openssl": oracle.openssl_sha256(seed), "hashlib": hashlib.sha256(seed).hexdigest()})
        a = int.from_bytes(seed[:8], "little")
        exp = {}
        for label, h256 in (("rust_sha2", lambda m: bytes.fromhex(oracle.rust_sha256(m))),
                            ("openssl", lambda m: bytes.fromhex(oracle.openssl_sha256(m))),
                            ("hashlib", lambda m: hashlib.sha256(m).digest())):
            h = h256(seed)
            for j in range(2):
                s = h256(seed + bytes([j]))
                h = h256(s + h if (a >> j) & 1 else h + s)
            exp[label] = h.hex()
        case("sha256-merkle-path", seed, f"seed {sname}", exp["rust_sha2"], {"openssl": exp["openssl"], "hashlib": exp["hashlib"]})
        lanes = [int.from_bytes(seed[8 * i:8 * i + 8], "little") for i in range(4)] + [0] * 21
        case("keccak-f1600", seed, f"seed {sname}", bytes_from_lanes(oracle.rust_keccak(lanes)).hex(),
             {"fips202_python": bytes_from_lanes(keccak_f1600_fips202(lanes)).hex()})

    failed = sum(not r["pass_"] for r in rows)
    status = "PASS" if oracles_ok and not failed else "FAIL"
    # 4. ruler calibration: degraded reports must not pass
    def judge(rs):
        return all(r["exit"] == 0 and r["output"] and r["output"] == r["expected"]
                   and all(o == r["expected"] for o in r["oracles"].values()) for r in rs) and len(rs) == len(rows)
    canaries = []
    for name in ["changed-output", "empty-output", "missing-case", "failed-guest", "oracle-disagrees"]:
        bad = json.loads(json.dumps(rows))
        if name == "changed-output":
            bad[0]["output"] = ("00" if bad[0]["output"][:2] == "ff" else "ff") + bad[0]["output"][2:]
        elif name == "empty-output":
            bad[0]["output"] = ""
        elif name == "missing-case":
            bad.pop()
        elif name == "failed-guest":
            bad[0]["exit"] = 1
        else:
            k = next(iter(bad[0]["oracles"]))
            bad[0]["oracles"][k] = "00" * 32
        if judge(bad):
            raise RuntimeError("invalid report accepted: " + name)
        canaries.append({"name": name, "rejected": True})

    report = dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), host=platform.node(),
                  source=subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip(),
                  runner_sha256=sha((root / "target/release/rvrun").read_bytes()),
                  oracle={"binary_sha256": sha(oracle.binary.read_bytes()),
                          "source_sha256": sha((root / "scripts/fips-oracle/src/main.rs").read_bytes()),
                          "crates": {"sha2": "vendor/sha2 0.11.1 (RustCrypto)", "keccak": "vendor/keccak 0.2.2 (RustCrypto)"},
                          "rustc": subprocess.run(["rustc", "--version"], capture_output=True, text=True).stdout.strip(),
                          "openssl": oracle.openssl_version, "python": platform.python_version()},
                  vectors={"SHA256ShortMsg.rsp": sha(short_path.read_bytes()),
                           "SHA256LongMsg.rsp": sha(long_path.read_bytes()) if long_path.exists() else "absent",
                           "KeccakF-1600-IntermediateValues.txt": sha(xkcp_path.read_bytes()),
                           "nist_archive_sha256": legacy["sha256"]["archive_sha256"],
                           "nist_archive_url": legacy["sha256"]["source"], "xkcp_url": legacy["keccak_f1600_zero"]["source"]},
                  fips202_constants={"round_constants": [f"{c:016x}" for c in RC],
                                     "rho_offsets": {f"{x},{y}": RHO[(x, y)] for x in range(5) for y in range(5)}},
                  oracle_validation=validation, seeds=seeds, rows=rows, calibration=canaries,
                  scope="guest hash outputs against NIST/XKCP vectors and independent implementations, budget 1048576; "
                        "no proof, ISA or cycle-contract conclusion")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=1) + "\n")
    print(f"FIPS_GUESTS_{status} cases={len(rows)} failed={failed} cavp_vectors={len(cavp)} "
          f"cavp_rust_sha2={v['cavp_sha256']['rust_sha2']} cavp_openssl={v['cavp_sha256']['openssl']} "
          f"xkcp_examples={len(xkcp)} xkcp_rust={v['xkcp_keccak']['rust_keccak']} xkcp_fips202={v['xkcp_keccak']['fips202_python']} "
          f"calibration={len(canaries)}")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
