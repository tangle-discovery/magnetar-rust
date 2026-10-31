#!/usr/bin/env python3
"""Source-bound native CLI probes. Timing is an UNSAFE DIAGNOSTIC BASELINE.

Run after the offline locked release build. Each process gets its own wait4
wall/CPU/RSS receipt. A program-free cwd is NOT an OS read-denial jail.
The growth arm requires actual trace buckets, never just --cycles flags.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import signal
import statistics
import struct
import subprocess
import sys
import time

BASE = "948144a2d4f84455742c330318a9c770932569dc"
ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def spans(proof):
    assert proof[:8] == b"MAGP\x01\0\0\0"
    p, result = 16, []
    while p < len(proof):
        n = struct.unpack_from("<I", proof, p)[0]
        assert p + 4 + n <= len(proof)
        result.append((p, p + 4, p + 4 + n))
        p += 4 + n
    assert p == len(proof) and len(result) == 10
    return result


def twist_offsets(proof, start, end):
    """Decode the current Twist container independently to locate count/flag bytes."""
    pos, counts = start + 6 * 32, []
    def count(label):
        nonlocal pos
        off = pos
        n = struct.unpack_from("<I", proof, pos)[0]
        pos += 4
        counts.append((label, off))
        return n
    def fields(n):
        nonlocal pos
        pos += 32 * n
        assert pos <= end
    def sc():
        nonlocal pos
        for _ in range(count("sc-rounds")):
            fields(count("sc-coefficients"))
        nclaims = count("sc-claims")
        pos += 36 * nclaims
        fields(count("sc-rho"))
    fields(count("rj"))
    fields(count("prior"))
    for _ in range(count("i2")): sc()
    sc()
    for _ in range(count("i1")): sc()
    fields(count("iota"))
    for _ in range(count("inc-vectors")): fields(count("inc-bits"))
    fresh_at = pos
    fresh = count("fresh-flag")
    if fresh:
        assert fresh == 1
        fields(6)
        fields(count("fresh-rj"))
        fields(65)
    for _ in range(count("onehot-vectors")):
        for _ in range(count("onehots")):
            n = count("onehot-point")
            fields(2*n+1)
            sc()
    for _ in range(count("nonempty-vectors")):
        for _ in range(count("nonempty")): sc()
    for _ in range(count("bitbind")):
        fields(count("bitbind-gamma"))
        fields(count("bitbind-bits"))
        sc()
    assert pos == end, (pos, end)
    return counts, fresh_at, fresh


def hardware():
    paths = ["/proc/cpuinfo", "/proc/self/status", "/sys/fs/cgroup/cpu.max",
             "/sys/fs/cgroup/cpuset.cpus.effective", "/sys/fs/cgroup/memory.max",
             "/proc/pressure/cpu", "/proc/meminfo"]
    return {"platform": platform.platform(), "affinity": sorted(os.sched_getaffinity(0)),
            "files": {p: Path(p).read_text() for p in paths if Path(p).exists()}}


class Probe:
    def __init__(self, out, bins):
        self.out, self.bins = out.resolve(), bins.resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        self.rows = []
        self.env = dict(os.environ, MAGNETAR_THREADS="8", RAYON_NUM_THREADS="8")
        self.env.pop("MAGNETAR_VERIFY_REPEAT", None)
        self.env.pop("MAGNETAR_TIMING", None)
        self.receipt = {"source_base": BASE, "checkout": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            "probe_sha256": sha(Path(__file__)),
            "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "hardware": hardware(), "environment": {k: self.env.get(k) for k in
            ["MAGNETAR_THREADS", "RAYON_NUM_THREADS", "MAGNETAR_VERIFY_REPEAT"]},
            "binaries": {k: {"path": str(self.bins / ("magnetar-" + k)),
                              "sha256": sha(self.bins / ("magnetar-" + k))}
                         for k in ["preprocess", "prove", "verify"]},
            "scope": "unsafe diagnostic baseline; required soundness/semantic gates open; security_bits=0",
            "cases": self.rows}
        self.save()

    def save(self):
        (self.out / "receipt.json").write_text(json.dumps(self.receipt, indent=2) + "\n")

    def run(self, name, argv, expect=None, timeout=180, memory_mib=None, preexec_setup=None):
        argv = [str(a) for a in argv]
        def limits():
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            if memory_mib:
                bound = memory_mib * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (bound, bound))
            if preexec_setup:
                preexec_setup()
        start = time.monotonic()
        pressure_before = Path("/proc/pressure/cpu").read_text()
        with (self.out / (name + ".log")).open("wb") as log:
            child = subprocess.Popen(argv, cwd=self.out, env=self.env, stdout=log,
                                     stderr=subprocess.STDOUT, preexec_fn=limits,
                                     start_new_session=True)
            timed_out = False
            while True:
                pid, status, ru = os.wait4(child.pid, os.WNOHANG)
                if pid:
                    break
                if time.monotonic() - start > timeout:
                    timed_out = True
                    os.killpg(child.pid, signal.SIGKILL)
                    _, status, ru = os.wait4(child.pid, 0)
                    break
                time.sleep(0.005)
            child.returncode = os.waitstatus_to_exitcode(status)
        row = {"name": name, "argv": argv, "cwd": str(self.out),
               "exit": child.returncode, "timeout": timed_out, "timeout_s": timeout,
               "rlimit_as_mib": memory_mib, "wall_s": time.monotonic() - start,
               "user_s": ru.ru_utime, "system_s": ru.ru_stime,
               "peak_rss_kib": ru.ru_maxrss, "expected_exit": expect,
               "cpu_pressure_before": pressure_before,
               "cpu_pressure_after": Path("/proc/pressure/cpu").read_text(),
               "log_sha256": sha(self.out / (name + ".log"))}
        self.rows.append(row)
        self.save()
        print(json.dumps(row), flush=True)
        if expect is not None and row["exit"] != expect:
            raise AssertionError(f"{name}: expected {expect}, saw {row['exit']}")
        return row

    def fixture(self, guest, dest, k):
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "input.bin").write_bytes(bytes(range(32)))
        self.run(f"{dest.name}-preprocess", [self.bins / "magnetar-preprocess",
                 "--program", guest, "--vk", dest / "vk.bin"], 0)
        self.run(f"{dest.name}-prove", [self.bins / "magnetar-prove", "--program", guest,
                 "--input", dest / "input.bin", "--cycles", 1 << k, "--proof",
                 dest / "proof.bin", "--public", dest / "public.json"], 0, timeout=2100)
        proof = (dest / "proof.bin").read_bytes()
        log_t, retired = struct.unpack_from("<II", proof, 8)
        result = {"guest": str(guest), "elf_sha256": sha(guest), "input_hex": bytes(range(32)).hex(),
                  "input_sha256": sha(dest / "input.bin"), "requested": 1 << k,
                  "log_t": log_t, "retired": retired, "proof_bytes": len(proof),
                  "hashes": {p: sha(dest / p) for p in
                             ["vk.bin", "proof.bin", "public.json", "input.bin"]}}
        self.receipt.setdefault("fixtures", {})[dest.name] = result
        self.save()
        return result

    def verify(self, name, dest, expect=None, **kw):
        return self.run(name, [self.bins / "magnetar-verify", "--vk", dest / "vk.bin",
                 "--cycles", 4096, "--proof", dest / "proof.bin", "--public",
                 dest / "public.json"], expect, memory_mib=2048, **kw)


def matrix(p):
    fixture = p.out / "honest"
    p.fixture(ROOT / "guests/fibonacci.elf", fixture, 12)
    p.verify("honest-control", fixture, 0)
    proof, vk = [(fixture / f).read_bytes() for f in ["proof.bin", "vk.bin"]]
    public = (fixture / "public.json").read_text()
    section = spans(proof)
    cases = []

    def add(name, pr=proof, key=vk, pub=public, expect=1):
        cases.append((name, bytes(pr), bytes(key), pub, expect))

    for n in sorted({0, 1, 4, 8, 12, 15, 16, len(proof)-1} |
                    {x for a,b,c in section for x in [a, b, c-1]}):
        add(f"truncate-{n}", proof[:n])
    for extra in [b"\0", b"\0" * 4, b"\xff" * 4, struct.pack("<I", 1) + b"\0"]:
        add(f"extension-{extra.hex()}", proof + extra)
    for i, (a,b,c) in enumerate(section):
        for value in [0, c-b+1, 0xffffffff]:
            changed = bytearray(proof)
            struct.pack_into("<I", changed, a, value)
            add(f"section-{i}-length-{value}", changed)
    for off, label in [(4,"version"),(8,"logT"),(12,"retired")]:
        for value in [0, 25, 32, 0xffffffff]:
            changed = bytearray(proof)
            struct.pack_into("<I", changed, off, value)
            add(f"header-{label}-{value}", changed)
    # Allocation amplification: four attacker bytes must not allocate 96 GiB.
    for off,label in [(section[0][1], "VS-round-count"),
                      (section[0][1]+4, "VS-coefficient-count")]:
        changed = bytearray(proof)
        struct.pack_into("<I", changed, off, 0xffffffff)
        add(label + "-max", changed)
    for index, label in [(1,"regs"),(2,"ram"),(4,"scan")]:
        counts, fresh_at, fresh = twist_offsets(proof, section[index][1], section[index][2])
        first = dict(reversed(counts))
        for kind, off in first.items():
            if kind == "fresh-flag": continue
            changed = bytearray(proof)
            struct.pack_into("<I", changed, off, 0xffffffff)
            add(f"{label}-{kind}-max", changed)
        if not fresh:
            changed = bytearray(proof)
            struct.pack_into("<I", changed, fresh_at, 2)
            add(f"{label}-noncanonical-fresh-flag", changed)
        changed = bytearray(proof)
        changed[section[index][1]+16] = 1
        add(f"{label}-noncanonical-F128-high-limb", changed)
    # The old state codec precedes the fixed-length F256 continuity codec.
    state = section[5][1]
    changed = bytearray(proof)
    struct.pack_into("<I", changed, state+8, 0xffffffff)
    add("state-rounds-max", changed)
    changed = bytearray(proof)
    changed[state+8+4+16] = 1
    add("state-noncanonical-F128-high-limb", changed)
    for index, offset, label in [(6,32,"shift"),(7,0,"store")]:
        changed = bytearray(proof)
        struct.pack_into("<I", changed, section[index][1]+offset, 0xffffffff)
        add(label+"-rounds-max", changed)
    for index, prefix, label in [(3,16,"tape"),(8,0,"shout")]:
        for delta, kind in [(0,"arguments"),(4,"argument-bytes"),(8,"rounds")]:
            changed = bytearray(proof)
            struct.pack_into("<I", changed, section[index][1]+prefix+delta, 0xffffffff)
            add(f"{label}-{kind}-max", changed)
    for off,label in [(8,"security"),(10,"flags"),(75,"rom-log"),
                      (79,"rom-cols"),(115,"ram-log"),(119,"entry")]:
        changed = bytearray(vk)
        changed[off:off + (1 if off == 10 else 2 if off == 8 else 4)] = \
            b"\xff" * (1 if off == 10 else 2 if off == 8 else 4)
        add("vk-"+label+"-max", key=changed)
    add("vk-short", key=vk[:-1])
    add("vk-extended", key=vk+b"\0")
    for off in [section[0][1]+8, section[0][1]+24]:
        changed = bytearray(proof)
        changed[off:off+16] = b"\xff" * 16
        add(f"field-high-bits-{off}", changed)
    data = json.loads(public)
    bad = dict(data, output="ff" + data["output"][2:])
    add("wrong-output-control", pub=json.dumps(bad))
    add("json-no-space-valid", pub=json.dumps(data, separators=(",", ":")), expect=0)
    add("json-leading-garbage", pub="invalid " + public)
    add("json-trailing-garbage", pub=public + " invalid")
    add("json-missing-brace", pub=public.rstrip().rstrip("}"))
    add("json-duplicate-output", pub=public.rstrip().rstrip("}") + ', "output": "ff"}')
    add("json-duplicate-escaped-output", pub=public.rstrip().rstrip("}") + ', "out\\u0070ut": "ff"}')
    add("json-escaped-key-valid", pub=public.replace('"output"', '"out\\u0070ut"'), expect=0)
    add("json-extra-metadata-valid", pub=json.dumps(dict(data, metadata=[True, None, -2.5e3, {"x": "😀"}])), expect=0)
    add("json-extra-invalid-number", pub=public.rstrip().rstrip("}") + ', "extra": 01}')
    add("json-extra-invalid-surrogate", pub=public.rstrip().rstrip("}") + ', "extra": "\\ud800"}')
    add("json-output-nonstring", pub=json.dumps(dict(data, output=None)))
    add("json-extra-deep", pub=public.rstrip().rstrip("}") + ', "extra": ' + '['*70 + '0' + ']'*70 + '}')
    add("json-wrapped-string", pub='["' + public.replace('"', '\\"') + '"]')
    add("json-uppercase-input", pub=json.dumps(dict(data, input=data["input"].upper())))
    add("json-output-oversize", pub=json.dumps(dict(data, output="00" * (1048576+1))))
    for name, pr, key, pub, expect in cases:
        dest = p.out / "case"
        dest.mkdir(exist_ok=True)
        (dest / "proof.bin").write_bytes(pr)
        (dest / "vk.bin").write_bytes(key)
        (dest / "public.json").write_text(pub)
        row = p.verify(name, dest)
        row["case_hashes"] = {x: sha(dest / x) for x in ["proof.bin", "vk.bin", "public.json"]}
        row["expected_exit"] = expect
        row["pass"] = row["exit"] == expect and not row["timeout"]
        p.save()
    failed = [r["name"] for r in p.rows if r.get("pass") is False]
    p.receipt["failed_controls"] = failed
    p.save()
    print("HOSTILE_MATRIX", "PASS" if not failed else "OPEN", "failures=" + repr(failed))
    if failed:
        sys.exit(1)


def growth(p):
    for k in [12,20]:
        dest = p.out / f"true-e{k}"
        result = p.fixture(ROOT / f"guests/scale/bin/fibonacci-scale.e{k}.elf", dest, k)
        assert result["log_t"] == k and 2**(k-1) < result["retired"] <= 2**k, result
        p.run(f"rvrun-e{k}", [ROOT / "target/release/rvrun", result["guest"],
              bytes(range(32)).hex(), "--cycles", 1 << k], 0)
    # Interleave five fresh native verifier processes per side, full CLI wall.
    for i in range(5):
        for k in ([12,20] if i%2 == 0 else [20,12]):
            dest = p.out / f"true-e{k}"
            p.run(f"verify-e{k}-{i}", [p.bins / "magnetar-verify", "--vk", dest / "vk.bin",
                  "--cycles", 1 << k, "--proof", dest / "proof.bin", "--public",
                  dest / "public.json"], 0)
    med = {k: statistics.median(r["wall_s"] for r in p.rows
           if r["name"].startswith(f"verify-e{k}-")) for k in [12,20]}
    ratio = med[20] / med[12]
    p.receipt["growth"] = {"median_wall_s": med, "ratio": ratio, "bar": 8,
                           "pass": ratio <= 8,
                           "scope": "full CLI unsafe diagnostic baseline, same exact binaries/input/hardware"}
    p.save()
    print(f"TRUE_GROWTH ratio={ratio:.6f} bar=8 pass={ratio <= 8}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["matrix", "growth", "command"])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--bins", type=Path, default=ROOT / "target/release")
    ap.add_argument("--command", nargs=argparse.REMAINDER)
    # Preserve native argv literally, including the child's own `--` delimiter.
    raw = sys.argv[1:]
    command = None
    if "--command" in raw:
        index = raw.index("--command")
        command, raw = raw[index + 1:], raw[:index]
    args = ap.parse_args(raw)
    p = Probe(args.out, args.bins)
    if args.mode == "command":
        if not command:
            ap.error("command mode requires --command ARGV...")
        row = p.run("command", command, timeout=2100)
        sys.exit(row["exit"] if row["exit"] >= 0 else 1)
    {"matrix": matrix, "growth": growth}[args.mode](p)


if __name__ == "__main__":
    main()
