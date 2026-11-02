#!/usr/bin/env python3
"""Development ruler over all 15 delivered guests at one --cycles request.

For each guest: preprocess (key < 4096 B), prove with a fresh seed, verify in a
directory holding only key/proof/public, then require rejection of four byte
flips, a changed claimed output, a changed request and the proof against another
program's key, and require the public output to equal scripts/workload-reference.py.
Prints one table row per guest and one summary line:
  CHECK_ALL_GUESTS PASS 15/15 cycles=4096 commit=<sha>
Exit 0 only when every guest passes every control. --out writes a JSON receipt.
"""
import argparse, hashlib, json, os, platform, re, resource, shutil, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

def rusage():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime

def run(argv, cwd=None):
    t0, c0 = time.monotonic(), rusage()
    p = subprocess.run([str(a) for a in argv], cwd=cwd, capture_output=True, text=True)
    return p, time.monotonic() - t0, rusage() - c0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cycles", type=int, default=4096)
    ap.add_argument("--guests", default="", help="comma list; default: every manifest guest")
    ap.add_argument("--seed-hex", default="", help="fixed seed for every guest; default fresh random")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--bin", type=Path, default=Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "release")
    args = ap.parse_args()
    import importlib.util as _u; _s=_u.spec_from_file_location("workload_reference", ROOT / "scripts" / "workload-reference.py"); _m=_u.module_from_spec(_s); _s.loader.exec_module(_m); MODELS=_m.MODELS
    manifest = json.load(open(ROOT / "magnetar.json"))
    guests = args.guests.split(",") if args.guests else list(manifest["guests"])
    work = Path(tempfile.mkdtemp(prefix="check-all-guests."))
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    rows, ok_all = [], True
    other_vk = None
    for name in guests:
        elf = ROOT / manifest["guests"][name]
        d = work / name
        d.mkdir()
        seed = bytes.fromhex(args.seed_hex) if args.seed_hex else os.urandom(32)
        (d / "seed.bin").write_bytes(seed)
        row = {"guest": name, "seed": seed.hex(), "controls": {}}
        def ctl(label, cond, detail=""):
            row["controls"][label] = bool(cond)
            if not cond:
                row.setdefault("failures", []).append(f"{label}: {detail[-400:]}")
        p, _, _ = run([args.bin / "magnetar-preprocess", "--program", elf, "--vk", d / "vk.bin"])
        ctl("preprocess", p.returncode == 0, p.stderr)
        vk_bytes = (d / "vk.bin").stat().st_size if (d / "vk.bin").exists() else -1
        ctl("vk<4096", 0 < vk_bytes < 4096, str(vk_bytes))
        p, wall, cpu = run([args.bin / "magnetar-prove", "--program", elf, "--input", d / "seed.bin",
                            "--cycles", args.cycles, "--proof", d / "proof.bin", "--public", d / "public.json"])
        ctl("prove", p.returncode == 0 and (d / "proof.bin").exists(), p.stderr)
        m = re.search(r"\[cycles-floor\] guest retired (\d+)", p.stderr)
        row.update(prove_wall_s=round(wall, 3), prove_cpu_s=round(cpu, 3),
                   overran=bool(m), retired_overrun=int(m.group(1)) if m else None,
                   proof_bytes=(d / "proof.bin").stat().st_size if (d / "proof.bin").exists() else -1,
                   vk_bytes=vk_bytes)
        if not row["controls"]["prove"]:
            rows.append(row); ok_all = False; continue
        pub = json.loads((d / "public.json").read_text())
        ctl("public.input", pub.get("input") == seed.hex(), str(pub.get("input")))
        ctl("public.program", bool(re.fullmatch(r"[0-9a-f]+", pub.get("program", ""))), str(pub.get("program")))
        want = MODELS[name](seed).hex()
        ctl("output==reference", pub.get("output") == want, f"got {pub.get('output')} want {want}")
        jail = d / "jail"; jail.mkdir()
        for f in ("vk.bin", "proof.bin", "public.json"):
            shutil.copy(d / f, jail / f)
        verify = [args.bin / "magnetar-verify", "--vk", "vk.bin", "--proof", "proof.bin", "--public", "public.json", "--cycles"]
        p, vwall, _ = run(verify + [args.cycles], cwd=jail)
        ctl("jail-verify", p.returncode == 0, p.stderr)
        row["verify_ms"] = round(vwall * 1e3, 2)
        p, _, _ = run(verify + [args.cycles + 1], cwd=jail)
        ctl("changed-request-rejects", p.returncode != 0, p.stderr)
        proof = (d / "proof.bin").read_bytes()
        n = len(proof)
        for pos in sorted({n // 4, n // 2, (3 * n) // 4, n - 1}):
            bad = bytearray(proof); bad[pos] ^= 1
            (jail / "flip.bin").write_bytes(bad)
            p, _, _ = run([args.bin / "magnetar-verify", "--vk", "vk.bin", "--proof", "flip.bin", "--public", "public.json", "--cycles", args.cycles], cwd=jail)
            ctl(f"flip@{pos}-rejects", p.returncode != 0, p.stderr)
        out = bytearray(bytes.fromhex(pub["output"]))
        if out:
            out[0] ^= 1
            (jail / "bad.json").write_text(json.dumps(dict(pub, output=out.hex())))
            p, _, _ = run([args.bin / "magnetar-verify", "--vk", "vk.bin", "--proof", "proof.bin", "--public", "bad.json", "--cycles", args.cycles], cwd=jail)
            ctl("changed-output-rejects", p.returncode != 0, p.stderr)
        if other_vk is not None:
            shutil.copy(other_vk, jail / "other.bin")
            p, _, _ = run([args.bin / "magnetar-verify", "--vk", "other.bin", "--proof", "proof.bin", "--public", "public.json", "--cycles", args.cycles], cwd=jail)
            ctl("cross-key-rejects", p.returncode != 0, p.stderr)
        other_vk = d / "vk.bin"
        row["pass"] = all(row["controls"].values())
        ok_all &= row["pass"]
        rows.append(row)
        print(f"{name:22s} {'PASS' if row['pass'] else 'FAIL':4s} prove {row['prove_wall_s']:7.2f}s wall {row['prove_cpu_s']:8.2f}s cpu  proof {row['proof_bytes']:9d} B  vk {vk_bytes:4d} B  verify {row['verify_ms']:7.2f} ms"
              + (f"  overran: retired {row['retired_overrun']}" if row['overran'] else "")
              + ("" if row["pass"] else "  " + "; ".join(row.get("failures", []))), flush=True)
    # first guest's cross-key probe against the last guest's key
    if len(rows) > 1 and rows[0].get("pass") is not None and other_vk is not None:
        d = work / rows[0]["guest"]; jail = d / "jail"
        shutil.copy(other_vk, jail / "other.bin")
        p, _, _ = run([args.bin / "magnetar-verify", "--vk", "other.bin", "--proof", "proof.bin", "--public", "public.json", "--cycles", args.cycles], cwd=jail)
        rows[0]["controls"]["cross-key-rejects"] = p.returncode != 0
        rows[0]["pass"] = all(rows[0]["controls"].values()); ok_all &= rows[0]["pass"]
    npass = sum(1 for r in rows if r.get("pass"))
    summary = f"CHECK_ALL_GUESTS {'PASS' if ok_all and npass == len(guests) else 'FAIL'} {npass}/{len(guests)} cycles={args.cycles} commit={commit[:12]}"
    print(summary, flush=True)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        receipt = dict(summary=summary, commit=commit, cycles=args.cycles, host=platform.node(),
                       cpu=subprocess.run(["lscpu"], capture_output=True, text=True).stdout,
                       nproc=os.cpu_count(), rustc=subprocess.run(["rustc", "-V"], capture_output=True, text=True).stdout.strip(),
                       binaries={b: hashlib.sha256((args.bin / b).read_bytes()).hexdigest() for b in ("magnetar-preprocess", "magnetar-prove", "magnetar-verify")},
                       rows=rows)
        (args.out / "check-all-guests.json").write_text(json.dumps(receipt, indent=1) + "\n")
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(0 if ok_all and npass == len(guests) else 1)

if __name__ == "__main__":
    main()
