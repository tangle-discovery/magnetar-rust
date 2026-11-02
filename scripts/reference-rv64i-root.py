#!/usr/bin/env python3
"""Rerun the official-QEMU RV64I reference on fresh seeds, beside the Python referees.

Every case runs the unchanged guest ELF four independent ways and compares the
public output byte for byte:

  native     target/release/rvrun, the delivered interpreter (output, cycles)
  qemu-step  qemu-system-riscv64 -machine none -cpu rv64i, the ELF loaded by
             QEMU's generic loader, single-stepped instruction by instruction over
             the GDB remote protocol with the commission ECALL ABI served by the
             adapter at each ECALL site: output and the retired-instruction count
  qemu       the same QEMU with the unchanged breakpoint adapter of
             artifacts/reference-rv64i/qemu_abi.py (hardware breakpoints at the
             ECALL sites): output and ECALL count, the retained RSP log per case
  python     the check-style Python RV64I interpreter: the frozen copy at
             scripts/referee/rvref.py (reported, known defective) and the corrected
             copy at artifacts/reference-rv64i/corrected/rvref.py (gating)
  model      the workload's commission-text model where one exists
             (scripts/workload-reference.py, guests/tools/fresh_models.py,
             guests/tools/fresh_battery.py expect for the generated ELFs)

A case is EQUAL when native, qemu, qemu-step, corrected python and model agree on
the output bytes, and the retired counts of native, qemu-step, corrected python
and the generated-ELF model agree. The frozen referee's agreement is counted
separately and never gates.

A generated program that dereferences a data address at or above 2^32 leaves the
domain the commission ABI defines ("other data addresses below 2^32 initially read
zero"): the check-style referee faults ("above 2^32"), QEMU takes an access-fault
trap to the reset trap vector, Jolt's adapter panics and the delivered interpreter
wraps the address to 32 bits. Such a case is classified OUT-OF-ABI, reported with
every engine's behaviour, and accepted only when the referee's fault and QEMU's
trap are both present; it is never counted EQUAL.

  python3 scripts/reference-rv64i-root.py --guests all \
      --fresh-seeds artifacts/verify-growth/references/seeds.json --out /tmp/rv64i

prints RV64I_REFERENCE_PASS guests=48 seeds=7 cases=336 ... when every case is
EQUAL or OUT-OF-ABI and the degraded-report canaries are rejected. Set --qemu or
RV64_QEMU to the system-mode QEMU; the Debian kit of
artifacts/reference-rv64i/provision.py is only one way to obtain it.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import platform
import re
import socket
import struct
import subprocess
import sys
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "artifacts/reference-rv64i"
sys.path.insert(0, str(KIT))
import qemu_abi  # noqa: E402  (the unchanged adapter)
from qemu_abi import RSP, elf, engine_env, engine_path  # noqa: E402

BOUNDARY_SEEDS = {
    "zero": "00" * 32,
    "ones": "ff" * 32,
    "ascending": bytes(range(32)).hex(),
    "descending": bytes(reversed(range(32))).hex(),
}
ABOVE_2_32 = "above 2^32"  # the referee's fault text for an address outside the ABI domain


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def qemu_identity(path):
    """Version string and digests of the QEMU executable and, for a wrapper, its target."""
    real = Path(os.path.realpath(path))
    out = {"path": str(path), "realpath": str(real), "sha256": sha(real.read_bytes())}
    wrapped = real.with_name("." + real.name + "-wrapped")
    if wrapped.exists():
        out["wrapped_realpath"] = str(wrapped)
        out["wrapped_sha256"] = sha(wrapped.read_bytes())
    out["version"] = subprocess.check_output([str(path), "--version"], env=engine_env(), text=True).splitlines()[0]
    return out


def step_execute(path, seed, timeout):
    """Single-step the guest under QEMU.

    Returns {"output", "retired", "ecalls"} on a clean halt, or {"fault": text,
    "retired": n} when the pc leaves the executable segments (a trap) or the
    budget runs out. Identical machine, loader and register setup to
    qemu_abi.execute; every instruction is stepped with the RSP `s` packet and
    the pc read back, so the retired count is QEMU's own instruction count plus
    the ECALLs the adapter serves (each ECALL retires one instruction by the ABI).
    """
    path = Path(path).resolve()
    image, entry, segs = elf(path)
    xsegs = [(v, v + len(data)) for v, f, data, m in segs if f & 1]
    ecalls = {v + i for v, f, data, m in segs if f & 1
              for i in range(0, len(data) - 3, 4) if data[i:i + 4] == b"\x73\0\0\0"}
    sock_path = "magnetar-rv64i-step-" + uuid.uuid4().hex
    command = [str(engine_path()), "-machine", "none", "-cpu", "rv64i", "-m", "4G",
               "-accel", "tcg,thread=single", "-display", "none", "-monitor", "none",
               "-serial", "none", "-nodefaults", "-S",
               "-chardev", f"socket,path={sock_path},abstract=on,server=on,wait=off,id=gdb0",
               "-gdb", "chardev:gdb0", "-device", f"loader,file={path},cpu-num=0"]
    proc = subprocess.Popen(command, env=engine_env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    sink = open(os.devnull, "w")
    try:
        until = time.monotonic() + timeout
        while True:
            if proc.poll() is not None:
                raise RuntimeError("QEMU exited during startup")
            if time.monotonic() > until:
                raise TimeoutError("QEMU startup")
            try:
                s.connect("\0" + sock_path)
                break
            except ConnectionRefusedError:
                time.sleep(0.01)
        r = RSP(s, sink)
        r.cmd("qSupported")
        r.cmd("?")
        for v, flags, data, m in segs:
            assert r.memory(v, len(data)) == data, "loader image differs from ELF"
        initial = [0] * 33
        initial[2], initial[32] = 0xfffff000, entry
        assert r.cmd("G" + struct.pack("<33Q", *initial).hex()) == "OK"
        assert r.regs() == initial

        def pc():
            return struct.unpack("<Q", bytes.fromhex(r.cmd("p20")))[0]

        output = bytearray()
        steps = served = 0
        p = pc()
        while True:
            if time.monotonic() > until:
                raise TimeoutError("guest elapsed budget")
            if not any(a <= p < b for a, b in xsegs):
                return {"fault": f"pc {p:#x} left instruction memory after {steps + served} retired (trap)",
                        "retired": steps + served}
            if steps + served >= 1 << 22:
                return {"fault": "cycle budget 2^22 exhausted", "retired": steps + served}
            if p in ecalls:
                assert r.memory(p, 4) == b"\x73\0\0\0"
                regs = r.regs()
                a0, a1, a7 = regs[10], regs[11], regs[17]
                served += 1
                if a7 == 1:
                    r.put(10, 32)
                elif a7 == 2:
                    r.put(10, int.from_bytes(seed[a0:a0 + 8].ljust(8, b"\0"), "little") if a0 < 32 else 0)
                elif a7 == 3:
                    if not (1 <= a1 <= 8 and len(output) + a1 <= 1 << 20):
                        return {"fault": f"ECALL 3 with a1={a1}", "retired": steps + served}
                    output += a0.to_bytes(8, "little")[:a1]
                elif a7 == 93:
                    if a0 != 0:
                        return {"fault": f"nonzero exit {a0}", "retired": steps + served}
                    return {"output": output.hex(), "retired": steps + served, "ecalls": served}
                else:
                    return {"fault": f"unknown ECALL {a7}", "retired": steps + served}
                r.put(32, p + 4)
                p = p + 4
            else:
                reply = r.cmd("s")
                assert reply.startswith(("T05", "S05")), reply
                steps += 1
                p = pc()
    finally:
        s.close()
        sink.close()
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run_vm(vm_module, segs, entry, seed):
    try:
        vm = vm_module.VM(segs, entry, max_cycles=1 << 22)
        out = vm.run(seed)
        return {"output": out.hex(), "cycles": vm.cycles}
    except Exception as e:  # the frozen referee faults on W-ops it lacks; both fault above 2^32
        return {"output": None, "cycles": None, "error": f"{type(e).__name__}: {e}"}


def model_for(name, path, seed, models):
    workload, fresh_rc, fresh_battery = models
    if name in workload:
        return {"source": "scripts/workload-reference.py", "output": workload[name](seed).hex(), "retired": None}
    if name in fresh_rc:
        return {"source": "guests/tools/fresh_models.py", "output": fresh_rc[name](seed).hex(), "retired": None}
    p = subprocess.run([sys.executable, str(fresh_battery), "expect", str(path), seed.hex()],
                       capture_output=True, text=True, timeout=600)
    if p.returncode != 0 or not p.stdout.strip():
        return {"source": "guests/tools/fresh_battery.py", "output": None, "retired": None,
                "error": p.stderr.strip()[-300:]}
    parts = p.stdout.split()  # "<outhex> <retired>"; the hex is absent for a guest that emits nothing
    out, retired = (parts if len(parts) == 2 else ("", parts[0]))
    return {"source": "guests/tools/fresh_battery.py", "output": out, "retired": int(retired)}


def run_case(name, path, seed_name, seed, logdir, retired, timeout, rvrun, frozen, corrected, models):
    row = {"guest": name, "elf": str(path.relative_to(ROOT)), "elf_sha256": sha(path.read_bytes()),
           "seed": seed_name, "seed_hex": seed.hex()}
    try:
        p = subprocess.run([str(rvrun), str(path), seed.hex(), "--cycles", "1048576"],
                           capture_output=True, text=True, timeout=timeout)
        m = re.search(r"cycles: (\d+)", p.stderr)
        row["native"] = {"exit": p.returncode, "output": p.stdout.strip(),
                         "cycles": int(m.group(1)) if m else None}
        _, entry, segs = elf(path)
        row["python_frozen"] = run_vm(frozen, segs, entry, seed)
        row["python_corrected"] = run_vm(corrected, segs, entry, seed)
        row["model"] = model_for(name, path, seed, models)
        if retired:
            row["qemu_step"] = step_execute(path, seed, timeout)
        trapped = retired and "fault" in row["qemu_step"]
        if trapped:
            # the breakpoint adapter would run until its timeout at the trap vector
            row["qemu"] = {"output": None, "skipped": "not run: the single-step pass trapped"}
        else:
            log = logdir / f"{name}.{seed_name}.jsonl"
            out, ecalls = qemu_abi.execute(path, seed, log, timeout=timeout)
            row["qemu"] = {"output": out.hex(), "ecalls": ecalls, "log_sha256": sha(log.read_bytes())}
    except Exception:
        row["error"] = traceback.format_exc()[-1500:]
    return row


def judge(row, retired):
    """Fill row['equal'], row['retired_equal'], row['frozen_agrees'], row['out_of_abi'] from the raw fields."""
    row["out_of_abi"] = False
    if row.get("error"):
        row["equal"] = row["retired_equal"] = row["frozen_agrees"] = False
        return
    if ABOVE_2_32 in (row["python_corrected"].get("error") or ""):
        row["out_of_abi"] = True
        row["equal"] = row["retired_equal"] = row["frozen_agrees"] = False
        return
    outs = [row["native"]["output"], row["qemu"]["output"], row["python_corrected"]["output"]]
    if retired:
        outs.append(row["qemu_step"].get("output"))
    if row["model"]["output"] is not None:
        outs.append(row["model"]["output"])
    nonempty_or_modelled_empty = bool(outs[0]) or row["model"]["output"] == ""
    row["equal"] = (row["native"]["exit"] == 0 and nonempty_or_modelled_empty and all(o == outs[0] for o in outs)
                    and bytes.fromhex(outs[0]).hex() == outs[0])
    counts = [row["native"]["cycles"], row["python_corrected"]["cycles"]]
    if retired:
        counts.append(row["qemu_step"].get("retired"))
    if row["model"].get("retired") is not None:
        counts.append(row["model"]["retired"])
    row["retired_equal"] = all(isinstance(c, int) and c > 0 and c == counts[0] for c in counts)
    row["frozen_agrees"] = (row["python_frozen"]["output"] == row["native"]["output"]
                            and row["python_frozen"]["cycles"] == row["native"]["cycles"])


def validate(rows, guests, seeds, retired):
    """The ruler: reject an incomplete or degraded report before printing PASS."""
    expected = {(g, s) for g in guests for s in seeds}
    if not rows or len(rows) != len(expected):
        raise ValueError("missing or duplicate cases")
    if {(r["guest"], r["seed"]) for r in rows} != expected:
        raise ValueError("case coverage mismatch")
    for r in rows:
        if r.get("error"):
            raise ValueError("case error: " + r["error"][-200:])
        if r.get("out_of_abi"):
            # accepted only when the referee's fault and QEMU's trap both show the program left the ABI domain
            if ABOVE_2_32 not in (r["python_corrected"].get("error") or ""):
                raise ValueError("out-of-ABI row without the referee's above-2^32 fault")
            if retired and "left instruction memory" not in (r["qemu_step"].get("fault") or ""):
                raise ValueError("out-of-ABI row without QEMU's trap")
            if r["equal"] or r["retired_equal"]:
                raise ValueError("out-of-ABI row typed equal")
            continue
        if r["native"]["exit"] != 0:
            raise ValueError("native execution failed")
        out = r["native"]["output"]
        if not isinstance(out, str) or bytes.fromhex(out).hex() != out:
            raise ValueError("malformed output")
        if not out and r["model"]["output"] != "":
            raise ValueError("empty output that no model predicts")
        if r["qemu"]["output"] != out or r["python_corrected"]["output"] != out:
            raise ValueError("output mismatch")
        if retired and r["qemu_step"].get("output") != out:
            raise ValueError("stepped output mismatch")
        if r["model"]["output"] is not None and r["model"]["output"] != out:
            raise ValueError("model mismatch")
        n = r["native"]["cycles"]
        if not isinstance(n, int) or n <= 0:
            raise ValueError("missing retired count")
        if r["python_corrected"]["cycles"] != n:
            raise ValueError("python retired count mismatch")
        if retired and r["qemu_step"].get("retired") != n:
            raise ValueError("qemu retired count mismatch")
        if r["model"].get("retired") is not None and r["model"]["retired"] != n:
            raise ValueError("model retired count mismatch")
        if not (r["equal"] and r["retired_equal"]):
            raise ValueError("row not judged equal")


def canaries(rows, guests, seeds, retired):
    names = ["missing-case", "changed-output", "empty-output", "nan-retired",
             "changed-retired", "failed-native", "wrong-output-typed-equal", "out-of-abi-typed"]
    rejected = []
    for name in names:
        bad = json.loads(json.dumps(rows))
        victim = next((r for r in bad if not r["out_of_abi"] and r["native"]["output"]), None)
        if victim is None:  # a selection with no in-ABI row that emits output cannot host these canaries
            rejected.append({"name": name, "rejected": None, "skipped": "no in-ABI row with output"})
            continue
        if name == "missing-case":
            bad.pop()
        elif name == "changed-output":
            victim["qemu"]["output"] = ("00" if victim["qemu"]["output"][:2] == "ff" else "ff") + victim["qemu"]["output"][2:]
        elif name == "empty-output":
            for k in ("native", "qemu", "python_corrected"):
                victim[k]["output"] = ""
            if retired:
                victim["qemu_step"]["output"] = ""
            victim["model"]["output"] = None
        elif name == "nan-retired":
            victim["native"]["cycles"] = float("nan")
        elif name == "changed-retired":
            if retired:
                victim["qemu_step"]["retired"] += 1
            else:
                victim["python_corrected"]["cycles"] += 1
        elif name == "failed-native":
            victim["native"]["exit"] = 1
        elif name == "wrong-output-typed-equal":
            o = victim["qemu"]["output"]
            victim["qemu"]["output"] = ("00" if o[:2] == "ff" else "ff") + o[2:]
            victim["equal"] = victim["retired_equal"] = True
        else:
            victim["out_of_abi"] = True  # a valid row relabelled as out-of-ABI must be rejected
            victim["equal"] = victim["retired_equal"] = False
        try:
            validate(bad, guests, seeds, retired)
        except (ValueError, KeyError, TypeError):
            rejected.append({"name": name, "rejected": True})
        else:
            raise ValueError("invalid report accepted: " + name)
    return rejected


def short(h):
    return h[:4] + ".." + h[-4:] if h else "-"


def table_lines(rows, retired):
    lines = ["| guest | seed | guest (rvrun) | qemu | python (corrected) | verdict | retired native / qemu-step / python |",
             "|---|---|---|---|---|---|---|"]
    for r in rows:
        if r.get("error"):
            lines.append(f"| {r['guest']} | {r['seed']} {short(r['seed_hex'])} | error | error | error | ERROR | - |")
            continue
        out = r["native"]["output"]
        cell = lambda o: f"{len(o)//2} B {short(sha(bytes.fromhex(o)))}" if o else ("0 B" if o == "" else "-")
        if r["out_of_abi"]:
            q = r["qemu_step"].get("fault", "-") if retired else "-"
            lines.append(f"| {r['guest']} | {r['seed']} {short(r['seed_hex'])} | guest {cell(out)} (address wrapped to 32 bits) "
                         f"| qemu trap: {q} | python fault: {r['python_corrected'].get('error')} | OUT-OF-ABI | "
                         f"{r['native']['cycles']:,} / {r['qemu_step'].get('retired', 0):,} (to the trap) / - |")
            continue
        q = r["qemu"]["output"]
        c = r["python_corrected"]["output"]
        rc = f"{r['native']['cycles']:,} / " + (f"{r['qemu_step']['retired']:,}" if retired else "n/a") \
             + f" / {r['python_corrected']['cycles']:,}" if r["python_corrected"]["cycles"] is not None else "-"
        lines.append(f"| {r['guest']} | {r['seed']} {short(r['seed_hex'])} | guest {cell(out)} "
                     f"| qemu {cell(q)} | python {cell(c)} | {'EQUAL' if r['equal'] and r['retired_equal'] else 'DIFF'} | {rc} |")
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True, help="run directory (logs, receipt.json, table.md); must not exist")
    ap.add_argument("--guests", default="manifest",
                    help="'manifest' (the 15 of magnetar.json), 'all' (manifest plus guests/fresh/*.elf), or a comma list")
    ap.add_argument("--fresh-seeds", type=Path, default=None,
                    help="JSON object of named 32-byte hex seeds to use beside the four boundary seeds; "
                         "default draws three new random seeds and retains them in <out>/seeds.json")
    ap.add_argument("--qemu", type=Path, default=None, help="qemu-system-riscv64 (else $RV64_QEMU, else the Debian kit)")
    ap.add_argument("--no-retired", action="store_true", help="skip the single-step retired-count pass")
    ap.add_argument("--timeout", type=float, default=300.0)
    ap.add_argument("--jobs", type=int, default=4)
    args = ap.parse_args()
    if args.qemu:
        os.environ["RV64_QEMU"] = str(args.qemu.resolve())
    (KIT / "tools").mkdir(exist_ok=True)  # the adapter's temp-dir parent
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    logdir = out / "logs"
    logdir.mkdir()
    retired = not args.no_retired

    manifest = json.loads((ROOT / "magnetar.json").read_text())
    guests = {name: ROOT / rel for name, rel in manifest["guests"].items()}
    if args.guests == "all":
        for p in sorted((ROOT / "guests/fresh").glob("*.elf")):
            guests[p.stem] = p
    elif args.guests != "manifest":
        wanted = args.guests.split(",")
        fresh = {p.stem: p for p in (ROOT / "guests/fresh").glob("*.elf")}
        guests = {n: guests.get(n) or fresh[n] for n in wanted}

    seeds = dict(BOUNDARY_SEEDS)
    if args.fresh_seeds:
        fresh = json.loads(args.fresh_seeds.read_text())
    else:
        import secrets
        fresh = {f"fresh{i}": secrets.token_hex(32) for i in range(3)}
    for k, v in fresh.items():
        if len(bytes.fromhex(v)) != 32 or v in seeds.values():
            raise ValueError("bad or repeated fresh seed " + k)
        seeds[k] = v
    (out / "seeds.json").write_text(json.dumps(seeds, indent=2) + "\n")

    rvrun = ROOT / "target/release/rvrun"
    frozen = load_module("rvref_frozen", ROOT / "scripts/referee/rvref.py")
    corrected = load_module("rvref_corrected", KIT / "corrected/rvref.py")
    workload = load_module("workload_reference", ROOT / "scripts/workload-reference.py").MODELS
    fresh_rc = load_module("fresh_models", ROOT / "guests/tools/fresh_models.py").MODELS
    models = (workload, fresh_rc, ROOT / "guests/tools/fresh_battery.py")

    cases = [(g, path, sn, bytes.fromhex(sh)) for g, path in guests.items() for sn, sh in seeds.items()]
    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        rows = list(pool.map(lambda c: run_case(c[0], c[1], c[2], c[3], logdir, retired, args.timeout,
                                                rvrun, frozen, corrected, models), cases))
    for r in rows:
        judge(r, retired)
    lines = table_lines(rows, retired)
    (out / "table.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines), flush=True)

    status = "PASS"
    try:
        validate(rows, list(guests), list(seeds), retired)
        cal = canaries(rows, list(guests), list(seeds), retired)
    except ValueError as e:
        status, cal = "FAIL", []
        print("RV64I_REFERENCE_VALIDATION_ERROR " + str(e), flush=True)

    qemu_id = qemu_identity(engine_path())
    receipt = {
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host": {"node": platform.node(), "cpu": next((l.split(":", 1)[1].strip() for l in
                 subprocess.run(["lscpu"], capture_output=True, text=True).stdout.splitlines()
                 if l.startswith("Model name")), None), "nproc": os.cpu_count(),
                 "cgroup_cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text().strip() if Path("/sys/fs/cgroup/cpu.max").exists() else None,
                 "cgroup_memory_max": Path("/sys/fs/cgroup/memory.max").read_text().strip() if Path("/sys/fs/cgroup/memory.max").exists() else None},
        "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "qemu": qemu_id,
        "qemu_machine": "-machine none -cpu rv64i -m 4G -accel tcg,thread=single; ELF by -device loader; "
                        "ECALL ABI served over the GDB remote protocol (breakpoints for output, single-step for retired)",
        "adapter_sha256": sha((KIT / "qemu_abi.py").read_bytes()),
        "rvrun_sha256": sha(rvrun.read_bytes()),
        "python_frozen": {"path": "scripts/referee/rvref.py", "sha256": sha((ROOT / "scripts/referee/rvref.py").read_bytes())},
        "python_corrected": {"path": "artifacts/reference-rv64i/corrected/rvref.py",
                             "sha256": sha((KIT / "corrected/rvref.py").read_bytes())},
        "seeds": seeds,
        "guests": {g: {"elf": str(p.relative_to(ROOT)), "sha256": sha(p.read_bytes())} for g, p in guests.items()},
        "rows": rows,
        "calibration": cal,
        "elapsed_s": round(time.monotonic() - t0, 1),
        "scope": "Output and retired-count agreement of the unchanged guest ELFs under official QEMU, the delivered "
                 "interpreter, the Python referees and the commission models. No proof, soundness or 4096-fit claim.",
    }
    (out / "receipt.json").write_text(json.dumps(receipt, indent=1) + "\n")
    equal = sum(1 for r in rows if r["equal"])
    requal = sum(1 for r in rows if r["retired_equal"])
    frozen_ok = sum(1 for r in rows if r["frozen_agrees"])
    oob = sum(1 for r in rows if r["out_of_abi"])
    print(f"RV64I_REFERENCE_{status} guests={len(guests)} seeds={len(seeds)} cases={len(rows)} equal={equal} "
          f"retired_equal={requal} out_of_abi={oob} frozen_agrees={frozen_ok} calibration={len(cal)} "
          f"qemu={qemu_id['version']!r}", flush=True)
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
