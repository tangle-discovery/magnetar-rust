#!/usr/bin/env python3
"""Save and bind a native C3 proof, then independently account its bytes."""
import argparse
import importlib.util
import json
import subprocess
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location("anatomy", Path(__file__).with_name("proof-anatomy.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--program", required=True, type=Path)
    p.add_argument("--cycles", required=True, type=int)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--source", required=True)
    p.add_argument("--bin-dir", default=Path("target/release"), type=Path)
    p.add_argument("--seed-hex", default="00" * 32)
    args = p.parse_args()
    seed = bytes.fromhex(args.seed_hex)
    if len(seed) != 32 or args.cycles <= 0:
        p.error("requires32B seed and positive cycle budget")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "seed.bin").write_bytes(seed)
    program = args.program.resolve()
    binaries = [args.bin_dir.resolve() / ("magnetar-" + name)
                for name in ("preprocess", "prove", "verify")]
    cmds = [
        [binaries[0], "--program", program, "--vk", out / "vk.bin"],
        [binaries[1], "--program", program, "--input", out / "seed.bin",
         "--cycles", args.cycles, "--proof", out / "proof.bin", "--public", out / "public.json"],
        [binaries[2], "--vk", out / "vk.bin", "--cycles", args.cycles,
         "--proof", out / "proof.bin", "--public", out / "public.json"],
    ]
    receipts = {"source": args.source, "requested_cycles": args.cycles, "commands": []}
    for name, cmd in zip(("preprocess", "prove", "verify"), cmds):
        argv = [str(x) for x in cmd]
        start = time.monotonic()
        with (out / (name + ".stdout")).open("wb") as stdout, (out / (name + ".stderr")).open("wb") as stderr:
            done = subprocess.run(argv, stdout=stdout, stderr=stderr, check=False)
        receipts["commands"].append({"argv": argv, "returncode": done.returncode,
                                      "wall_seconds": time.monotonic() - start})
        (out / "commands.json").write_text(json.dumps(receipts, indent=2) + "\n")
        if done.returncode:
            raise SystemExit(f"native {name} failed: {done.returncode}")
    result = a.analyze((out / "proof.bin").read_bytes(), (out / "vk.bin").read_bytes())
    result["source"] = args.source
    result["native_commands"] = receipts["commands"]
    result["receipts"] = [a.file_receipt(f) for f in [program, *binaries,
        *(out / x for x in ("seed.bin", "vk.bin", "proof.bin", "public.json", "commands.json"))]]
    (out / "anatomy.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"NATIVE_ANATOMY source={args.source} log_t={result['log_t']} retired={result['retired']} bytes={result['proof_bytes']} accounted={result['accounted_bytes']} native_verify=0")


if __name__ == "__main__":
    main()
