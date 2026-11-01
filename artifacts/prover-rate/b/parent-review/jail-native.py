#!/usr/bin/env python3
"""Reuse the inherited Landlock read-denial harness on a frozen native proof."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ap = argparse.ArgumentParser()
ap.add_argument("--tree", type=Path, required=True)
ap.add_argument("--target", type=Path, required=True)
ap.add_argument("--native", type=Path, required=True)
ap.add_argument("--out", type=Path, required=True)
a = ap.parse_args()
tree, target, native, out = [p.resolve() for p in (a.tree, a.target, a.native, a.out)]
out.mkdir(parents=True, exist_ok=False)
jail = out / "verifier"
jail.mkdir()
for name in ["proof.bin", "vk.bin", "public.json"]:
    shutil.copyfile(native / name, jail / name)
shutil.copyfile(target / "release/magnetar-verify", jail / "magnetar-verify")
os.chmod(jail / "magnetar-verify", 0o700)
libc = ctypes.CDLL(None, use_errno=True)
abi = libc.syscall(444, None, 0, 1)
if abi < 1:
    raise OSError(ctypes.get_errno(), "Landlock unavailable")
READ, EXEC, DIR = 4, 1, 8
handled = READ | EXEC | DIR


class Ruleset(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class PathRule(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int)]


def restricted():
    rs = Ruleset(handled)
    fd = libc.syscall(444, ctypes.byref(rs), ctypes.sizeof(rs), 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset")
    paths = [jail, Path("/lib"), Path("/lib64"), Path("/usr/lib"),
             Path("/etc/ld.so.cache"), Path("/dev/null")]
    for path in paths:
        if not path.exists():
            continue
        pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        rule = PathRule(handled if path.is_dir() else READ | EXEC, pfd)
        if libc.syscall(445, fd, 1, ctypes.byref(rule), 0) < 0:
            raise OSError(ctypes.get_errno(), "landlock_add_rule " + str(path))
        os.close(pfd)
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "no_new_privs")
    if libc.syscall(446, fd, 0) < 0:
        raise OSError(ctypes.get_errno(), "landlock_restrict_self")
    os.close(fd)


observations = []


def run(label, argv, isolated=False):
    p = subprocess.run(list(map(str, argv)), cwd=jail, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, preexec_fn=restricted if isolated else None)
    (out / (label + ".stdout.log")).write_bytes(p.stdout)
    (out / (label + ".stderr.log")).write_bytes(p.stderr)
    observations.append({"label": label, "argv": list(map(str, argv)),
                         "exit": p.returncode, "landlock": isolated})
    (out / "observations.json").write_text(json.dumps({
        "landlock_abi": abi, "commands": observations}, indent=2) + "\n")
    return p.returncode


assert run("canary-build", ["/home/agent/.cargo/bin/rustc", "--edition=2021", "-C",
    "opt-level=3", Path(__file__).with_name("read-canary.rs"), "-o", jail / "read-canary"]) == 0
assert run("read-denials", [jail / "read-canary", tree / "guests/committed/fibonacci.elf",
    target / "release/magnetar-prove", tree / "crates/mprove/src/c3.rs"], True) == 0
assert run("other-key", [target / "release/magnetar-preprocess", "--program",
    tree / "guests/committed/hot-cell-increment.elf", "--vk", jail / "other-vk.bin"]) == 0
public = json.loads((jail / "public.json").read_text())
changed = dict(public)
b = bytearray.fromhex(public["output"])
b[0] ^= 1
changed["output"] = b.hex()
(jail / "wrong-output.json").write_text(json.dumps(changed) + "\n")
proof = bytearray((jail / "proof.bin").read_bytes())
proof[len(proof) // 2] ^= 1
(jail / "byteflip.bin").write_bytes(proof)
verify = [jail / "magnetar-verify", "--vk", "vk.bin", "--cycles", "4096",
          "--proof", "proof.bin", "--public", "public.json"]
assert run("honest", verify, True) == 0
for label, index, value in [("byteflip", 6, "byteflip.bin"),
                            ("wrong-output", 8, "wrong-output.json"),
                            ("cross-program", 2, "other-vk.bin")]:
    cmd = verify.copy()
    cmd[index] = value
    assert run(label, cmd, True) != 0
vk = (jail / "vk.bin").read_bytes()
for label, index in [("stale-rom-root", 43), ("stale-ram0-root", 83)]:
    b = bytearray(vk)
    b[index] ^= 1
    (jail / (label + ".bin")).write_bytes(b)
    cmd = verify.copy()
    cmd[2] = label + ".bin"
    assert run(label, cmd, True) != 0
hashes = {str(p.relative_to(out)): hashlib.sha256(p.read_bytes()).hexdigest()
          for p in out.rglob("*") if p.is_file()}
(out / "hashes.json").write_text(json.dumps(hashes, indent=2) + "\n")
print("ROOT52_NATIVE_JAIL_PASS honest=1 rejections=5 read_denials=3 ABI=" + str(abi))
