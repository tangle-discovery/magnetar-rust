#!/usr/bin/env python3
"""Run native honest/current-message controls with OS-enforced program read denial.

Linux x86_64 Landlock, no root/user namespace required. Both allowed-read and
denied-program canaries must pass. This is a filesystem-read jail only.
"""
import argparse
import ctypes
import importlib.util
import os
from pathlib import Path
import platform
import shutil

ROOT = Path(__file__).resolve().parents[1]
LIBC = ctypes.CDLL(None, use_errno=True)
EXEC, READ_FILE, READ_DIR = 1, 4, 8


class Ruleset(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class PathRule(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def check(result):
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


def restrict(rules):
    attr = Ruleset(EXEC | READ_FILE | READ_DIR)
    fd = check(LIBC.syscall(444, ctypes.byref(attr), ctypes.sizeof(attr), 0))
    try:
        for path, access in rules:
            parent = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = PathRule(access, parent)
                check(LIBC.syscall(445, fd, 1, ctypes.byref(rule), 0))
            finally:
                os.close(parent)
        check(LIBC.prctl(38, 1, 0, 0, 0))  # PR_SET_NO_NEW_PRIVS
        check(LIBC.syscall(446, fd, 0))
    finally:
        os.close(fd)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fixture", type=Path, required=True,
                    help="check-current-binding.py directory with honest and modified proof")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--bins", type=Path, default=ROOT / "target/release")
    args = ap.parse_args()
    if platform.machine() != "x86_64":
        raise RuntimeError("Landlock syscall numbers in this probe are for x86_64 only")
    abi = check(LIBC.syscall(444, None, 0, 1))
    spec = importlib.util.spec_from_file_location("hostile", ROOT / "scripts/hostile-verifier.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    p = module.Probe(args.out, args.bins)
    fixture = p.out / "jail"
    fixture.mkdir(exist_ok=True)
    for name in ["vk.bin", "proof.bin", "public.json", "modified.bin"]:
        shutil.copyfile(args.fixture / name, fixture / name)
    binary = p.bins / "magnetar-verify"
    rules = [(str(fixture), READ_FILE | READ_DIR), (str(binary), EXEC | READ_FILE)]
    for path in ["/usr", "/lib", "/lib64"]:
        if Path(path).exists(): rules.append((path, EXEC | READ_FILE | READ_DIR))
    for path in ["/etc/ld.so.cache", "/dev/null"]:
        if Path(path).exists(): rules.append((path, READ_FILE))
    p.receipt["landlock"] = {"abi": abi, "rules": rules,
        "program_denied": str(ROOT / "guests/fibonacci.elf"),
        "script_sha256": module.sha(Path(__file__)),
        "scope": "OS-enforced read/execute allowlist; no network or write isolation claim"}
    p.save()
    setup = lambda: restrict(rules)
    p.run("allowed-artifact-read", ["/usr/bin/cat", fixture / "public.json"], 0,
          preexec_setup=setup)
    p.run("denied-program-read", ["/usr/bin/cat", ROOT / "guests/fibonacci.elf"], 1,
          preexec_setup=setup)
    for label, proof, expected in [("honest", "proof.bin", 0), ("current-message65B", "modified.bin", 1)]:
        p.run("jailed-" + label, [binary, "--vk", fixture / "vk.bin", "--cycles", 8192,
              "--proof", fixture / proof, "--public", fixture / "public.json"], expected,
              memory_mib=2048, preexec_setup=setup)
    assert "Permission denied" in (p.out / "denied-program-read.log").read_text()
    assert "vs verify: RoundSumMismatch" in (p.out / "jailed-current-message65B.log").read_text()
    print(f"NATIVE_READ_JAIL_PASS Landlock_ABI={abi} honest=ACCEPT current-message65B=REJECT program-read=DENIED")


if __name__ == "__main__":
    main()
