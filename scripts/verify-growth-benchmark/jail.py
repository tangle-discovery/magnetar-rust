#!/usr/bin/env python3
"""Run one verifier under non-root Landlock with guest-program reads denied.

The clean directory and immutable system libraries are readable/executable;
only /proc, /sys and entropy devices are additionally readable. No workspace
outside the clean directory is readable. Failure to install or demonstrate the
restriction is an error, never a successful no-program probe.
"""
import argparse
import ctypes
import os
from pathlib import Path
import sys


class Ruleset(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def checked(libc, number, *args):
    rc = libc.syscall(number, *args)
    if rc < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return rc


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", required=True)
    p.add_argument("--deny", action="append", required=True)
    p.add_argument("argv", nargs=argparse.REMAINDER)
    a = p.parse_args()
    root = Path(a.root).resolve()
    deny = [Path(f).resolve(strict=True) for f in a.deny]
    argv = a.argv[1:] if a.argv and a.argv[0] == "--" else a.argv
    if not argv or not Path(argv[0]).resolve().is_relative_to(root):
        raise ValueError("verifier executable must be in clean root")
    if any(f.is_relative_to(root) for f in deny):
        raise ValueError("a guest program is inside clean root")
    libc = ctypes.CDLL(None, use_errno=True)
    abi = checked(libc, 444, 0, 0, 1)
    if abi < 3:
        raise RuntimeError("Landlock ABI >=3 required")
    rules = Ruleset((1 << 15) - 1)
    fd = checked(libc, 444, ctypes.byref(rules), ctypes.sizeof(rules), 0)
    for path in [root, Path("/nix/store"), Path("/proc"), Path("/sys"),
                 Path("/dev/null"), Path("/dev/urandom"), Path("/dev/random")]:
        if not path.exists():
            continue
        access = 4 | (8 if path.is_dir() else 0)
        if path == root or path == Path("/nix/store"):
            access |= 1
        path_fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        attr = PathBeneath(access, path_fd)
        checked(libc, 445, fd, 1, ctypes.byref(attr), 0)
        os.close(path_fd)
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")
    checked(libc, 446, fd, 0)
    os.close(fd)
    for path in deny:
        try:
            with path.open("rb") as f:
                f.read(1)
        except PermissionError:
            print("LANDLOCK program_read_denied " + str(path), file=sys.stderr, flush=True)
        else:
            raise RuntimeError("guest program readable after confinement")
    print(f"LANDLOCK abi={abi} root={root} confinement_installed", file=sys.stderr, flush=True)
    os.chdir(root)
    os.execv(argv[0], argv)


if __name__ == "__main__":
    main()
