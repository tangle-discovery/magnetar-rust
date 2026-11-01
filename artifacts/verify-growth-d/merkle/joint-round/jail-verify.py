#!/usr/bin/env python3
"""Restrict verifier filesystem reads with unprivileged Linux Landlock.

The working directory must hold the verifier copy, VK, proof and public JSON.
Only that directory and system library directories remain readable/executable.
Demonstrate that opening the actual guest ELF is denied before exec.
"""
import ctypes
import errno
import os
from pathlib import Path
import sys

libc = ctypes.CDLL(None, use_errno=True)
def syscall(n, *args):
    result = libc.syscall(n, *args)
    if result < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return result

class Ruleset(ctypes.Structure):
    _fields_ = [('handled_access_fs', ctypes.c_uint64)]
class PathRule(ctypes.Structure):
    _pack_ = 1
    _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]

blocked = Path(sys.argv[1]).resolve()
binary = Path(sys.argv[2]).resolve()
assert blocked.is_file() and binary.is_file()
assert binary.parent == Path.cwd().resolve()
assert not list(Path.cwd().glob('*.elf')), 'guest ELF exists in verifier directory'
abi = syscall(444, 0, 0, 1)
assert abi >= 1
handled = 1 | 4 | 8  # execute, read-file, read-directory
attrs = Ruleset(handled)
fd = syscall(444, ctypes.byref(attrs), ctypes.sizeof(attrs), 0)
for path in [Path.cwd(), Path('/usr/lib'), Path('/lib'), Path('/lib64')]:
    path = path.resolve()
    parent = os.open(path, os.O_PATH | os.O_CLOEXEC)
    rule = PathRule(handled, parent)
    syscall(445, fd, 1, ctypes.byref(rule), 0)
    os.close(parent)
# The loader cache is a file, so READ_DIR and EXECUTE do not apply.
parent = os.open('/etc/ld.so.cache', os.O_PATH | os.O_CLOEXEC)
rule = PathRule(4, parent)
syscall(445, fd, 1, ctypes.byref(rule), 0)
os.close(parent)
assert libc.prctl(38, 1, 0, 0, 0) == 0  # PR_SET_NO_NEW_PRIVS
syscall(446, fd, 0)
os.close(fd)
try:
    os.open(blocked, os.O_RDONLY)
except OSError as e:
    assert e.errno == errno.EACCES
    os.write(2, f'LANDLOCK_PROGRAM_READ_DENIED abi={abi} errno={e.errno}\n'.encode())
else:
    raise AssertionError('Landlock allowed program read')
os.execv(binary, [str(binary), *sys.argv[3:]])
