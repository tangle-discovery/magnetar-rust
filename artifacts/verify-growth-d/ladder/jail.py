"""Landlock read/execute allowlist, applied in the child immediately before exec.

Only the verifier directory, loader/libraries and CPU metadata can be read.
The source tree and every ELF are denied. No privileged operation is used.
"""
import ctypes
import errno
import os
from pathlib import Path


def restrict(directory, forbidden):
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.syscall
    call.restype = ctypes.c_long
    abi = call(444, 0, 0, 1)
    if abi < 1:
        raise OSError(ctypes.get_errno(), 'Landlock unavailable')
    execute, read_file, read_dir = 1, 4, 8
    handled = execute | read_file | read_dir

    class Ruleset(ctypes.Structure):
        _fields_ = [('handled_access_fs', ctypes.c_uint64)]

    class Rule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]

    ruleset = Ruleset(handled)
    fd = call(444, ctypes.byref(ruleset), ctypes.sizeof(ruleset), 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'landlock_create_ruleset')
    allowed = [directory, '/lib', '/lib64', '/usr/lib', '/etc/ld.so.cache',
               '/dev/null', '/proc/cpuinfo', '/sys/devices/system/cpu']
    for path in allowed:
        path = Path(path)
        if not path.exists():
            continue
        mask = handled if path.is_dir() else read_file
        parent = os.open(path, os.O_PATH | os.O_CLOEXEC)
        rule = Rule(mask, parent)
        result = call(445, fd, 1, ctypes.byref(rule), 0)
        os.close(parent)
        if result < 0:
            raise OSError(ctypes.get_errno(), 'landlock_add_rule ' + str(path))
    if libc.prctl(38, 1, 0, 0, 0) != 0 or call(446, fd, 0) != 0:
        raise OSError(ctypes.get_errno(), 'landlock_restrict_self')
    os.close(fd)
    for path in forbidden:
        try:
            f = os.open(path, os.O_RDONLY)
        except OSError as e:
            if e.errno != errno.EACCES:
                raise
        else:
            os.close(f)
            raise RuntimeError('program/source unexpectedly accessible: ' + str(path))

