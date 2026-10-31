#!/usr/bin/env python3
"""Landlock read/execute allowlist. No privilege or namespace required.
Program remains present outside the jail but open() is denied inside it.
"""
import ctypes, errno, os, pathlib, sys
libc=ctypes.CDLL(None,use_errno=True)
READ_FILE=1<<2; READ_DIR=1<<3; EXECUTE=1
class Ruleset(ctypes.Structure):_fields_=[('handled_access_fs',ctypes.c_uint64)]
class PathBeneath(ctypes.Structure):
    _pack_=1
    _fields_=[('allowed_access',ctypes.c_uint64),('parent_fd',ctypes.c_int32)]
def checked(result):
    if result<0:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    return result

def restrict(binary, files, forbidden, diagnostic=False):
    abi=checked(libc.syscall(444,0,0,1))
    rs=Ruleset(EXECUTE|READ_FILE|READ_DIR)
    fd=checked(libc.syscall(444,ctypes.byref(rs),ctypes.sizeof(rs),0))
    allowed=[(str(pathlib.Path(binary).resolve()),EXECUTE|READ_FILE)]
    allowed.extend((str(pathlib.Path(p).resolve()),READ_FILE) for p in files)
    allowed.extend((p,EXECUTE|READ_FILE|READ_DIR) for p in ['/usr/lib','/lib','/lib64'] if os.path.isdir(p))
    for path,access in allowed:
        child=os.open(path,os.O_PATH|os.O_CLOEXEC)
        rule=PathBeneath(access,child)
        checked(libc.syscall(445,fd,1,ctypes.byref(rule),0));os.close(child)
    checked(libc.prctl(38,1,0,0,0))
    checked(libc.syscall(446,fd,0));os.close(fd)
    for path in forbidden:
        try:
            bad=os.open(path,os.O_RDONLY)
        except OSError as e:
            if e.errno!=errno.EACCES:raise
        else:
            os.close(bad);raise RuntimeError('jail can read forbidden file '+str(path))
    if diagnostic:os.write(2,('LANDLOCK ABI '+str(abi)+' forbidden program/source open: EACCES\n').encode())

if __name__=='__main__':
    forbidden,binary,*args=sys.argv[1:]
    files=[args[n+1] for n in range(len(args)-1) if args[n] in ['--vk','--proof','--public']]
    restrict(binary,files,[forbidden,__file__],True)
    os.execve(binary,[binary,*args],dict(os.environ))
