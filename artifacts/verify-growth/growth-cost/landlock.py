"""Linux Landlock: verifier may read its jail, its native binary and OS files.

The guest directory and source tree are not permitted. This restricts the native
verifier process; absence of a program in cwd alone would not establish isolation.
"""
import ctypes,errno,os,pathlib

def restrict(jail,binary,forbidden):
    lib=ctypes.CDLL(None,use_errno=True)
    lib.syscall.restype=ctypes.c_long
    class Ruleset(ctypes.Structure):
        _fields_=[('handled_access_fs',ctypes.c_uint64)]
    class Beneath(ctypes.Structure):
        _pack_=1
        _fields_=[('allowed_access',ctypes.c_uint64),('parent_fd',ctypes.c_int32)]
    def checked(n,*args):
        r=lib.syscall(n,*args)
        if r<0:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        return r
    abi=checked(444,None,0,1)
    if abi<1:raise RuntimeError('Landlock unavailable')
    rs=Ruleset(13);fd=checked(444,ctypes.byref(rs),ctypes.sizeof(rs),0)
    for p in [jail,binary,'/lib','/lib64','/usr/lib','/nix/store','/etc','/proc','/sys','/dev/null']:
        p=pathlib.Path(p).resolve()
        if not p.exists():continue
        pf=os.open(p,os.O_PATH|os.O_CLOEXEC)
        rule=Beneath(13 if p.is_dir() else 5,pf)
        checked(445,fd,1,ctypes.byref(rule),0);os.close(pf)
    if lib.prctl(38,1,0,0,0)!=0:raise OSError(ctypes.get_errno(),'no_new_privs')
    checked(446,fd,0);os.close(fd)
    try:
        f=os.open(forbidden,os.O_RDONLY)
    except OSError as e:
        if e.errno not in (errno.EACCES,errno.EPERM):raise
    else:
        os.close(f);raise RuntimeError('isolation control failed: program readable')
    os.write(2,f'LANDLOCK_ABI={abi} PROGRAM_READ_DENIED\n'.encode())
