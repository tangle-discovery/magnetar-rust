#!/usr/bin/env python3
"""Execute a native verifier with guest/program paths denied by Linux Landlock."""
import ctypes
import errno
import os
from pathlib import Path
import shutil
import sys
from capture import ART, REPO

def main():
    jail=ART/'native/landlock-jail'; jail.mkdir(exist_ok=True)
    source=ART/'native'
    for name in ['vk.bin','honest.proof','honest.json']: shutil.copyfile(source/name,jail/name)
    binary=jail/'magnetar-verify'; shutil.copyfile(REPO/'target/release/magnetar-verify',binary); binary.chmod(0o700)
    libc=ctypes.CDLL(None,use_errno=True)
    abi=libc.syscall(444,0,0,1)
    if abi<1: raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    mask=13 # EXECUTE | READ_FILE | READ_DIR
    class Ruleset(ctypes.Structure): _fields_=[('handled_access_fs',ctypes.c_uint64)]
    class Rule(ctypes.Structure):
        _pack_=1
        _fields_=[('allowed_access',ctypes.c_uint64),('parent_fd',ctypes.c_int)]
    rs=Ruleset(mask); fd=libc.syscall(444,ctypes.byref(rs),ctypes.sizeof(rs),0)
    if fd<0: raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    for path in [jail,Path('/usr/lib'),Path('/lib64'),Path('/etc/ld.so.cache'),Path('/dev/null')]:
        if not path.exists(): continue
        handle=os.open(path,os.O_PATH|os.O_CLOEXEC)
        rule=Rule(mask if path.is_dir() else 5,handle)
        ret=libc.syscall(445,fd,1,ctypes.byref(rule),0); os.close(handle)
        if ret<0: raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    assert libc.prctl(38,1,0,0,0)==0
    ret=libc.syscall(446,fd,0); os.close(fd)
    if ret<0: raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    try:
        (REPO/'guests/fibonacci.elf').read_bytes()
    except PermissionError:
        print(f'LANDLOCK_ABI={abi} GUEST_READ_DENIED',flush=True)
    else: raise RuntimeError('Landlock failed calibration: guest remains readable')
    os.chdir(jail)
    os.execv(str(binary),[str(binary),'--vk','vk.bin','--cycles','4096','--proof','honest.proof','--public','honest.json'])

if __name__=='__main__': main()
