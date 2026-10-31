#!/usr/bin/env python3
"""Small true trace, native logs, hashes, process wall/CPU and compute median.
Run from repo root, with env.sh sourced. Never produces the large ladder.
"""
import ctypes, hashlib, json, os, pathlib, re, resource, shutil, statistics, struct, subprocess, sys, time

ROOT = pathlib.Path.cwd().resolve()
OUT = ROOT / 'artifacts/verify-growth/route-a'
SRC = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
NAME = sys.argv[2] if len(sys.argv) > 2 else 'main'
RUN = OUT / NAME
RUN.mkdir(exist_ok=True)
JAIL = RUN / 'jail'
JAIL.mkdir(exist_ok=True)
ENV = dict(os.environ, MAGNETAR_THREADS='1', RAYON_NUM_THREADS='1')
for k in list(ENV):
    if k.startswith('MAGNETAR_') and k not in ('MAGNETAR_THREADS',):
        del ENV[k]
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long

def sandbox():
    # Landlock read/execute allowlist: only copied binary/proof/vk/public and
    # runtime libraries. No source tree, guest ELF, input seed or caller HOME.
    class Ruleset(ctypes.Structure):
        _fields_ = [('handled', ctypes.c_uint64)]
    class PathRule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [('allowed', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]
    handled = 1 | 4 | 8  # EXECUTE, READ_FILE, READ_DIR
    attr = Ruleset(handled)
    fd = LIBC.syscall(444, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'landlock_create_ruleset')
    for p in [JAIL, pathlib.Path('/nix/store'), pathlib.Path('/lib'), pathlib.Path('/lib64'), pathlib.Path('/usr/lib')]:
        if p.exists():
            pfd = os.open(p, os.O_PATH | os.O_CLOEXEC)
            rule = PathRule(handled, pfd)
            if LIBC.syscall(445, fd, 1, ctypes.byref(rule), 0) < 0:
                raise OSError(ctypes.get_errno(), 'landlock_add_rule')
            os.close(pfd)
    if LIBC.prctl(38, 1, 0, 0, 0) != 0 or LIBC.syscall(446, fd, 0) < 0:
        raise OSError(ctypes.get_errno(), 'landlock_restrict_self')
    os.close(fd)
    try:
        testfd = os.open(SRC / 'guests/fibonacci.elf', os.O_RDONLY)
    except PermissionError:
        os.write(2, b'LANDLOCK_PROGRAM_DENIED\n')
    else:
        os.close(testfd)
        raise RuntimeError('program accessible inside verifier sandbox')

records = []
def run(tag, argv, *, jail=False, extra=None, expected=0):
    env = dict(ENV, **(extra or {}))
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.perf_counter_ns()
    p = subprocess.run([str(x) for x in argv], cwd=JAIL if jail else SRC,
                       env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       preexec_fn=sandbox if jail else None)
    wall = (time.perf_counter_ns() - start) / 1e6
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = ((after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)) * 1e3
    (RUN / (tag + '.stdout.log')).write_bytes(p.stdout)
    (RUN / (tag + '.stderr.log')).write_bytes(p.stderr)
    record = dict(tag=tag, argv=[str(x) for x in argv], cwd=str(JAIL if jail else SRC),
                  rc=p.returncode, wall_ms=wall, cpu_ms=cpu,
                  env={k: v for k,v in env.items() if k.startswith(('MAGNETAR_', 'RAYON_', 'RUST'))},
                  landlock=jail)
    records.append(record)
    (RUN / 'commands.json').write_text(json.dumps(records, indent=2)+'\n')
    assert (p.returncode == 0) if expected == 0 else (p.returncode != 0), record
    return record, p

def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
seed = hashlib.sha256(b'magnetar Route A independent small trace 2026-10-31').digest()
(RUN / 'seed.bin').write_bytes(seed)
program = SRC / 'guests/fibonacci.elf'
other = SRC / 'guests/hot-cell-increment.elf'
binroot = SRC / 'target/release'
run('preprocess', [binroot/'magnetar-preprocess', '--program', program, '--vk', JAIL/'vk.bin'])
run('preprocess-other', [binroot/'magnetar-preprocess', '--program', other, '--vk', JAIL/'other-vk.bin'])
run('prove', [binroot/'magnetar-prove', '--program', program, '--input', RUN/'seed.bin',
              '--cycles', '4096', '--proof', JAIL/'proof.bin', '--public', JAIL/'public.json'])
shutil.copy2(binroot/'magnetar-verify', JAIL/'magnetar-verify')
base = [JAIL/'magnetar-verify', '--vk', 'vk.bin', '--cycles', '4096', '--proof', 'proof.bin', '--public', 'public.json']
cold, _ = run('cold', base, jail=True)
warm, p = run('warm', base, jail=True, extra={'MAGNETAR_VERIFY_REPEAT':'7'})
compute = [float(m) for i,m in re.findall(rb'run (\d+)/7 ([0-9.]+) ms ACCEPT', p.stderr) if int(i) >= 2]
assert len(compute) == 6
pub = json.loads((JAIL/'public.json').read_text())
a,b,c,d = struct.unpack('<4Q', seed)
x,y = b,c
for _ in range(16+(a&31)): x,y = y,(x+y)&((1<<64)-1)
assert pub['input'] == seed.hex() and pub['output'] == struct.pack('<Q', x).hex()
bad = dict(pub); val = bytearray.fromhex(bad['output']); val[0] ^= 1; bad['output'] = val.hex()
(JAIL/'wrong-output.json').write_text(json.dumps(bad)+'\n')
wrong = list(base); wrong[-1] = 'wrong-output.json'
run('reject-output', wrong, jail=True, expected=1)
wrong = list(base); wrong[2] = 'other-vk.bin'
run('reject-cross-key', wrong, jail=True, expected=1)
bad = dict(pub); bad['input'] = ('00' if pub['input'][:2] != '00' else '01')+pub['input'][2:]
(JAIL/'wrong-input.json').write_text(json.dumps(bad)+'\n')
wrong = list(base); wrong[-1] = 'wrong-input.json'
run('reject-input', wrong, jail=True, expected=1)
proof = (JAIL/'proof.bin').read_bytes()
flips = sorted(set([0,4,8,12,16,len(proof)//4,len(proof)//2,3*len(proof)//4,len(proof)-1]))
for pos in flips:
    val = bytearray(proof); val[pos] ^= 1; (JAIL/'flipped.bin').write_bytes(val)
    wrong = list(base); wrong[6] = 'flipped.bin'
    run('reject-byte-'+str(pos), wrong, jail=True, expected=1)
log_t, retired = struct.unpack_from('<II', proof, 8)
assert 0 < retired <= 1<<log_t and retired > (1<<log_t)//2
files = dict(program=program, other_program=other, input=RUN/'seed.bin', proof=JAIL/'proof.bin',
             vk=JAIL/'vk.bin', other_vk=JAIL/'other-vk.bin', public=JAIL/'public.json',
             verifier=JAIL/'magnetar-verify', prover=binroot/'magnetar-prove', preprocessor=binroot/'magnetar-preprocess')
summary = dict(name=NAME, source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=SRC,text=True).strip(),
               source_tree=subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=SRC,text=True).strip(),
               tracked_diff=subprocess.check_output(['git','diff','HEAD','--','crates','Cargo.toml','Cargo.lock'],cwd=SRC,text=True),
               hashes={k:dict(path=str(v),sha256=sha(v),bytes=v.stat().st_size) for k,v in files.items()},
               T=1<<log_t, retired=retired, proof_bytes=len(proof), cold_ms=cold['wall_ms'],cpu_ms=cold['cpu_ms'],
               warm_ms=statistics.median(compute), warm_compute_ms=compute, rejects=3+len(flips),
               landlock_abi=LIBC.syscall(444, 0, 0, 1), program_access='denied with kernel Landlock in each verifier child',
               timing_scope='fresh process wall includes spawn+Landlock setup+CLI, OS caches uncontrolled; CPU child user+system; warm median runs 2..7 inside verify_c3')
(RUN/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps(summary,indent=2))
print('ROUTE_A_SMALL_TRACE_OK')
