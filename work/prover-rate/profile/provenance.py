#!/usr/bin/env python3
"""Non-secret identity receipt for exact source and diagnostic build."""
import hashlib, json, os, pathlib, platform, subprocess, time
R = pathlib.Path(__file__).resolve().parents[3]
A = R / 'work/prover-rate/profile/artifacts'
def cmd(args):
    p = subprocess.run(args, cwd=R, capture_output=True, text=True)
    return {'argv': args, 'exit': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr}
def read(p):
    try: return pathlib.Path(p).read_text()
    except OSError: return None
def identity(p):
    p = R / p
    return {'bytes': p.stat().st_size, 'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}
files = ['Cargo.toml','Cargo.lock','.cargo/config.toml','magnetar.json',
         'benches/prover-profile/measure.py','guests/scale/bin/fibonacci-scale.e20.elf',
         'guests/scale/src/fibonacci-scale/main.rs','guests/scale/calib.csv',
         'docs/sources/magnetar-2026-2423.txt','work/prover-rate/profile/artifacts/input.bin']
files += ['target/release/' + n for n in ['magnetar-preprocess','magnetar-prove','magnetar-verify']]
receipt = {'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
  'source_commit': '948144a2d4f84455742c330318a9c770932569dc',
  'source_tree': cmd(['git','rev-parse','948144a^{tree}']),
  'head': cmd(['git','rev-parse','HEAD']),
  'source_diff': cmd(['git','diff','948144a','--','Cargo.toml','Cargo.lock','.cargo','crates','vendor','guests','scripts','benches/prover-profile']),
  'hostname': platform.node(), 'uname': platform.uname()._asdict(),
  'lscpu': cmd(['lscpu']), 'affinity': sorted(os.sched_getaffinity(0)),
  'cpuinfo': read('/proc/cpuinfo'), 'meminfo': read('/proc/meminfo'),
  'cgroup': read('/proc/self/cgroup'),
  'quotas': {n: read('/sys/fs/cgroup/'+n) for n in ['cpu.max','cpu.stat','cpuset.cpus.effective','memory.max','memory.current','memory.events']},
  'rustc': cmd(['rustc','-Vv']), 'cargo': cmd(['cargo','-V']), 'cc': cmd(['cc','--version']),
  'release_settings': {'opt_level':3,'lto':'thin','codegen_units':4,'panic':'abort'},
  'measurement_settings': {'MAGNETAR_TIMING':'1','MAGNETAR_RSS':'1','RAYON_NUM_THREADS':'unset','MAGNETAR_MMAP_KIB':'unset; native default1024'},
  'build_command': ['cargo','build','--release','--offline','--locked'],
  'build_environment': {k:os.environ.get(k) for k in ['RUSTC_WRAPPER','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','CARGO_TARGET_DIR','CARGO_BUILD_JOBS','RUSTUP_TOOLCHAIN','CARGO_HOME','RUSTUP_HOME']},
  'files': {p: identity(p) for p in files if (R/p).exists()},
  'notes': 'RUSTC_WRAPPER absent sccache explicitly unset; no protocol/build-setting edits. Source diff must be empty. Native binaries measured after offline locked build.'}
assert receipt['source_diff']['stdout'] == '', receipt['source_diff']
(A/'provenance.json').write_text(json.dumps(receipt,indent=2)+'\n')
print('SOURCE_BINARY_PROVENANCE_BOUND')
