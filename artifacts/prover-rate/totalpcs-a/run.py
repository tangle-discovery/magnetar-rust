#!/usr/bin/env python3
"""Run exact argv; freeze stdout/stderr as data and record provenance, not a verdict."""
import datetime, hashlib, json, os, pathlib, platform, subprocess, sys, time
root = pathlib.Path(__file__).resolve().parents[3]
out = pathlib.Path(__file__).resolve().parent
label, *argv = sys.argv[1:]
if argv[:1] == ['--']: argv = argv[1:]
os.environ['PATH'] = '/home/agent/.cargo/bin:' + os.environ['PATH']
os.environ.setdefault('MAGNETAR_THREADS', '8')
os.environ.setdefault('RAYON_NUM_THREADS', '8')
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def cmd(args):
    p = subprocess.run(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return dict(argv=args, exit=p.returncode, output=p.stdout.decode(errors='replace'))
files = subprocess.check_output(['git', 'ls-files', 'crates', 'Cargo.toml', 'Cargo.lock', '.cargo', 'guests/committed/fibonacci.elf'], cwd=root).decode().splitlines()
files = sorted(set(files) | {str(p.relative_to(root)) for p in (root/'crates').rglob('*.rs')} | {str(p.relative_to(root)) for p in out.glob('*.py')})
meta = dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), argv=argv,
            cwd=str(root), source=cmd(['git','rev-parse','HEAD']), status=cmd(['git','status','--short']),
            source_sha256={p:digest(root/p) for p in files if (root/p).is_file()},
            rustc=cmd(['rustc','-Vv']),cargo=cmd(['cargo','-V']),host=platform.uname()._asdict(),
            cpuinfo=pathlib.Path('/proc/cpuinfo').read_text(),
            quota={p:pathlib.Path('/sys/fs/cgroup',p).read_text() for p in ['cpu.max','memory.max','cpuset.cpus.effective']},
            env={k:os.environ.get(k) for k in ['MAGNETAR_THREADS','RAYON_NUM_THREADS','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS']})
start=time.monotonic()
with (out/(label+'.stdout')).open('wb') as stdout, (out/(label+'.stderr')).open('wb') as stderr:
    child=subprocess.run(argv,cwd=root,stdout=stdout,stderr=stderr)
meta.update(exit=child.returncode,wall_s=time.monotonic()-start,
            stdout_sha256=digest(out/(label+'.stdout')),stderr_sha256=digest(out/(label+'.stderr')))
meta['native_sha256']={str(p.relative_to(root)):digest(p) for p in (root/'target/release').glob('magnetar-*') if p.is_file() and p.suffix!='.d'}
(out/(label+'.json')).write_text(json.dumps(meta,indent=2)+'\n')
print(json.dumps({k:meta[k] for k in ['argv','exit','wall_s','stdout_sha256','stderr_sha256']}))
sys.exit(child.returncode)
