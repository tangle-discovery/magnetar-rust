#!/usr/bin/env python3
"""Native PCS representation comparison: exact inputs, honest and rejection controls.
This is a source-construction diagnostic, not a complete security certificate.
The verifier cwd has no program; this is not OS read denial.
"""
import argparse, hashlib, json, os, pathlib, platform, subprocess, time


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', type=pathlib.Path, required=True)
    ap.add_argument('--out', type=pathlib.Path, required=True)
    ap.add_argument('--program', default='guests/scale/bin/fibonacci-scale.e16.elf')
    ap.add_argument('--cycles', type=int, default=65536)
    ap.add_argument('--compare', type=pathlib.Path)
    args = ap.parse_args()
    repo, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    bins = repo/'target/release'
    (out/'input.bin').write_bytes(hashlib.sha256(b'pcs-e-native-construction').digest())
    receipt = {'source': subprocess.check_output(['git','rev-parse','HEAD'], cwd=repo, text=True).strip(),
               'git_status': subprocess.check_output(['git','status','--short'], cwd=repo, text=True),
               'host': platform.uname()._asdict(), 'cpuinfo': pathlib.Path('/proc/cpuinfo').read_text(),
               'cpu_max': pathlib.Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
               'memory_max': pathlib.Path('/sys/fs/cgroup/memory.max').read_text().strip(),
               'cycles': args.cycles, 'program': args.program, 'commands': [],
               'runner_sha256': digest(pathlib.Path(__file__).resolve()),
               'whole_budget_us': 1.6666667, 'security': 'conditional',
               'source_files': {str(p.relative_to(repo)): digest(p) for p in sorted((repo/'crates').rglob('*.rs'))},
               'binary_sha256': {name: digest(bins/name) for name in ['magnetar-preprocess','magnetar-prove','magnetar-verify']},
               'program_sha256': digest(repo/args.program), 'input_sha256': digest(out/'input.bin')}

    def run(label, command, accept=True):
        log_path = out/(label+'.log')
        start = time.monotonic()
        with log_path.open('wb') as log:
            process = subprocess.Popen([str(x) for x in command], cwd=out, stdout=log, stderr=subprocess.STDOUT,
                env={**os.environ, 'MAGNETAR_THREADS':'8', 'MAGNETAR_TIMING':'1'})
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
        result = {'label': label, 'argv': [str(x) for x in command], 'cwd': str(out),
                  'exit': process.returncode, 'wall_s': time.monotonic()-start,
                  'cpu_s': usage.ru_utime+usage.ru_stime, 'rss_kib': usage.ru_maxrss}
        receipt['commands'].append(result)
        (out/'receipt.partial.json').write_text(json.dumps(receipt, indent=2)+'\n')
        assert (process.returncode == 0) == accept, result
        return result

    run('preprocess', [bins/'magnetar-preprocess','--program',repo/args.program,'--vk',out/'vk.bin'])
    prove = run('prove', [bins/'magnetar-prove','--program',repo/args.program,'--input',out/'input.bin',
              '--cycles',args.cycles,'--proof',out/'proof.bin','--public',out/'public.json'])
    verify = [bins/'magnetar-verify','--vk',out/'vk.bin','--cycles',args.cycles,
              '--proof',out/'proof.bin','--public',out/'public.json']
    run('honest', verify)
    changed = bytearray((out/'proof.bin').read_bytes()); changed[len(changed)//2] ^= 1
    (out/'changed-proof.bin').write_bytes(changed)
    altered = verify.copy(); altered[altered.index('--proof')+1] = out/'changed-proof.bin'
    run('changed-proof', altered, False)
    public = json.loads((out/'public.json').read_text())
    output = bytearray.fromhex(public['output']); assert output; output[0] ^= 1
    public['output'] = output.hex(); (out/'changed-public.json').write_text(json.dumps(public))
    altered = verify.copy(); altered[-1] = out/'changed-public.json'
    run('changed-output', altered, False)
    key = bytearray((out/'vk.bin').read_bytes()); key[-1] ^= 1
    (out/'changed-key.bin').write_bytes(key)
    altered = verify.copy(); altered[altered.index('--vk')+1] = out/'changed-key.bin'
    run('changed-key', altered, False)
    altered = verify.copy(); altered[altered.index('--cycles')+1] = args.cycles+1
    run('changed-request', altered, False)
    receipt['proof_bytes'] = (out/'proof.bin').stat().st_size
    receipt['key_bytes'] = (out/'vk.bin').stat().st_size
    assert receipt['key_bytes'] <= 4096
    receipt['CPU_us_per_cycle'] = prove['cpu_s']*1e6/args.cycles
    receipt['file_sha256'] = {p.name: digest(p) for p in out.iterdir() if p.is_file()}
    if args.compare:
        previous = args.compare.resolve()
        for name in ['proof.bin','public.json','vk.bin','input.bin']:
            assert (out/name).read_bytes() == (previous/name).read_bytes(), name+' differs'
        receipt['comparison'] = {'directory': str(previous), 'proof_key_public_input_identical': True}
        print('PCS_FULL_PROOF_BYTES_IDENTICAL')
    (out/'receipt.json').write_text(json.dumps(receipt, indent=2)+'\n')
    print('PCS_NATIVE_HONEST_AND_FOUR_REJECTIONS_PASS')


if __name__ == '__main__':
    main()
