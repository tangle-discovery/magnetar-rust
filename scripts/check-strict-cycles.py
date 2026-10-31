#!/usr/bin/env python3
"""Native CLI boundary and hostile-budget controls. No check-line changes."""
import argparse, hashlib, json, os, platform, struct, subprocess, time
from pathlib import Path

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--quick', action='store_true', help='Fibonacci boundaries only')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    out = args.out.resolve(); out.mkdir(parents=True, exist_ok=False)
    bins = Path(os.environ.get('CARGO_TARGET_DIR', root/'target')).resolve()/'release'
    (out/'input.bin').write_bytes(bytes(32))
    receipt = {'source_commit': subprocess.check_output(['git','rev-parse','HEAD'], cwd=root, text=True).strip(),
        'source_diff': subprocess.check_output(['git','diff','HEAD'],cwd=root,text=True),
        'input_hex': bytes(32).hex(), 'host': platform.uname()._asdict(),
        'cpu_model': next(s.split(':',1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines() if s.startswith('model name')),
        'affinity': sorted(os.sched_getaffinity(0)), 'commands': [], 'scenarios': [],
        'binary_sha256': {p.name:sha(p) for p in [bins/n for n in ['magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun']]},
        'elf_sha256': {n:sha(root/'guests'/f'{n}.elf') for n in ['fibonacci','keccak-f1600','sha256-merkle-path']}}
    for p in ['cpu.max','cpuset.cpus.effective','memory.max']: receipt[p]=Path('/sys/fs/cgroup',p).read_text().strip()
    def save(): (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    def run(cmd, accept=True):
        index = len(receipt['commands']); logpath = out/f'command-{index:03}.log'
        t = time.monotonic()
        with logpath.open('wb') as log:
            pid = os.fork()
            if pid == 0:
                os.chdir(out); os.dup2(log.fileno(),1); os.dup2(log.fileno(),2); os.execv(cmd[0],cmd)
            _, status, ru = os.wait4(pid,0)
        code = os.waitstatus_to_exitcode(status)
        receipt['commands'].append({'argv':cmd,'exit':code,'log':logpath.name,'wall_seconds':time.monotonic()-t,
            'user_seconds':ru.ru_utime,'system_seconds':ru.ru_stime,'max_rss_kib':ru.ru_maxrss,'log_sha256':sha(logpath)})
        save()
        assert (code == 0) if accept else (code > 0), receipt['commands'][-1]
        return logpath.read_text()
    def cmd(binary, **flags):
        return [str(bins/binary)]+[x for k,v in flags.items() for x in ['--'+k,str(v)]]
    workloads = {'fibonacci':[1,3,7,64,107,108,109,4095,4096,4097]}
    if not args.quick: workloads.update({'keccak-f1600':[4096,7037,7038,7039], 'sha256-merkle-path':[4096,32650,32651,32652]})
    for guest, budgets in workloads.items():
        program = root/'guests'/f'{guest}.elf'; vk = out/f'{guest}.vk'
        run(cmd('magnetar-preprocess', program=program, vk=vk))
        for budget in budgets:
            name = f'{guest}-{budget}'; proof=out/f'{name}.proof'; public=out/f'{name}.json'
            run(cmd('magnetar-prove',program=program,input=out/'input.bin',cycles=budget,proof=proof,public=public))
            run(cmd('magnetar-verify',vk=vk,cycles=budget,proof=proof,public=public))
            blob=proof.read_bytes(); log_t,retired=struct.unpack_from('<II',blob,8)
            assert blob[-16:-12] == b'C3B1'
            requested,active_rows,halted=struct.unpack_from('<III',blob,len(blob)-12)
            assert requested == budget and retired <= budget and (halted or retired == budget)
            reference=run([str(bins/'rvrun'),str(program),bytes(32).hex(),'--cycles',str(budget)])
            actual=json.loads(public.read_text())['output']
            assert reference.splitlines()[0] == actual
            assert f'cycles: {retired}; halted: {str(bool(halted)).lower()}' in reference
            for wrong in sorted({0,max(0,budget-1),budget+1}):
                run(cmd('magnetar-verify',vk=vk,cycles=wrong,proof=proof,public=public),False)
            for field,offset,new in [('requested',-12,budget+1),('active_rows',-8,active_rows-1),('halted',-4,1-halted),('noncanonical_halted',-4,2)]:
                changed=bytearray(blob);struct.pack_into('<I',changed,len(changed)+offset,new)
                bad=out/f'{name}-{field}.proof';bad.write_bytes(changed)
                run(cmd('magnetar-verify',vk=vk,cycles=(new if field=='requested' else budget),proof=bad,public=public),False)
            receipt['scenarios'].append({'guest':guest,'requested':budget,'retired':retired,'active_rows':active_rows,
                'padded_virtual_rows':1<<log_t,'halted':bool(halted),'output_hex':actual,'proof_bytes':len(blob),'proof_sha256':sha(proof)})
            save(); print(json.dumps(receipt['scenarios'][-1]),flush=True)
    # Parse failures must be clean rejections (missing, zero, negative, overflow).
    for value in ['0','-1','nope','4294967296']:
        run(cmd('magnetar-prove',program=root/'guests/fibonacci.elf',input=out/'input.bin',cycles=value,proof=out/'invalid.proof',public=out/'invalid.json'),False)
    run([str(bins/'rvrun'),str(root/'guests/fibonacci.elf'),'--cycles'],False)
    run([str(bins/'rvrun'),str(root/'guests/fibonacci.elf'),'--cycles','0'],False)
    receipt['status']='PASS';save()
    print('STRICT_NATIVE_CLI_CYCLES_PASS',flush=True)

if __name__=='__main__': main()
