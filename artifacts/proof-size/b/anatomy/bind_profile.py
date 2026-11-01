#!/usr/bin/env python3
"""Bind a committed frozen prover-rate artifact to its exact byte ledger.

No prove command is executed. An absent committed proof remains UNKNOWN.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PREFIX = 'artifacts/prover-rate/b/profile/'
BASELINE = 'f1b9fcf3122136e84f94ad21f80607b042316412'
spec = importlib.util.spec_from_file_location('ledger', HERE/'ledger.py')
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(*args):
    return subprocess.check_output(['git','-C',str(ROOT),*args])


def run(commit, point, out):
    commit = git('rev-parse',commit+'^{commit}').decode().strip()
    def blob(path):
        return git('show',commit+':'+path)
    def document(path):
        return json.loads(blob(PREFIX+path))
    out.mkdir(parents=True,exist_ok=True)
    prior = out/'receipt.json'
    if prior.exists() and json.loads(prior.read_text())['artifact_commit'] != commit:
        raise ValueError('use a fresh output directory for each artifact commit')
    frozen = document('frozen.json')
    assert frozen['baseline_source'] == BASELINE
    crates_tree = git('rev-parse',BASELINE+':crates').decode().strip()
    assert frozen['baseline_crates_tree'] == frozen['actual_crates_tree'] == crates_tree
    assert git('rev-parse',commit+':crates').decode().strip() == crates_tree
    binary_rows = []
    for row in frozen['binaries']:
        name = pathlib.PurePosixPath(row['path']).name
        data = blob(PREFIX+'bin/'+name)
        assert sha(data) == row['sha256'] and len(data) == row['bytes']
        local = ROOT/'target/release'/name
        binary_rows.append({'name':name,'sha256':row['sha256'],
                            'local_native_identical':sha(local.read_bytes())==row['sha256'] if local.exists() else None})
    seed = blob(PREFIX+'input.bin')
    exponent = 20 if point == 'e20' else 12
    elf_path = 'guests/scale/bin/fibonacci-scale.e'+str(exponent)+'.elf'
    elf = blob(elf_path)
    assert sha(seed) == frozen['seed']['sha256'] and len(seed)==32
    assert sha(elf) == frozen['elf_e'+str(exponent)]['sha256']
    launch = document(point+'/launch.json')
    trace = document(point+'/trace.json')
    argv = launch['native_argv']
    assert launch['baseline_source'] == BASELINE
    assert argv[0] == next(r['path'] for r in frozen['binaries']
                           if pathlib.PurePosixPath(r['path']).name=='magnetar-prove')
    assert argv[argv.index('--program')+1] == frozen['elf_e'+str(exponent)]['path']
    assert argv[argv.index('--input')+1] == frozen['seed']['path']
    assert argv[argv.index('--cycles')+1] == str(1<<exponent)
    assert trace['log_t'] == exponent and trace['records'] == 1<<exponent
    assert trace['active_micro_rows'] > trace['records']//2
    assert trace['active_micro_rows']+trace['halted_rows'] == trace['records']
    names = git('ls-tree','-r','--name-only',commit,PREFIX+point).decode().splitlines()
    receipt = {'artifact_commit':commit,'point':point,'source':BASELINE,
               'crates_tree':crates_tree,'frozen_binaries_checked':binary_rows,
               'seed_sha256':sha(seed),'elf_sha256':sha(elf),'trace':trace,
               'original_prove_argv':argv,'hardware':{k:v for k,v in frozen['hardware'].items() if k!='cpuinfo'},
               'frozen_manifest_sha256':sha(blob(PREFIX+'frozen.json')),
               'source_manifest_sha256':sha(blob(PREFIX+'source-sha256.json')),
               'bind_tool_sha256':sha(pathlib.Path(__file__).read_bytes()),
               'security_target_bits':120,'security_established_bits':0,
               'scope':'Committed artifact snapshot only; no live-process monitoring, no prove, no speed or security gain.'}
    assert receipt['source_manifest_sha256'] == frozen['source_manifest']['sha256']
    for name, data in [('frozen.json',blob(PREFIX+'frozen.json')),
                       ('launch.json',blob(PREFIX+point+'/launch.json')),
                       ('trace.json',blob(PREFIX+point+'/trace.json'))]:
        (out/name).write_bytes(data)
    if PREFIX+point+'/proof.bin' not in names:
        receipt.update(status='WAITING_FOR_FROZEN_PROOF',proof_bytes='UNKNOWN',Mosaic_bytes='UNKNOWN')
        (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
        print('WAITING_FOR_FROZEN_PROOF source=f1b9fcf point='+point+' bytes=UNKNOWN')
        return
    for name in ['proof.bin','vk.bin','public.json']:
        (out/name).write_bytes(blob(PREFIX+point+'/'+name))
    (out/'input.bin').write_bytes(seed)
    (out/'guest.elf').write_bytes(elf)
    parsed = ledger.inspect(out/'proof.bin',out/'vk.bin')
    assert parsed['requested_cycles'] == 1<<exponent
    assert parsed['padded_rows'] == trace['records']
    assert parsed['retired_rv64i'] == trace['retired_rv64i']
    public = json.loads((out/'public.json').read_text())
    assert public['program'] == sha(elf) and public['input'] == seed.hex()
    assert public['output'] == trace['output']
    calibration = ledger.controls(out/'proof.bin',out/'vk.bin',False,parsed)
    (out/'ledger.json').write_text(json.dumps(parsed,indent=2)+'\n')
    (out/'calibration.json').write_text(json.dumps(calibration,indent=2)+'\n')
    verifier = ROOT/'target/release/magnetar-verify'
    expected = next(r['sha256'] for r in binary_rows if r['name']=='magnetar-verify')
    assert sha(verifier.read_bytes()) == expected
    command = [str(verifier),'--vk',str(out/'vk.bin'),'--cycles',str(1<<exponent),
               '--proof',str(out/'proof.bin'),'--public',str(out/'public.json')]
    checks = []
    for label, expected_exit in [('honest',0),('changed-proof',1)]:
        cmd = command.copy()
        if expected_exit:
            bad = bytearray((out/'proof.bin').read_bytes());bad[-1]^=1
            (out/'changed-proof.bin').write_bytes(bad)
            cmd[cmd.index('--proof')+1] = str(out/'changed-proof.bin')
        p = subprocess.run(cmd,capture_output=True,text=True)
        (out/(label+'.log')).write_text(p.stdout+p.stderr)
        assert (p.returncode==0) == (expected_exit==0)
        checks.append({'command':cmd,'exit':p.returncode,'log':label+'.log'})
    local_proof = HERE/'current-e12/proof.bin'
    receipt.update(status='FROZEN_PROFILE_LEDGER_PASS',proof_bytes=parsed['total_bytes'],
                   Mosaic_bytes=parsed['Mosaic_bytes'],proof_sha256=parsed['proof_sha256'],
                   codec_calibration_negatives=len(calibration['negative_controls']),native_checks=checks,
                   local_small_identical=local_proof.read_bytes()==(out/'proof.bin').read_bytes() if exponent==12 else None)
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(f"FROZEN_PROFILE_LEDGER_PASS point={point} bytes={parsed['total_bytes']} Mosaic={parsed['Mosaic_bytes']}")


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--commit',required=True)
    ap.add_argument('--point',choices=['calibration-e12','e20'],required=True)
    ap.add_argument('--out',type=pathlib.Path,required=True)
    a=ap.parse_args()
    run(a.commit,a.point,a.out.resolve())


if __name__=='__main__':
    main()
