#!/usr/bin/env python3
"""Recover the lead's explicitly interrupted e20 prove, then remeasure both rungs."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import statistics
import struct
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('receipts', HERE / 'native-receipts.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
spec = importlib.util.spec_from_file_location('controls', HERE / 'remeasure.py')
ctrl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctrl)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--lead-ref', default='fa112854842f7e7a7aea1b06dff13458a2b8c38d')
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    exp = d.Experiment(out, 'pair')
    exp.binaries()
    exp.data['frozen_native_source'] = '464ca04'
    def blob(path):
        return subprocess.check_output(['git','show',a.lead_ref+':'+path],cwd=d.ROOT)
    state = json.loads(blob('artifacts/verify-growth/lead-j/repaired-state.json'))
    assert state['status'] == 'INTERRUPTED_UNVERIFIED'
    assert state['interruption_evidence']['pid_present'] is False
    assert state['interruption_evidence']['large_proof_exists'] is False
    assert state['next_owner'] == 'magnetar-rust-sandbox-20261031j:s2:s3'
    exp.data['lead_interruption'] = state
    exp.data['lead_ref'] = a.lead_ref
    producer = json.loads(blob('artifacts/verify-growth/lead-j/repaired-pair/pair.json'))
    exp.data['producer_receipt'] = producer
    exp.command('source-freeze-local', ['git','diff','--exit-code','464ca04','--','crates','vendor','Cargo.toml','Cargo.lock','.cargo','magnetar.json'])
    exp.command('source-freeze-imported', ['git','diff','--exit-code','464ca04',producer['source_commit'],'--','crates','vendor','Cargo.toml','Cargo.lock','.cargo','magnetar.json'])
    exp.data['rungs'] = []
    bins = d.ROOT / 'target/release'
    try:
        small = out/'e12'
        small.mkdir()
        for name in ['proof.bin','public.json','seed.bin','vk.bin']:
            (small/name).write_bytes(blob('artifacts/verify-growth/lead-j/repaired-pair/e12/'+name))
        assert d.sha(small/'proof.bin') == state['small']['proof_sha256']
        assert d.sha(small/'public.json') == state['small']['public_sha256']
        assert d.sha(small/'vk.bin') == state['small']['vk_sha256']
        assert (small/'seed.bin').read_bytes() == bytes.fromhex(d.SEED)
        exp.command('e12-import-honest', [bins/'magnetar-verify','--vk',small/'vk.bin','--cycles','4096','--proof',small/'proof.bin','--public',small/'public.json'],cwd=small)
        large = out/'e20'
        large.mkdir()
        (large/'seed.bin').write_bytes(bytes.fromhex(d.SEED))
        elf = d.ROOT/'guests/scale/bin/fibonacci-scale.e20.elf'
        exp.data['hashes'][str(elf.relative_to(d.ROOT))] = d.sha(elf)
        exp.command('e20-preprocess', [bins/'magnetar-preprocess','--program',elf,'--vk',large/'vk.bin'])
        exp.command('e20-prove', [bins/'magnetar-prove','--program',elf,'--input',large/'seed.bin','--cycles','1048576','--proof',large/'proof.bin','--public',large/'public.json'],additions={'MAGNETAR_TIMING':'1','MAGNETAR_RSS':'1'})
        for k in [12,20]:
            folder = out/f'e{k}'
            raw = (folder/'proof.bin').read_bytes()
            magic, version, log_t, retired = struct.unpack_from('<4sIII',raw)
            assert magic == b'MAGP' and log_t == k and (1<<(k-1)) < retired <= 1<<k
            assert struct.unpack_from('<II',raw,16) == (4,1<<k)
            assert json.loads((folder/'public.json').read_text())['input'] == d.SEED
            exp.data['rungs'].append({'k':k,'log_t':log_t,'requested':1<<k,'retired':retired,'padded_virtual_rows':1<<log_t,'proof_bytes':len(raw),
                'hashes':{n:d.sha(folder/n) for n in ['proof.bin','public.json','vk.bin','seed.bin']}})
        exp.save()
        for i in range(8):
            for k in ([12,20] if i%2==0 else [20,12]):
                folder=out/f'e{k}'
                row=exp.command(f'e{k}-verify-{i}',[bins/'magnetar-verify','--vk',folder/'vk.bin','--cycles',str(1<<k),'--proof',folder/'proof.bin','--public',folder/'public.json'],cwd=folder)
                assert 'ACCEPT' in (out/row['log']).read_text()
        medians={}
        for k in [12,20]:
            rows=[r for r in exp.data['commands'] if r['label'].startswith(f'e{k}-verify-') and not r['label'].endswith('-0')]
            medians[k]={m:statistics.median(r[m] for r in rows) for m in ['wall_s','cpu_s','peak_rss_bytes']}
        wall_ratio=medians[20]['wall_s']/medians[12]['wall_s']
        exp.data.update(medians=medians,wall_growth=wall_ratio,wall_growth_le_8=wall_ratio<=8)
        compute={12:[],20:[]}
        for i in range(3):
            for k in ([12,20] if i%2==0 else [20,12]):
                folder=out/f'e{k}'
                row=exp.command(f'e{k}-warm-{i}',[bins/'magnetar-verify','--vk',folder/'vk.bin','--cycles',str(1<<k),'--proof',folder/'proof.bin','--public',folder/'public.json'],cwd=folder,additions={'MAGNETAR_VERIFY_REPEAT':'8'})
                runs=re.findall(r'\[verify-warm\] run (\d+)/8 ([0-9.]+) ms ACCEPT',(out/row['log']).read_text())
                assert len(runs)==8 and [int(n) for n,t in runs]==list(range(1,9))
                compute[k].extend(float(t) for n,t in runs if int(n)>1)
        cm={k:statistics.median(v) for k,v in compute.items()}
        exp.data.update(compute_ms=compute,median_compute_ms=cm,compute_growth=cm[20]/cm[12],compute_growth_le_8=cm[20]<=8*cm[12])
        for k in [12,20]: ctrl.controls(exp,out/f'e{k}',1<<k)
        assert exp.data['wall_growth_le_8'] and exp.data['compute_growth_le_8']
        exp.data['verdict']='REPAIRED_MATCHED_PAIR_PASS'
        exp.finish()
    except BaseException as error:
        exp.data.update(status='FAILED',error=str(error))
        exp.save()
        raise


if __name__ == '__main__':
    main()
