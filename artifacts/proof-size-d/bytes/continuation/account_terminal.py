#!/usr/bin/env python3
"""Explicit terminal-repair codec adapter; inherited account.py stays unchanged."""
import argparse
import json
from pathlib import Path

def install(ns):
    def ligerito(r, p):
        dims=p['dims']
        r.take((len(dims)-1)*32,'folded_roots','hash')
        levels=[]
        for i,(mu,nu) in enumerate(dims):
            q=min(p['queries'],1<<(mu+p['log_inv_rate']))
            cols=1<<(nu+(i>0))
            r.take(q*cols*16,f'level_{i}_rows','F128')
            levels.append(dict(level=i,mu=mu,nu=nu,queries=q,columns_F128=cols,
                row_bytes=q*cols*16,path_depth=mu+p['log_inv_rate'],
                path_bytes=q*(mu+p['log_inv_rate'])*32))
        for lv in levels:
            r.take(lv['path_bytes'],f'level_{lv["level"]}_paths','merkle_path')
        r.fields(dims[0][0]*3,'sumcheck_rounds')
        r.fields(1<<dims[-1][0],'disclosed_terminal_oracle')
        r.fields(1,'w')
        r.done()
        return levels
    ns['ligerito']=ligerito

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--proof',type=Path,required=True)
    p.add_argument('--vk',type=Path,required=True)
    p.add_argument('--params',type=Path,required=True)
    p.add_argument('--mosaic-log-bits',type=int,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    ns={'__name__':'account_module'}
    src=Path(__file__).resolve().parent.parent/'account.py'
    exec(compile(src.read_text(),str(src),'exec'),ns)
    install(ns)
    params={str(v['n']):v for v in map(json.loads,a.params.read_text().splitlines())}
    result=ns['account'](a.proof.read_bytes(),a.vk.read_bytes(),a.mosaic_log_bits,params)
    a.out.write_text(json.dumps(result,indent=2)+'\n')
    print('TERMINAL_BYTE_PARTITION_PASS',result['total_bytes'],len(result['leaves']))

if __name__=='__main__':
    main()
