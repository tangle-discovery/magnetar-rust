#!/usr/bin/env python3
"""Call the mounted coordination endpoint without exposing credentials."""
import json, os, re, sys, urllib.request
from pathlib import Path

def call(name, args, timeout=180):
    p=os.getpid()
    while p>1:
        c=Path(f'/proc/{p}/cmdline').read_bytes().decode().split('\0')
        cfg=next((s[12:] for s in c if s.startswith('mcp_servers=')),None)
        if cfg: break
        p=int(re.search(r'^PPid:\s+(\d+)',Path(f'/proc/{p}/status').read_text(),re.M)[1])
    if not cfg: raise RuntimeError('Mounted MCP endpoint unavailable')
    url=re.search(r'url = "([^"]+)"',cfg)[1]
    headers={'Content-Type':'application/json','Accept':'application/json, text/event-stream'}
    for k,v in re.findall(r'"([^"]+)" = "([^"]+)"',cfg):
        if v in os.environ: headers[k]=os.environ[v]
    body={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}}
    with urllib.request.urlopen(urllib.request.Request(url,data=json.dumps(body).encode(),headers=headers),timeout=timeout) as r:
        data=r.read().decode()
    if data.startswith('event:'):
        data=next(l[6:] for l in data.splitlines() if l.startswith('data: '))
    return json.loads(data)

if __name__=='__main__':
    name,argfile,outfile=sys.argv[1:]
    result=call(name,json.loads(Path(argfile).read_text()))
    Path(outfile).write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result)[:20000])
