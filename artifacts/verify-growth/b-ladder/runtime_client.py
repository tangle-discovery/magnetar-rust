#!/usr/bin/env python3
"""Use this native session's mounted Runtime MCP attachment; never print credentials."""
import json
import os
from pathlib import Path
import re
import sys
import urllib.request


def call(name, arguments):
    urls = []
    for p in Path('/proc').glob('[0-9]*/cmdline'):
        try:
            if p.stat().st_uid != os.getuid():
                continue
            argv = p.read_bytes().replace(b'\0', b' ').decode(errors='replace')
            if 'agent-runtime-coordination' in argv and 'python3 - ' not in argv:
                urls.extend(u for u in re.findall(r'https?://[^\s\"\x27\\]+', argv)
                            if 'drew-gtr-pro.taild10bfc.ts.net' in u)
        except (PermissionError, ProcessLookupError, FileNotFoundError):
            pass
    if not urls:
        raise RuntimeError('Native coordination attachment URL unavailable')
    token = next(v for k, v in os.environ.items()
                 if k.startswith('AGENT_RUNTIME_COORDINATION_TOKEN'))
    payload = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
               'params': {'name': name, 'arguments': arguments}}
    req = urllib.request.Request(urls[0], data=json.dumps(payload).encode(), headers={
        'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
        'Accept': 'application/json, text/event-stream'})
    with urllib.request.urlopen(req, timeout=180) as response:
        body = response.read().decode()
    if body.startswith('event:') or body.startswith('data:'):
        body = next(line[6:] for line in body.splitlines() if line.startswith('data: '))
    return json.loads(body)


if __name__ == '__main__':
    args = json.loads(Path(sys.argv[2]).read_text()) if len(sys.argv) > 2 else {}
    result = call(sys.argv[1], args)
    print(json.dumps(result, indent=2))
