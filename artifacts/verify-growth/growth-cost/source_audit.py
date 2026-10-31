import subprocess,pathlib,hashlib,json
base='9a945f651e3b2f2e1b1e78901c497ea10b9872e5';root=pathlib.Path(__file__).resolve().parents[3];out=root/'artifacts/verify-growth/growth-cost'
slices={
 'crates/mspartan/src/lib.rs':[(45,67),(180,205)],
 'crates/mspartan/src/virtual.rs':[(200,250),(385,474)],
 'crates/msumcheck/src/lib.rs':[(427,470)],
 'crates/mprove/src/c3.rs':[(1053,1080),(1287,1320)],
 'crates/mprove/src/pcs.rs':[(743,810)],
 'crates/mprove/src/memstages_stages.rs':[(38,75),(355,390)],
 'crates/mprove/src/memwire.rs':[(125,145),(165,169),(1124,1200),(1914,1952),(2220,2245)],
 'crates/mprove/src/memwire_stages.rs':[(218,251),(1003,1048),(1619,1674)],
 'crates/mpcs/src/evalarg.rs':[(59,85),(1064,1111),(784,818)],
 'crates/mprove/src/bin/magnetar-verify.rs':[(59,113)],
 'crates/mprove/src/wire.rs':[(62,119)],
}
text=[];manifest={}
for path,ranges in slices.items():
 b=subprocess.check_output(['git','show',base+':'+path],cwd=root);manifest[path]=hashlib.sha256(b).hexdigest();lines=b.decode().splitlines()
 for lo,hi in ranges:
  text.append(f'\n{base}:{path}:{lo}-{hi}\n'+'\n'.join(f'{i}: {lines[i-1]}' for i in range(lo,min(hi,len(lines))+1)))
(out/'source-lines.txt').write_text('\n'.join(text))
(out/'source-manifest.json').write_text(json.dumps({'base':base,'source_sha256':manifest,'inputs':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in pathlib.Path('/home/agent/inputs').rglob('*') if p.is_file()}},indent=2))
print('SOURCE_AUDIT_ANCHORS_BOUND',base)
