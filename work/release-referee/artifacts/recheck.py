#!/usr/bin/env python3
import base64,hashlib,io,json,pathlib,subprocess,sys,tarfile,tempfile
prefix=pathlib.Path("pages/magnetar-rust-sandbox/work/release-referee/artifacts")
def read(p,lang):
    return p.read_text().split("```"+lang+"\n",1)[1].rsplit("```",1)[0]
parts=[json.loads(read(p,"json")) for p in sorted(prefix.glob("native-packet-*.json.md"))]
assert parts and len(parts)==parts[0]["total"]
assert [p["index"] for p in parts]==list(range(len(parts)))
raw=base64.b64decode("".join(p["payload"] for p in parts),validate=True)
assert all(p["archive_sha256"]==hashlib.sha256(raw).hexdigest() for p in parts)
index=json.loads(read(prefix/"index.json.md","json"))
assert hashlib.sha256(raw).hexdigest()==index["archive_sha256"]
with tempfile.TemporaryDirectory(dir=pathlib.Path.cwd()) as tmp:
    root=pathlib.Path(tmp)
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:xz") as tf:
        for member in tf:
            path=pathlib.PurePosixPath(member.name)
            assert member.isfile() and not path.is_absolute() and ".." not in path.parts
            dest=root/path;dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(tf.extractfile(member).read())
    for name,meta in index["files"].items():
        data=(root/name).read_bytes()
        assert len(data)==meta["bytes"] and hashlib.sha256(data).hexdigest()==meta["sha256"],name
    p=subprocess.run([sys.executable,str(root/"assess_corrective.py"),"--evidence",str(root/"corrective")],text=True,capture_output=True)
    print(p.stdout,end="");print(p.stderr,end="",file=sys.stderr)
    assert p.returncode==0,"packet native evidence assessor failed"
print("PUBLISHED_CORRECTIVE_PACKET_RECHECK_PASS")
