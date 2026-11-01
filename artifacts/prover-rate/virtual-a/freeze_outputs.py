#!/usr/bin/env python3
"""Freeze native output as inert bytes, with exact per-file source hashes."""
from pathlib import Path
import hashlib
import json
import tarfile

ROOT=Path(__file__).resolve().parents[3]
OUT=ROOT/'artifacts/prover-rate/virtual-a'
folders=[OUT/'native-c3',OUT/'native-c3-initial-format-failure',OUT/'native-c3-initial-section-failure',OUT/'checked']
files=sorted({p for folder in folders for p in folder.rglob('*') if p.is_file()})
archive=OUT/'native-output-capsule.tar.xz'
manifest=[{'path':str(p.relative_to(ROOT)),'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in files]
with tarfile.open(archive,'w:xz',preset=6) as tar:
    for p in files:tar.add(p,arcname=str(p.relative_to(ROOT)),recursive=False)
(OUT/'native-output-capsule-manifest.json').write_text(json.dumps({
    'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'files':manifest},indent=2)+'\n')
print('FROZEN_OUTPUT_BYTES',len(files),archive.stat().st_size)
