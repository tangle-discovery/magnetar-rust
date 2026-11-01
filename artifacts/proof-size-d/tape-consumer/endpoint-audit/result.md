---
kind: result
evidence_artifacts: ["pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/audit.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/registry.json.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/controls.json.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/receipt.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/source-freeze.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/input-images.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/knowledge_check.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/adapter-evidence.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/commands.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/push-step1.log.md"]
rerun_command: ["python3", "-c", "from pathlib import Path; p=Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/knowledge_check.py.md'); s=p.read_text().split('```python\\n',1)[1].rsplit('```',1)[0]; exec(compile(s,str(p),'exec'),{'__name__':'__main__','__file__':str(p)})"]
rerun_expect: "KNOWLEDGE ENDPOINT ADAPTER PASS current=130 design=22 rejected=884; production virtual binding OPEN"
---
# Endpoint adapter: actual Tape claims checked; virtual consumer DESIGN remains open

Use the exact endpoint registry to review production/publicIO integration. The replay accepts130 captured current-source endpoints (65 from an n8 padded stage and65 from the actual n6 C3 proof transcript),22 DESIGN factors and rejects884 malformed controls. Each current point/value agrees with a direct source-table MLE; no host-event pass is counted as proof-consumer binding. The artifact rerun re-executes the adapter over captured evidence; fresh native proof generation uses the separately supplied run.py and immutable Git/toolchain prerequisites.

Production source is7a816239f4b8ff6c9ad4c972bbb1085772822aed. The new ELF retires35 instructions, reads six random-access offsets and writes ten bytes in three sequential events. The source-bound n8/a4 stage has60 Base occurrences,5 direct checks and122 public finals. The actual C3 trace has64 virtual rows; its exact transcript-prefix replay matches65 Tape endpoints. Native honest full verification passes; changed proof/output reject; changed D4 rejects through common mosaic round0. The five Tape metadata checks cover all4 length bits plus valid; zero padding is included.

The proposed consumer stays DESIGN. Its mask/address roots remain unallocated and must be bound before challenges. Every affine match explicitly closes1+rho_q+A_final at the exact t,j point. Omitting an A/match or changing its point fails the adapter. Replacing unmasked ECIN by a read-only value without a CPU bind is refused; a compiled current off-read substitution violates12 s1 rows.

Required owner change: authenticate full64 EC_A1 against register11 and enforce the1..8 output-length range. The compiled matrices reference only its low4 bits via tape.len (one row per bit), with no s2 references; the current register consumer reads two input ports. Trace-builder initialization is a host source, not an authenticated semantic edge. This is a source dependency audit, not a full ABI claim. Root/prover retain production code; C3/PCS/NI/compiler/extractor applicability remains root-owned.

Source security remains0 established, target120. Paper per-round statistical error, composed interactive error and concrete-adversary noninteractive scenarios remain separate. All13 requested obligations, other required gaps and c309bb08b9af remain open. No e20/e16 operation run, old16/240/4stream or twenty-degree fixture was repeated; no speed or byte gain is asserted.

Checked code237d690868e05db49eedd073dd58cfaea8fd360d is pushed to the configured restricted d ref for sandbox-63dcce7d571d. Exact hashes, compiler/LLVM, ELF, input, CPU/quota and commands are retained below. Original actor pending Knowledge receipts are not silently repeated.

Evidence files:

- [audit.py](audit.py.md)
- [registry.json.gz.b64](registry.json.gz.b64.md)
- [controls.json.gz.b64](controls.json.gz.b64.md)
- [receipt.json](receipt.json.md)
- [source-freeze.json](source-freeze.json.md)
- [input-images.json](input-images.json.md)
- [knowledge_check.py](knowledge_check.py.md)
- [adapter-evidence.json](adapter-evidence.json.md)
- [commands.json](commands.json.md)
- [push-step1.log](push-step1.log.md)
