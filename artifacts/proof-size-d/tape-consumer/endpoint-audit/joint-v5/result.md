---
kind: result
evidence_artifacts: ["pages/magnetar-rust-sandbox/benches/tape-publicio-endpoints.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/source-registry.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/run_bench.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/knowledge_native_rerun.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/receipt.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/source-binding.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/source-freeze.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/input-images.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/controls.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/knowledge-native-replay.log.md"]
rerun_command: ["python3", "-c", "from pathlib import Path; p=Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/knowledge_native_rerun.py.md'); s=p.read_text().split('```python\\n',1)[1].rsplit('```',1)[0]; exec(compile(s,str(p),'exec'),{'__name__':'__main__','__file__':str(p)})"]
rerun_expect: "KNOWLEDGE NATIVE ENDPOINT PASS joint-v5/b776 current=130; virtual consumer DESIGN; security0/120"
---
# Executable joint-v5 CPU/Tape/G endpoint gate

Use `benches/tape-publicio-endpoints.rs` to check integration of the proposed publicIO consumer. It passes on root joint-v5 source 6a125d0c and candidate Tape b776cd79. Production virtual binding remains DESIGN; its required mode rejects with exit 2. Full-system established security remains 0, target 120, with knowledge/NI and multi-oracle extraction UNKNOWN.

The Rust bench checks all 65 Tape endpoints recovered from the actual C3 proof transcript and 65 from a separate padded-stage probe against source-table MLEs and deterministic G identities. Each set rejects 392 missing, forged, aliased, different-point or unbound endpoint controls. It also rejects 100 malformed DESIGN mask/address/affine factors, four CPU-semantic controls and 12 full Tape byte/length/valid/padding controls. Public table evaluations use their exact q,b point; every affine factor requires its A final at the t,j point. A Derived label cannot replace the required root.

The guest retires 35 instructions, performs six random-access reads and three sequential writes, and emits ten bytes. The actual C3 proof uses 64 virtual rows; the padded stage uses 256. Honest full verification passes; changed proof, output and D4 reject. D4 fails through the common mosaic check. The full Tape69/alloc128 equation includes four length bits, valid and zero padding. Off-read ECIN substitution violates 12 current s1 constraints. The gate has also been rebuilt and executed from these fenced source pages in a fresh checkout; the rerun above repeats that native check, rather than trusting captured stdout.

Root/prover still needs a full register-11 binding for EC_A1 and its 1..8 length range. The compiled matrices reference only its low four bits through tape.len and no s2 rows. The actual virtual consumer must implement the local CPU/mask/counter equations and consume the full incoming byte/length/valid claim. These are precise owner changes, not a theorem wait or a full ABI claim.

Checked executable commit: 4167a9a845505b489489eb6ad7257947d667df19, with an acknowledged restricted push. C3 and joint PCS source hashes match between root 6a125d0ce4a2372aa5a624a73ef3a22de7b6c8bb and candidate b776cd79b1ac8262c14a7247151e4d6a79e8a1b1. Exact before/after small proof lengths are both 474,564 bytes, with the same SHA256; no gain is claimed. Native sandbox sandbox-63dcce7d571d, Rust 1.90.0/LLVM 20.1.8, ELF/seed/binary/source hashes, counts and CPU/quota are in the receipts. Reproduction needs Git, Python and that toolchain; an existing Git cache may be supplied through MAGNETAR_ENDPOINT_SOURCE_REPO, otherwise the rerun fetches the public immutable candidate.

Parent's dense-q oracle, Ledger's sparse-q construction, production Tape/prove_vs and shared C3/PCS files were left to their owners. No e20 or 2^16 counter run, old 16/240/4stream fixture or twenty-degree fixture was repeated. All 13 requested obligations, other required gaps and c309bb08b9af remain open; paper per-round, composed interactive and NI scenarios stay distinct.

Evidence files:

- [tape-publicio-endpoints.rs](../../../../../benches/tape-publicio-endpoints.rs.md)
- [source-registry.rs](source-registry.rs.md)
- [run_bench.py](run_bench.py.md)
- [knowledge_native_rerun.py](knowledge_native_rerun.py.md)
- [receipt.json](receipt.json.md)
- [source-binding.json](source-binding.json.md)
- [source-freeze.json](source-freeze.json.md)
- [input-images.json](input-images.json.md)
- [controls.json](controls.json.md)
- [knowledge-native-replay.log](knowledge-native-replay.log.md)
