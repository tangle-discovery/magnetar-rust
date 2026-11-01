---
kind: result
evidence_artifacts:
  - pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/deep-receipt.json.md
  - pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/deep-native.log.md
  - pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/run_deep.py.md
rerun_command: ["python3", "repo/artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/run_deep.py"]
rerun_expect: "ECOUT DEEP PASS new_rejections=202 existing=14; C3 activation OPEN; security0/120"
---
# Every new ECOUT endpoint is checked at the common PCS boundary

Checked code `0d24c6263c8ac5f21033648100163287fb8858c9` adds the executable mode `--ecout-repair-exhaustive` to the owned bench. Its restricted d push is acknowledged. It retains the two repair modules from `639e2c3ef5d939587879670f1eec17d82c9abce5` and the three-case native result at `47e56eb60f5b850d8df005cc36cc4950e3dde23f`. Native sandbox: `sandbox-63dcce7d571d`.

The new mode rejects an omission, changed value and changed cycle coordinate for each of the 67 verifier-derived leaves. These 201 controls use the genuine common Mosaic proof and its actual authenticated G root. A separate forged high bit of EC_A1 on a non-output row is supplied to the prover reduction and rejects in the verifier. It adds 202 rejection checks alongside the existing fourteen. The genuine repaired VS/register/fixed-read proof still opens through the same early G/Mosaic/ring/Ligerito chain. No altered witness is accepted as a complete proof. [Exact native output](deep-native.log.md), [source and commands](deep-receipt.json.md).

This new source/interface was compiled and executed on the one small guest with 35 retired instructions, 64 virtual rows, six random-access input reads, three sequential writes and ten output bytes. The gate preserves strict retirement and output agreement with the plain interpreter. It repeats no old stream/degree suite, e20 proof or operation-counter workload. The compiled dependencies remain immutable root 61bb34e1; the new bench and runner have their own exact source and binary hashes in the receipt. For a fresh checkout, first run the linked `run_repair.py` to materialize and source-check these dependencies, then use the rerun command above. The deep runner rechecks all 1123 source/vendor blobs and every reused library hash.

Latest inspected root is `7f403ca540e152127e816026129b9dec921f5fc9`. Its C3, PCS, register stages and canonical s1 are byte-identical to the compiled baseline, and both repair modules are absent. The receipt retains both exact `git cat-file -e` commands, exit 128 and the complete missing-path errors. Root's next eligible route remains canonical s1 installation before hashing/preprocessing, a versioned C3 read section after Regs, and consuming all 67 physical-index claims in the production common PCS batch. Existing first code/width lookup remains ambiguous for the EC_A1 Alu component.

The root's Keccak retired-cap failure and all required semantic, construction, knowledge and NI gaps remain open. This gate supplies native endpoint evidence; full production C3 activation is OPEN. All thirteen required obligations and c309bb08b9af remain open. Established full-system security stays 0, target 120; knowledge and NI stay UNKNOWN. Root owns shared integration and monitoring. Source/evidence records #12/#13 and work update #14 remain pending; read #11 was drained and its digest was used exactly. No pending call was repeated.
