---
kind: evidence
---
# Current proof bytes

Use **905,316 bytes** as the measured size of the repaired million-row proof. Keep the security declaration at zero while the whole-system theorem remains open. The next size investigation should explain the unchanged 517,548-byte execution opening; protocol requirements still gate tuning.

The exact byte partitions agree with the active Rust decoders. I independently reproduced the short proof and verified the lead's retained large proof, without repeating its large prove. Historical bind25b remains **UNKNOWN** because its source and workload are unbound.

| Bound workload | Before bytes | Current bytes | Change |
|---|---:|---:|---:|
| Fibonacci, 128 rows, 108 retired instructions | 462,812 | 457,220 | −5,592 |
| Fibonacci scale, 1,048,576 rows, 732,652 retired instructions | 914,808 | 905,316 | −9,492 |

[Exact inputs, proof identities, formulas and opening categories](../../../artifacts/proof-size/accounting-current-j/summary.json.md) preserve both comparisons. Each pair has identical guest, input and public-output bytes. These measurements compare soundness repairs across different protocol regimes; they establish no security or speed claim.

For the large proof, Shout changes from 17,128 to 7,604 bytes, six field-codec tags add 24 bytes, and the strict requested-cycle section adds 8 bytes. Every other payload size stays equal. Top-level framing is 60 bytes: the 16-byte header and eleven 4-byte length words. The budget payload contributes another 4 bytes inside its section.

| Large-proof category | Bytes |
|---|---:|
| 32-byte field elements | 368,448 |
| 16-byte field elements | 329,744 |
| Hash digests | 198,368 |
| Internal framing, including budget payload | 8,696 |
| File framing | 60 |
| **Total** | **905,316** |

The Mosaic section is 566,152 bytes: execution opening 517,548, ROM opening 29,196, RAM-initialization opening 19,404, and a 4-byte ROM length. Their categories and every half-open byte range are retained in the [large accounting table](../../../artifacts/proof-size/accounting-current-j/lead-current-e20/account.json.md).

Both sizes pass 63 accounting controls and reject 31 malformed tables. For each proof, the native verifier accepts the honest artifact and rejects 33 modified cases. Another 39 format cases check stale field tags, unsupported Shout counts, section lengths and budget binding; the decoder accepts the unchanged statement when only the CLI budget changes, and the verifier rejects that request. All 84 selected protocol tests and 14 native selfchecks pass.

The large producer is source9a12003 in sandbox-b233675c7f2c, with original binary identities retained in its [producer receipt](../../../artifacts/proof-size/accounting-current-j/lead-current-e20/producer-receipt.json.md). Its protocol-file digest exactly matches the independently reconstructed sourcee14f523. The original producer commit object and binaries were unavailable locally; independent verification used a fresh build. The [verification receipt](../../../artifacts/proof-size/accounting-current-j/lead-current-e20/receipt.json.md) keeps these identities separate.

Recheck native decoding and raw accounting with the [rerun command](../../../artifacts/proof-size/accounting-current-j/rerun.sh.md); it restores the isolated source bundle and consumes retained proof bytes. Target120 and manifest0 remain unchanged. Only root integrates protocol changes and publishes releases.
