---
kind: result
evidence_artifacts:
  - pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/receipt.json.md
  - pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/source-receipt.json.md
  - pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/run_repair.py.md
rerun_command: ["python3", "repo/artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/run_repair.py"]
rerun_expect: "ECOUT REPAIR NATIVE PASS cases=3; C3 activation OPEN; security0/120"
---
# ECOUT repair: full register read and length range, with native common-PCS gates

Root can integrate the checked repair at `47e56eb60f5b850d8df005cc36cc4950e3dde23f`, following initial module commit `639e2c3ef5d939587879670f1eec17d82c9abce5`. Both were pushed to the configured restricted d ref. The native sandbox is `sandbox-63dcce7d571d`; the production dependencies are immutable root `61bb34e166db5547b8b552f0b1f8ac85460f258a`, containing Tape b776cd79 and the joint-v5 PCS. The replay verifies every extracted source/vendor blob before compiling. [Source and push receipt](source-receipt.json.md), [build and native receipt](receipt.json.md).

[The fixed-read module](../../../../../crates/mprove/src/ecout_third_read.rs.md) authenticates all bits of the pre-state register 11 value through its existing write history:

`A1_b(t) = sum_{s<t} WA_lo(3,s) * WA_hi(1,s) * IncRegs_b(s)`.

Register 11 initially equals zero. A fresh cycle point follows the early G commitment; the prover sends all bit-column evaluations there, then receives the bit-combination point. A four-factor sumcheck reduces the history equation to the public strict-less-than final and existing write-selector/increment components. The verifier checks the exact public final and reconstructs every physical G index and point. Its PendingRead supplies 64 CPU leaves and three existing register leaves; all must enter the common PCS before acceptance. It allocates no new committed tables, component codes, VM instructions or retirements.

[The range module](../../../../../crates/marith/src/ecout_constraints.rs.md) adds sixty gated high-bit-zero rows and one exact range row to the canonical relation. The existing mutually exclusive length indicators must sum to the output flag, giving the full-width range 1 through 8. Existing byte and zero-padding rows bind the emitted low bytes. Installation rejects missing canonical base families, mismatched column geometry and repeated installation.

[The executable bench snapshot](tape-publicio-endpoints.rs.md) proves the repaired Virtual Spartan relation, the original two-port register stage and the fixed read, then consumes their leaves with one actual early G commitment, common Mosaic batch, ring switch and Ligerito opening. Its verifier receives the root, public geometry and proof rather than trusting an event validator. Each of the three cases rejects fourteen changed proof, framing, root, point, value, omission or component-alias controls. [Exact native counts](receipt.json.md):

| Guest | Retired | Virtual rows | Output bytes | Fixed-read wire |
| --- | ---: | ---: | ---: | ---: |
| Random input and sequential output | 35 | 64 | 10 | 3,144 B |
| Every valid output length | 43 | 64 | 36 | 3,144 B |
| No output; arbitrary high a1 bits | 3 | 8 | 0 | 2,664 B |

For each guest the gate calibrates all eight valid lengths, rejects six invalid full-width lengths and checks three construction guards. Each writing guest additionally rejects four compiled byte/length/valid mutations. Plain instruction execution agrees on output and retired count. The exact leaf registries expose r, q and rho and each leaf's index, fixed prefix, suffix and value for Ledger and Bytes. The wire formula is `8 + 32*(64 + 5*n + 4)`; it prices only this new section. Bytes owns the complete G/VS/PCS/C3 byte delta.

Root's remaining integration is concrete:

- Register the two modules and call the range extension in the canonical s1 construction before machine hashing, preprocessing and Virtual Spartan.
- Add the fixed-read section after the register stage in a versioned C3 wire/transcript, using the same early G root and precommitted register auxiliaries. The transcript prefix binds root, geometry and register identity before challenges.
- Append all 67 verifier-derived indexed claims directly to the shared common-PCS batch. The inspected layout has two Alu components with identical code and width; the old first code/length match selects the wrong physical component for EC_A1. The new module preserves the physical index.
- Run the full production honest/rejection gate after activation. Returning PendingRead alone remains incomplete.

This is a native cryptographic integration of the repair over actual CPU witness data; root C3 activation is OPEN. Harvard memory widths and strict retired counts are preserved, with no full ABI claim. Production Tape/prove_vs, shared PCS/register/C3, parent pair-reference and Ledger qfold files were left to their owners. No e20 proof, operation-counter workload, old stream suite or degree fixture was repeated. All thirteen required obligations and other construction/security gaps, including c309bb08b9af, remain open. Full-system knowledge and NI remain UNKNOWN; established security is 0, target 120. Per-round statistical error, composed interactive bounds and NI scenarios remain distinct.
