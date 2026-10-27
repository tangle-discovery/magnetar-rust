---
kind: evidence
---
# Source audit of the corrective integration

Inspected target `6c5daabe27353457379e5f03f3e2cee51cad00fb`. The implementation files in this worker remain identical to that source. Its `c3.rs`, `pcs.rs` and native precommit script are byte-identical to the requested `6e3ea41` patch. Audit-only commits change the recorded checkout HEAD; executable-source identity is separately pinned by file hashes and the empty implementation diff.

`c3.rs:581–588` builds fixed auxiliaries, calls `prepare_pcs`, obtains its root, absorbs the canonical prefix, then invokes `prove_vs`. The prefix at lines48–58 contains the canonical verifying-key serialization, padded log length, retired count, input, output and root, under new domain `magnetar-m3-c3-precommit-v2`. The verifier reads the first32 Mosaic bytes and reconstructs that same prefix at lines1101–1104, before replaying VS. It later checks the parsed PCS root against that prefix. The prover's VS claim replay also uses the identical prefix.

All fixed auxiliary builders have a challenge-independent dataflow:

| Component | Inputs and correspondence |
|---|---|
| Tape/OFF/OFFS/carries/output routing | `fixed_mosaic_aux` and the later stage both call `build_tape_tables` on the same witness, output and geometry. That function reads packed bits, accumulates output offsets and constructs bit tables; it accepts no transcript. |
| Shout fetch one-hot support | Both use `shout_witness_bits` and `build_ohf_support` on the same packed PC bits. Support indices are `u + (pc(u)<<log_t)` and sorted deterministically. |
| Register/RAM address components | `fixed_twist_aux` writes `(j<<w) | ((addr>>(i*w)) & ((1<<w)-1))`, exactly the later `comp_bits` builder in `memwire.rs:1332`. Sequence order is read addresses followed by write addresses, with the same component codes. |
| Register/RAM increment bits | Both write `(j<<6)|b` iff increment bit b is set, matching `inc_bits` at `memwire.rs:1341`. `build_mem_witness` reads execution records; `attach_ram0` changes only auxiliary RAM0 metadata, not addresses or increments. |
| Tape scan | Both derive increments by XOR of the same OFF/OFFS values, with one read/write address0, n=log_t, a=d=1 and the same increment code. |

`prepare_pcs` accepts witness/geometry/auxiliary tables, with no transcript or claims. `build_g_direct` constructs the packed table and `mpcs::commit::commit` deterministically encodes/hashes it. `PreparedPcs` fields are private; its sole public accessor returns a copy of the root. The context owns the table, layout, parameters, codes and encoded matrix. `prove_prepared_pcs` consumes that context; batching and ring switching borrow its table, then `LigeritoProver::with_matrix` receives that same table and matrix. There is no replacement commitment in this path after reduction challenges. Later stage tables are discarded, with an equality check on their component codes/lengths. That check covers layout rather than byte equality; correspondence above is a source audit, and honest native scenarios sample the resulting claims.

Native root corruption rejects at `vs verify: RoundSumMismatch`, before PCS checking. Increasing or decreasing the retired header while giving the verifier a sufficient ceiling also rejects there. These observations support prefix binding independently of the final PCS corruption rejection, while remaining samples rather than a general soundness proof.

The strict cycle correction separates retired RV64I instructions from virtual expansion/padding. `protocol3.rs` bounds retired execution including halting ECALL; the C3 verifier compares the authenticated retired header with N and then runs full verification. The native boundary suite includes exactly-at-budget halt, expanded instructions and nonhalting execution. Historical proofs using the old transcript domain are expected to reject on this source; this is a wire-compatibility break requiring regenerated proofs.

Limits: standalone `prove_pcs` remains a convenience API that commits when called; this audit's early-order finding covers the live C3 path. VS round-polynomial/terminal-message absorption remains absent in `mspartan/src/virtual.rs:190–225`, and `ChallengeSource` lacks absorb methods. The prefix correction does not repair that protocol-wide Fiat–Shamir gap. Live memory reductions still use u128 challenges, and RAM cell0/address-width completeness exclusions remain. No whole-system forgery or120-bit security certificate follows from this source review.
