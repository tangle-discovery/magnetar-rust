# F256 memory repair

The register, RAM, scan, final-state and shift/store router paths now use the existing shared 256-bit field for challenges, weights, arithmetic, messages and claims. A native Fibonacci proof verified after the lift. It grew by [24 bytes](../after-sections.json) because each of six sections gained a four-byte codec version. The field slots were already [32 bytes](../before-sections.json).

This repairs one security premise. The overall security declaration remains zero. Early commitment and consumer connections, exact-one and address/index constraints, and the noninteractive theorem still need separate evidence. Root should integrate the isolated commits and retain those open obligations.

The comparison used seed bytes 00 through 1f and the same guest ELF, sandbox and two proving threads. Both proof headers record [128 rows and 108 retired instructions](../after-sections.json). The command requested [4096 cycles](../baseline-receipt.json); these figures describe the short halted trace, not paper-scale performance.

| Path | Before bytes | After bytes | Delta |
|---|---:|---:|---:|
| Register | 48876 | 48880 | [+4](../after-sections.json) |
| RAM | 74836 | 74840 | [+4](../after-sections.json) |
| Scan | 22500 | 22504 | [+4](../after-sections.json) |
| State | 2260 | 2264 | [+4](../after-sections.json) |
| Shift router | 5388 | 5392 | [+4](../after-sections.json) |
| Store router | 4312 | 4316 | [+4](../after-sections.json) |
| Complete proof | 462812 | 462836 | [+24](../after-sections.json) |

Sources: before-sections.json and after-sections.json, baseline-receipt.json, native-high-limb-controls.json and the release test logs under the assigned artifact directory. The hardware is AMD EPYC-Genoa, with [12 visible CPUs and an eight-CPU quota](../baseline-receipt.json). Peak memory and CPU time were not measured.

Honest proofs passed. The native verifier rejected a change in the high half of a field value in each repaired section. Focused tests checked that high challenge limbs affect the algebra, returned claims match direct evaluation, and malformed versions, counts, truncation and trailing bytes reject. The existing selfcheck passed [14 checks](../selfcheck.log); its growth output describes the same short halted trace.
