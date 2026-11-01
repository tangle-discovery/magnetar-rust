# Review the repair; keep declared security at zero

Have the team lead review the updated code for integration. Keep declared security at zero while the team works toward 120 bits. The remaining work is to repair a related tape check and complete the mathematical security proof.

The local evidence supports this code repair. Honest proofs verify, proofs presented with a changed instruction limit reject, and [319 changes to the upper half of encoded proof values](measurement.json.md) reject. Random values now use all 256 bits throughout the six repaired memory and routing paths. The [engineering handoff](handoff.md) links the exact code and tests.

For the same short program and input, the proof grows by [24 bytes](measurement.json.md) from added format-version numbers. Large-workload results remain unknown here; the lead owns that experiment.

A related tape check still chooses random values from a smaller number system. Repairing it, then checking a mathematical derivation covering every verification step and how the steps bind to the same original data, would justify reconsidering the zero security declaration. Passing local tests leaves that mathematical obligation open.
