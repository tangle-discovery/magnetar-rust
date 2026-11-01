---
kind: process
---
The fully decoded C3 verification timer remains UNKNOWN. The root owns this shared interface. This worker has changed no primitive or shared manifest.

Current source `62beb81228ceee4b4e23e453912b254a4f4640a5` exposes `c3_from_bytes` and `verify_c3_for_cycles`. The latter decodes the envelope, VS, register/RAM/tape/scan/state/continuity/router/Shout proofs and joint PCS opening internally. The new benchmark already times all those public decoders separately. Subtracting that measurement from the encoded API timer would not measure a decoded call.

A suitable root-owned seam is a private-field decoded proof type, a public parser returning it, and a public verifier borrowing it. The parser must preserve current canonical framing and all active subproof decoders. The verifier must retain current key, output geometry, requested/retired cycle checks, transcript messages, claim assembly, and every existing cryptographic check. The existing byte API should call the same parser and verifier so the CLI remains the comparison control. No new security parameter or alternative protocol is needed.

The benchmark can then load files once, time VK/public/proof parsing, retain decoded allocations, and invoke the decoded verifier once for warmup plus three trials without cloning, reparsing, input loading or proof construction inside that timer. The whole-process table stays separate. CPU uses the process CPU clock, and RSS remains a lifetime process high-water mark. Old encoded API measurements remain labelled with their original boundary.

Acceptance for the seam: the existing CLI gate and the decoded call both accept the matched current v5 proof and reject changed proof, output, key, requested cycles and the retained v4 proof. Parsing success alone is not acceptance. The helper's known-good and degraded receipt checks must still pass. Source and all native binary hashes must be refreshed if production source changes, and any e20 reuse must match that new identity.
