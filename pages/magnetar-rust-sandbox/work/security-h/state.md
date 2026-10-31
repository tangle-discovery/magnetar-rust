---
kind: process
---
Outcome: noninteractive-soundness-loss remains OPEN. First theorem decision, 2026-10-31.

Source implementation is commit `1333707` (the inherited HEAD). No shared protocol code or root ledger has changed in this branch.

Magnetar §3.4 and Theorem 1 compose public-coin reductions with asymptotic negligible errors. Section 6.1 prices each round at 120 bits. These statements alone supply neither a concrete adversary-query bound nor a quantum extraction theorem for this implementation.

The historical additive QROM exemption for PCS sampling is unsupported. The candidate general replacement is Don–Fehr–Majenz, ePrint 2020/282, multi-round measure-and-reprogram. The tighter candidate is Chiesa–Manohar–Spooner, ePrint 2019/834, BCS with round-by-round soundness. Their exact statements and protocol correspondence are being checked; neither is yet applied as a certificate.

Next decisive artifact: `theorem.md` plus an exact rational evaluator with explicit premise status. Current SHA-256 transcript chains absorbed messages into a 256-bit state; it never feeds challenges into that state and advances a wrapping u32 counter. A full-prefix theorem cannot be silently substituted for this construction.

Fixed outside gate: withheld check exit 0 and SOLVED, all 36 required claims settled. This worker supplies evidence for root and independent review; it cannot claim that gate has passed.
