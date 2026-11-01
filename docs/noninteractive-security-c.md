---
kind: evidence
review_pdf_sources: [{"url":"https://zihanhu.cn/assets/pdf/pq-bcs.pdf","page":88,"sha256":"1be128e0e36877a25bab90093b73b5c72b6ca14d1c10d748f1e97cf354aca120"}]
---
# Noninteractive security: the compiler premise

The whole-system bound remains open. The current source retains zero established security bits and a target of 120. The next mathematical obligation is a witness-recovery predicate for every prefix of the actual composed protocol, including its folded PCS oracles and terminal consumers.

The [source-bound interface inventory](../artifacts/root-c/ni/interface-contract.json.md) records the current files and obligations. It covers the implementation inherited at `35bdc49`, including the full-field tape repair at `52c1519`. This audit changes no production protocol, parameter or proof encoding.

## The source regime stays fixed

Magnetar Section 6.1 describes a per-round error at most `2^-120`. Its Theorem 1 composes the interactive reduction errors and PCS knowledge error, then invokes Fiat–Shamir in the random oracle model. Section 3.4 defines knowledge soundness using expected polynomial-time adversaries and extractors, with a negligible loss. [Magnetar, pages 15, 34 and 35](https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf#page=34).

Keep three quantities distinct when making a claim: the paper's per-round statistical budget, the composed interactive knowledge error, and a concrete noninteractive advantage under an explicit resource budget. The commission supplies no numeric adversary-query budget. Such sensitivity scenarios may inform parameters; they do not replace its acceptance criterion. The unresolved source bindings and extraction premises still prevent a complete implementation certificate.

## A retrieved primary compiler source

The authors' [presentation for Chiesa–Di–Hu–Zheng](https://zihanhu.cn/assets/pdf/pq-bcs.pdf#page=88), PDF page 88 (printed slide 11), gives a route through relaxed round-by-round knowledge soundness. With `Q` adversary queries, `k` rounds and digest width `lambda`, it displays the asymptotic form

```text
O((Q+k)^2 * kappa_relaxed_RBR + Q^3 * 2^(-lambda)).
```

Root downloaded the linked presentation, checked its SHA-256 and inspected a rendered page. [Retrieval receipt](../artifacts/root-c/ni/retrieval.jsonl.md). The full article remains unretrieved: the cited ePrint/Core downloads refuse access, and the inspected EPFL public record exposes only a LICENSE bundle. The slides expose no finite constants. They support the premise and asymptotic route above; source-compatible extraction, finite constants and concrete resource accounting remain to establish.

## What the current implementation must supply

| Obligation | Current evidence and remaining work |
|---|---|
| Recovered committed values | The conditional native decoder recovers a complete classical row oracle within the unique-decoding radius, for either implemented basis and the extension-field component split. Prove that the actual PCS folds supply these oracle premises. |
| Prefix knowledge predicate | Construct a relation at every prefix, with the sent message, challenge support, degree bound and witness-reconstruction map. Include genuine virtual consumers and the single total evaluation argument. |
| Fiat–Shamir interface | Map the framed SHA-256 absorption chain, challenge counter and rejection sampling to the compiler's oracle game. Current challenge draws leave the absorption state unchanged. |
| Merkle extraction | Establish the vector-commitment extraction premises for the actual leaf/node framing, preprocessing and instance regime. |

Root reran the six existing native recovery scenarios on Rust 1.90.0; all pass, including the shared-row-distance rejection control. [Receipt](../artifacts/root-c/ni/extractor-receipt.json.md), [output](../artifacts/root-c/ni/extractor-test-retry.log.md). These settle the tested conditional recovery behavior. The full PCS and noninteractive premises remain open.

```sh
env -u RUSTC_WRAPPER cargo test --release --offline --locked -p mpcs --test noninteractive_extractor_b
```

The first attempt stopped before executing Rust because the inherited `sccache` wrapper was unavailable. Its [failure log](../artifacts/root-c/ni/extractor-test.log.md) is retained separately. The retry changes only that environment setting.
