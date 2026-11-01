# Mounted sources (CC BY 4.0, attribution to their authors)

- magnetar-2026-2423.txt: pdftotext -layout extraction of ePrint 2026/2423 (Setty,
  Magnetar). Canonical: https://eprint.iacr.org/2026/2423.pdf
- ligerito-2025-1187.txt: extracted text of ePrint 2025/1187 (Novakovic & Angeris,
  Ligerito); glyph mangling from custom PDF encodings - structure readable,
  cross-check against Ligerito.jl.
- binius-pcs-2024-504.txt: extracted text of ePrint 2024/504 (Diamond & Posen,
  Polylogarithmic Proofs for Multilinears over Binary Towers) - clean text.
- Ligerito.jl/: reference implementation (research code, by its authors) from
  https://github.com/bcc-research/Ligerito.jl - use to disambiguate the paper text;
  our Rust implementation is written from the papers, not ported line-by-line.

- ligerito-author-2025-05.txt: readable pypdf extraction of the 26-page May2025 author-hosted PDF, https://angeris.github.io/papers/ligerito.pdf, downloaded2026-11-01, SHA256829f17f2d00a5201494ce77a88e93e4cf883b467960e749c66b3c3cdeb0d8257. This is a separately dated primary version, not silently treated as the June2025 ePrint. The historical ligerito-2025-1187.txt contains50,083NULbytes and cannot be used as readable theorem evidence. The authorPDF equations4/17 print a minus sign in their row-query base; its page17 schedule instead uses(1+rho)/2. Retain that discrepancy; the contract uses the latter and our conditional near-oracle distance lemma derives it independently.
