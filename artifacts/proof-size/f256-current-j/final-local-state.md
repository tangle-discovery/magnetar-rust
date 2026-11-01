# F256 continuation — checked strict-budget source

Root can review the rebased F256 repair and isolated C3 activation. Target 120 and manifest security_bits=0 remain unchanged. Whole-system acceptance is UNESTABLISHED.

Actual Runtime actor magnetar-rust-sandbox-20261031j:s1:s4; sandbox sandbox-99ed376214a6; hostname b1f9e4812ce6. Branch runs/magnetar-rust-sandbox-20261031j/sandbox-99ed376214a6, published only through its configured refs/disco ref. Prior worker s1:s1 / sandbox-644c615112b3 recovered from retained Knowledge state and pushed source/evidence. Initial check-in recorded 23:51 UTC on October 31, within fifteen minutes. Current handoff completed November 1.

| Prior | Rebased | Scope |
|---|---|---|
| c520cbb | 99234bf | Coupled register/RAM/scan |
| 0c2ad8e | 67edaea | Final-state and shift/store |
| 49e9505 | 62d53a9 | Isolated C3 activation for root |
| ac105ac | 42e5afc | Geometry guards |
| 02cbbd6 | 02eb8e9 | Store degree8 / nine coefficients |
| new | 25f49c1 | Independent full-field transcript replay and store boundary |
| new | 61b1987 | Complete degree/support ledger, exact native artifacts and receipts |

All changed lines of the five rebased commits match their originals. Four stable patch IDs match; C3's patch-ID difference comes from the root's requested-cycles-v2 context. The activation's added/removed lines are identical. All working steps were committed and pushed. Root alone integrates C3 and owns releases. Variant code pages reside only under artifacts/proof-size/f256-current-j/.

[Readable recommendation](../../artifacts/proof-size/f256-current-j/summary.md), [structured engineering handoff](../../artifacts/proof-size/f256-current-j/handoff.md), [degree/support ledger](../../artifacts/proof-size/f256-current-j/degree-support-ledger.json.md), [native measurement](../../artifacts/proof-size/f256-current-j/measurement.json.md), [execution/source receipt](../../artifacts/proof-size/f256-current-j/execution-receipt.json.md).

## Executed current-source controls

- Offline locked release build PASS.
- mprove library 73 pass; path tests 4+3 pass. New transcript replay passes all three geometries; updated router three tests pass. Total distinct mprove tests: 81.
- Shared field/hash/poly/sumcheck 115 pass, one pre-existing ignored test.
- Native selfcheck 14 pass, zero fail, zero skip.
- Strict requested-budget truth-table PASS, including changed serialized request plus verifier flag.
- 319 representative native high-half mutations reject: registers122, RAM114, scan62, state2, shift8, store11.
- Version2 roundtrips/malformed controls pass. Store degree8 accepts nine coefficients; ten rejects in decoder and verifier.
- Independent transcript replay matches every repaired Twist draw and the next-stage challenge; changed terminal high half changes that challenge.
- Ledger validates 52 sum-check instances and 35 challenge-source sites including wrappers; over-degree store canary rejects.

Production source 02eb8e9 = root464ca04 plus five. Native binaries were built from those unchanged production files. Test-only commit25f49c1 adds controls. Separately owned Shout45a8a1b/416b854 and lead detached9a12003 checks are excluded. No duplicate lead2^20 prove launched.

Exact fixed source/input/format pair: before462820B at464ca04, after462844B at02eb8e9; +24B, four bytes in each repaired section, all other section lengths unchanged. Guest fibonacci, seed00..1f, request4096, actualT128/retired108, same public output. These are short diagnostic codec measurements. Paper-scale bytes/speed/RSS remain UNKNOWN here. Prior f816fb8 preserves the older462812/462836 pair; current strict budget adds eight bytes per proof.

## Algebra and remaining assumptions

Verifier degree sums: registers180+69n, RAM702+64n, scan14+28n, final-state n, shift42+4n, store24+8n; six-path sum962+174n. At native n7 this is2180. Conditional interactive sum-check contribution only: (962+174n)/2^256 after sound terminal discharge. Bitbind's honest address driver is degree2, while verifier permits d+1; the larger cap is charged.

Ordinary draws use the full shared SHA-256/F256 sampler. Delta r rejects roots of1+r+r², so coordinate support is at least Q-2; r-prime and C are correlated derived values. Equality weights are full-field derived polynomials. Public bits/packing/interpolation constants are embedded fixed coefficients. Detailed detection terms and required source-binding premises are recorded without inventing a whole-system bound.

Confirmed remaining dependency: unchanged tape fresh_point and D4 are F128 even though compact SC rounds are F256. Root already declares this gap. Separate Shout field/exact-one work remains outside this branch. Adjacent-state continuity remains full F256 with its separate conditional (3n+ceil(log2(width)))/Q term. Entry/exit, shared Boolean/exact-one tables, early commitment and every virtual consumer, initial memory/ROM, batching/ring-switching/PCS, transcript-counter range and exact noninteractive theorem losses remain required. Shared field/hash/transcript/PCS implementations were never forked.

## Publication and recovery

Fifteen source/report/ledger variant pages were acknowledged written. All fourteen evidence pages are confirmed written by delivered receipt knowledge_record#1; none were retried. The portable archive in Git holds all85 immutable evidence files from61b1987, including complete before/after bytes and budget proof artifacts. Its Knowledge body publication timed out; metadata is published and exact-byte verification is preserved.

Rust1.90.0 was recovered using the prior worker's user-local installation method; no privilege escalation. Canonical mounted skills/inputs were read and their digests retained. Reader prose measured; fresh-reader stuck counts improved12/11/12 to6/6/4. Render audit UNKNOWN because Chromium absent; no formal reader or security acceptance asserted.

## Final delivery state

Latest pushed head1f55048 adds independent raw accounting of the lead's already completed2^20 proof:905316B, T1048576, retired732652, 52 repaired sum-check instances, charged degree sum4442. Its SHA25679c2bb96fe57eaad3ff5596f9f8dcdbe64c21f9e35af2771415d1fd7d88d3048 matches fetched evidence3d52ff3. Source9a12003 is a detached object absent from the fetched ref here, so source attribution remains through the lead receipt. No duplicate prove/native verify was run. This independent account's Knowledge page is acknowledged written.

Archive/final-state Knowledge batch failed after300s. Exactly one report_blocked recovery failed with HTTP502. No further retries. Initial Knowledge state remains confirmed, native measurement page is readable, evidence batch receipt knowledge_record#1 is now confirmed written. All exact files including the portable archive remain committed in Git. This local state is preserved for resumption; final Knowledge publication remains incomplete.

## Delivered continuation events

The lead steer and successful fourteen-page evidence receipt were delivered on continuation. They confirm the already-preserved lead2^20 account and establish the evidence pages as published. Latest source/evidence branch was b46ce83 before this receipt-update commit. This update changes documentation only; production sources and all executed controls are unchanged. Root retains integration and whole-system acceptance.
