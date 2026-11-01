# Repaired BinaryShout: current-source audit

Keep target120 and manifest security_bits=0. The at-most-one derivation is valid for a fixed Boolean address table. The implemented lookup's nonzero constant supplies nonemptiness. These conclusions require the terminal claims to be evaluations of the same early committed witness. Full-system virtual discharge and noninteractive knowledge soundness remain open.

## Source and identity

Controlling source: mounted Magnetar text, revision2026-10-15, §4.4, printed pp21–25; SHA25696825dd7fd017cdd318bc16cf2d162020ab4cee288f03e9ed7a859c1b369be07. Its [public ePrint PDF](https://eprint.iacr.org/2026/2423.pdf#page=22) was unavailable to the web tool. The older [Microsoft PDF](https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf#page=22) is a different printed version; its bytes were not substituted. The original [Twist/Shout author PDF](https://people.cs.georgetown.edu/jthaler/TwistShout.pdf#page=39), 96 pages, supplies the earlier one-hot framework. Magnetar's characteristic-two refinement is the controlling statement. No novelty claim is made.

Requested retained worker s1:s2 / sandbox-6dcfd5d4f385. Actual worker from Knowledge receipt: magnetar-rust-sandbox-20261031j:s1:s5; actual mounted branch/box sandbox-3c57169dd8d3. Branch: runs/magnetar-rust-sandbox-20261031j/sandbox-3c57169dd8d3; push destination refs/disco/magnetar-rust-sandbox-20261031j/sandbox-3c57169dd8d3. Direct requested-box access returned403. One report_blocked attempt was rejected as unknown-tool because native exec_command is outside Runtime's probe registry. Original profile.name is UNKNOWN here; no profile was renamed or authored. This is retained-source continuation, with the materialization mismatch disclosed.

Read retained state shout-j and commits45a8a1b,416b854,dbc9507,e2f124e. Replayed only coherent extraction+repair onto464ca04. Mapping45a8a1b→88c411a,416b854→c30a09a. New focused regression b8ea0a0 calibrates the established empty-row defect: alpha0=0 permits it, alpha0=1 rejects. No field/hash/transcript/PCS implementation changed. c3.rs/pcs.rs remain byte-identical to464ca04. Historical logs carried by the replay retain their original provenance; new evidence lives here.

## Formal at-most-one identity

Let A:{0,1}^a→{0,1} be one fixed Boolean row, f_m(r)=eq(r,m), and F_A(r)=Σ_m A_m f_m(r). In characteristic two define

D_A(r)=F_A(r)^3+Σ_m A_m f_m(r)^3.

For weight0 or1 the two terms cancel identically. Conversely, choose two selected addresses with minimum positive Hamming distance h. Restrict the coordinates where they agree to those common Boolean values. Every other selected address outside this face has zero basis polynomial on the face. A third selected vertex on the face would have distance strictly between0 and h to an endpoint, contradicting minimality. Thus only the two endpoints remain. Their restricted basis polynomials f,g are nonzero and distinct, and

D_A|face=(f+g)^3+f^3+g^3=fg(f+g)≠0

in the polynomial ring over a field, an integral domain. Hence D_A≡0 iff wt(A)≤1. This proves the universal polynomial statement; enumeration of278 finite cases is only a diagnostic. Polynomial nonzeroness alone is not rejection with certainty at a sampled point. Small-field evaluations can all vanish; the actual field and degree bound matter.

For c_h=1+r_h+r_h²≠0, r'_h=r_h³/c_h and C=Π_h c_h, the Boolean basis identity eq(r,m)^3=C eq(r',m) gives

D_A(r)=F_A(r)^3+C F_A(r').

Boolean coefficients are essential to the Frobenius relation used by this compression. The implementation samples each r_h from full shared F256 and rejects c_h=0. For q=2^256 there are exactly two excluded roots, because GF(4) is a subfield. r' and C are correlated deterministic transforms, not independent draws. No inverse at zero is allowed. The proof uses d=1; general d needs equal widths d|a, one collision identity per component, and a correct full-address virtualization consumer.

## Exact-one and the constant term

Over characteristic two, Σ_m A_m=1 proves odd cardinality only. It accepts weights3,5,... . Collision plus row mass1 is necessary and sufficient for exactly one bit in each row. Empty and even rows fail mass; odd multihot rows can pass mass and must fail collision, subject to random-test error. Metadata injectivity is unnecessary.

For fixed Boolean tables define row errors E0(u)=1+Σ_m A(u,m), Ei(u)=PC_i(u)+Σ_m m_i A(u,m), and Eb(u)=Fetch_b(u)+Σ_m A(u,m)ROM_b(m). The implemented affine test is the multilinear cycle extension of

alpha0 E0 + Σ_i alpha_i Ei + Σ_b gamma_b Eb.

alpha0 is sampled nonzero; address and value coefficients are independent full F256 draws. If only E0 is nonzero, alpha0 cannot erase it. If another error polynomial is nonzero, one independent uniform coefficient makes accidental cancellation probability at most1/q. After at-most-one, any empty row gives E0=1. With zero PC/fetch/ROM and alpha0=0 the empty table passes the lookup and the collision check, so dropping the constant destroys nonemptiness. The new focused regression calibrates precisely this failure and rejection.

The five lookup summands expand the affine test over cycle/address/metadata-bit variables. Delta-at-zero factors make unused Boolean dimensions sum to1, avoiding characteristic-two cancellation. Padded PC lanes have zero alpha weights and carry no extra semantic claim; all padded fetch lanes get gamma weights and are compared with the padded ROM. This matches the stated meaningful address bits and padded value table, conditional on their layout.

## Common-commitment and production transcript obligations

The following are code observations on c30a09a, not a theorem about the PCS:

| Producer or value | Consumer and source path | Remaining premise |
|---|---|---|
| OHF Boolean bits | c3::prepare_pcs includes AUX_OHF before bind_c3_statement; collision emits three copies at (cycle,r) and one at (cycle,r') | Packed bit commitment is extractable/binding for one Boolean table |
| PC / fetch | lookup Base terminals use column-before-cycle order; Layout pins Pc/Fetch to whole segment subcubes; stage_claim_to_component resolves code+length | Same segment witness as Spartan and correct semantic columns |
| Lookup OHF | two Base terminals in lookup and four in collision enter the same stage_claims list | Batch retains all occurrences and binds inconsistent values |
| ROM | code999 claims leave Shout for open_bit_table_claims / verify_bit_table_claims against vk.cm_rom | Preprocessor commits the intended public padded table, with valid PCS extraction |
| Public factors | ShoutSpec::verify recomputes every Eq/Delta/Small/Linear/Const terminal at full F256 | Shared field/MLE correctness; Derived labels here represent checked public factors only |

Production order: deterministic witness/auxiliary tables → prepare_pcs cm_G → bind_c3_statement(vk, actual parameters/layout, input/output, requested budget, header, cm_G) → VS and memory arguments → collision challenge r,r',C and cycle rho → framed collision sumcheck rounds → nonzero alpha0/address/value coefficients/second cycle rho → framed lookup rounds → PCS claim absorption and batch → ring switch/evaluation argument → ROM opening.

All sumcheck coefficient messages are absorbed with shape, round index and full canonical32-byte elements before their round challenges. All retained Base claims are sorted without deduplication; component index, point coordinates and value are absorbed before G batching. ROM point/value claims and vk root are absorbed before ROM batching. Challenges retain both F256 limbs.

Caveat: collision terminal values are NOT separately absorbed before the following lookup coefficients are drawn. Lookup terminal values enter the later G/ROM claim absorptions. Under a fixed extracted common witness these terminal values are determined by that witness and the round points; the conditional interactive argument can use that premise. A generic Fiat-Shamir theorem requiring every prior prover message in every subsequent challenge has not been shown to apply to this ordering. No passing complete-proof counterexample is claimed from this observation. Root must either justify the exact compiled-oracle transcript in its theorem or add/review terminal framing before claiming the generic premise. Do not mark this item satisfied merely because later PCS absorbs the claims.

The retained split-witness regression intentionally passes both structural sumchecks with different collision/lookup OHF tables; independent evaluation against one table rejects. Prover-side malformed-support checks (duplicate, unsorted, out-of-range entries) are input guards, not an adversarial verifier theorem. A malicious prover need not call build_ohf_support or obey those guards. Native PCS binding and Boolean extraction remain load-bearing.

## Conditional degree/round/field ledger

Let n=log2T, a=log2ROM rows and w=log2 padded metadata-bit lanes. Condition on one fixed Boolean committed witness, correct semantic consumers, successful common terminal discharge, independent public-coin draws, and correct shared F256 arithmetic; let q=2^256.

| Event | Degree / rounds | Conservative error |
|---|---|---|
| A bad row vanishes under collision r | individual degree≤3; total≤3a; each r_h sampled from q-2 values | 3a/(q-2) |
| Nonzero row residual vanishes at cycle rho | multilinear in n coordinates | n/q |
| Collision sumcheck | n rounds, degree4 each | 4n/q |
| Affine error polynomials cancel | one independent uniform coefficient, or impossible if only mass error | 1/q |
| Nonzero lookup residual vanishes at its cycle rho | multilinear in n coordinates | n/q |
| Lookup sumcheck | n+a+w rounds, degree2 each | 2(n+a+w)/q |

Union: epsilon_Shout≤3a/(q-2)+(8n+2a+2w+1)/q. It is deliberately conservative and counts overlapping bad events safely. For n7,a6,w8:18/(q-2)+85/q, roughly103/q. The exact source schedule is checked from wire data in native-controls.py. Sampling retries consume transcript counters; a finite oracle/adversary-query analysis must account for their distribution and any counter limit. This public-coin bound is not the noninteractive bound.

Excluded from this local ledger: common-commitment extraction/binding, all PCS proximity/Merkle terms, G and ROM batching/ring switching, other reductions (including active F128 paths on this isolated base), semantic witness correspondence, virtual consumers, and ROM/QROM transformation losses and adversary resources. A small algebraic term does not certify any whole-system bit level.

The unbound virtual-consumer assumptions are explicit: source PC address bits must equal the machine micro-PC; every fetched metadata column, selector and Q factor used by SIMD constraints must be authenticated by this lookup; claimed source virtual polynomials must be reduced to these same address components; any future removal of committed PC/fetch segments must replace them with sound evaluation consumers; halted/padded row semantics and public ROM preprocessing must agree. Present code commits these segments and checks fresh priors, which is not the source's no-commitment virtual-segment construction. Root owns that outstanding change and its composed theorem.

## Encoding is a diagnostic

ScProof uses8+4R+32(C+F) bytes: R rounds, C coefficient elements, F final-factor elements. Collision: R=n, C=5n, F=7. Lookup: R=n+a+w, C=3(n+a+w), F=21. Including count and inner length framing gives924+264n+100a+100w. This requires the exact two-check schedule and32-byte codec; c in the lead's formula must mean log2 padded metadata lanes, not the paper's number of value columns. The formula makes no soundness statement and carries no PCS/opening cost.

Historical range-input T128 byte comparison9796→4172 is preserved. Strict-budget framing adds8 outside Shout; the six other field-version tags add24 on the combined branch. Native before/after, byte checks, exact input/source/binary digests and all costs belong to their respective receipts. No larger proof was duplicated. Lead source9a12003 was not locally available and an exact-hash fetch returned not-our-ref; its combined457220 and2^20 observations remain lead evidence, not newly executed here.

## Method and remaining decision

Field: zero-knowledge proof engineering. Expert moves: prove both polynomial directions without metadata injectivity, separate structural acceptance from commitment discharge, and freeze source/input/format before byte comparison. Raw material: mounted §4.4 and exact production Rust paths, prior falsifier and clean-ref receipts. Methods: minimum-distance-face restriction, Schwartz-Zippel on the actual sampling domains, shared-F256 native regression, wire decoding and native honest/modified checks. Outside check: honest accepts, every named invalid/control rejects, all exact lengths reconcile; full-system acceptance remains the root's withheld independent gate.

```text
Rebase only the coherent Shout extraction and repair onto464ca04. Re-derive at-most-one for arbitrary Boolean supports, identify the nonzero-constant and common-commitment premises in the actual transcript, and price degree/round losses over shared F256. Execute native honest/modified controls and focused regressions with exact source/input/format provenance. Keep target120 and manifest0 until the whole-system theorem closes every consumer and noninteractive loss.
```

Canonical research-director, be-ambitious, profile-authoring and reader-quality skills plus full mounted inputs were read. No descendants implement or monitor protocol work. The first-screen handoff is the reader artifact; technical details stay here. skill-run-log is unavailable. Root alone integrates C3 and publishes releases; source variants are pages only under this team's artifact prefix.

## Executed checks and exact comparison

Offline locked release builds pass on both source refs. All77 mprove library tests pass on b8ea0a0; selfcheck14/14 with zero skips passes on c30a09a (identical production code). Each source passes17 native commands: preprocessing, proving and honest verification plus14 modified-proof/public-output rejections. Six extra controls accept the honest proof and reject a wrong budget flag, an edited budget with matching flag, Shout high-limb flip, all Shout high-limb projection, and a budget below108 retired instructions.

| Frozen measurement | Strict baseline464ca04 | Repairedc30a09a |
|---|---:|---:|
| Total bytes | [462820](strict-baseline-native/receipt.json.md) | [457196](isolated-native/receipt.json.md) |
| Shout bytes | [9796](comparison.json.md) | [4172](comparison.json.md) |
| Padded rows / retired | [128 /108](comparison.json.md) | [128 /108](comparison.json.md) |
| Requested cycles | [4096](comparison.json.md) | [4096](comparison.json.md) |

Every other section length agrees; total and Shout delta are both-5624. Receipts retain exact source/input/ELF/binary/proof digests, commands, CPU/wall/RSS, key and public output. Both source trees were clean at measurement. The separate-directory verifier is not an OS-enforced program-read jail. No true2^20 proof was run here.

From repo, use Rust1.90.0 and run cargo build --release --offline --locked; cargo test --release --offline --locked -p mprove --lib; bash scripts/selfcheck.sh. All commands used env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER PATH=/opt/cache/cargo/bin:$PATH. To check the retained native bytes, run python3 artifacts/proof-size/shout-current-j/native-controls.py --repo . --evidence artifacts/proof-size/shout-current-j. Each rerun creates a new controls directory and preserves prior bytes. Expected: SHOUT_STRICT_REBASE_CHECKED before=462820/9796 after=457196/4172 delta=-5624 controls=6.

The [native runner](measure-native-review.py.md) regenerates each source's proof and modified examples; the [independent controls](native-controls.py.md) decode the schedule and test strict binding. [Tests](tests.log.md), [selfcheck](selfcheck.log.md), [comparison](comparison.json.md), [controls](controls.log.md), and [receipt](isolated-native/receipt.json.md) retain the executed evidence. Raw honest before/after proof, seed, key and public bytes are preserved.
