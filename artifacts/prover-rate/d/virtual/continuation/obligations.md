---
kind: evidence
---
# Exact virtual-store reduction: checked scope and open obligations

The new computing argument consumes the verifier's exact RamWv VirtualSpartan claim, including its complete F256 point and value. It emits seven direct claims; authenticating all seven is mandatory. The native lower scenario additionally authenticates the two existing state-prefix outputs. It erases all three covered virtual VALUE tables before commitment. The allocated zero slots remain. Production C3 still commits every virtual segment; the integration artifact registers the new route but does not activate a partial protocol as a full repair.

## Identity, algebra and order

Source: `crates/mspartan/src/store_consumer.rs` (`StoreRouter::{new,bind,prove,verify,check_layout}`), `consumer.rs` (`ConsumerPlan::{new,resolve}`), and proposed `root-c3-registry.rs` (`virtual_store_spec`, `virtual_store_residuals`). Public routing agrees with the existing definition in `crates/mprove/src/memwire_stages256.rs:1217` (`rc_val`, `rc_mle`) and byte-overwrite execution in `crates/mvm/src/micro.rs:328`. The paper's supplied text at lines506-525 describes an exact output claim reduced to direct store-copy sources and direct address bits.

Let X(u,j) concatenate old-word and source-word bits; E(j) is Flags.store_en. Width bits W0,W1 and offset bits L0,L1,L2 are direct LowBits columns. For Boolean cycles, RamWv = E*(old + increment), with increment XORing the old and selected source bits in the written byte lanes. Thus disabled cycles return zero even when the direct copies contain arbitrary bits. The public sparse tensor R, compressed using the exact input bit-point r_o, routes both old and source inside the selected byte window. A second public tensor selects h=offset=0 and the old half of X. The sumcheck sums eq(r_j,j)*E*X times the old tensor plus R times the five bit selectors (1+h_i+W_i(j)), (1+a_i+L_i(j)). This identity is evaluated at the exact input scalar; no virtual Y table enters the prover.

Verifier-owned order: h[0..2], source-u[2..9], offset[9..12], cycle[12..12+n]. Before the first draw, bind dimensions, output/source PolyIds, every target subcube suffix/local column, exact VS point and scalar in `virtual-store-exact-input-v1`, domain ROUTER. Each complete monomial round is absorbed by the shared sumcheck framing before its full-F256 draw. After the terminal check, absorb all seven F256 terminal values in `virtual-store-direct-terminals-v1`; subsequent challenges depend on them. The prover captures actual draws and reconstructs selector leaves. The proof supplies no point or routing identity. LowBits' 4+1 subcubes and Flags'32+16 subcubes are derived from marith layout; ambiguous identities and non-Direct dependencies reject. Prefix plans now likewise require their IncState dependency to be Direct. Receipts seal exact spec, input identity and every output. The legacy single-output accessor refuses multi-output receipts.

Every point, coefficient and terminal remains F256, including high halves. The 12 block rounds have degree2; n cycle rounds degree8. Conditional interactive sumcheck error is at most (24+8n)/2^256, excluding authentication, other arguments and Fiat-Shamir. Each state-prefix argument contributes 2(n+w)/2^256, also conditional. At n=9,w=6 the three reductions total156/2^256 before all excluded errors. This arithmetic establishes no full-system security bits.

Payload: 32*(36+9n+7) = 1376+288n bytes for store, including seven terminals, no length words. At n=9 this is3968B; both state payloads add2944B. The diagnostic bundle adds three4B lengths, totaling6924B. At n=5 store is2816B. Erasing three64-bit segments removes192*T witness VALUE bits (98,304bits at T512), but zero slots retain the original PCS geometry: measured serialized commitment/proof savings are NOT established. Production C3 wire change is0B because activation is deferred. Original wide C3 proof835768B and VK155B remain diagnostic baseline quantities, not an optimized-proof comparison.

## Complete segment obligations

| Segment / code | Consumer status | Remaining authentication or integration |
|---|---|---|
| Pc /0 | Pending | Exact-input Shout/PC identity or checked state projection, exact-one OHF, preprocessed ROM binding |
| Fetch /1 | Pending | Exact VS point/value lookup reduction, authenticated OHF and ROM; registry labels do not prove it |
| Rs1v /2, Rs2v /3, Rdv /4 | Pending | Exact-input register Twist and all one-hot/increment/initial-image leaves |
| RamR /5 | Pending | Exact-input RAM Twist; writes and trusted RAM0 authentication |
| RamWa /6 | Pending | Address-bit claim bound to authenticated constrained one-hot components |
| RamWv /7 | Checked lower reduction | Seven direct leaves; root must activate exact consumer plus PCS policy and account for all existing stage claims |
| ShiftOut /8 | Pending | Exact-output RouterShift with recursive Rs1v/Fetch authentication and all RV64I/W routings |
| StateIn /9, StateOut /10 | Checked prefix reduction | Direct IncState opening, trusted initial state, root activation, remaining state semantics/composition |
| Alu /11, Flags /12, StoreCopy /13, LowBits /14, Tape /15, IncState /16 | Direct | Their exact PCS claims remain mandatory; existing relation/tape/memory premises remain open as previously declared |

Full verifier-owned registry still returns MissingConsumer(0); there is no PCS fallback for pending virtual routes. The partial test deliberately keeps other virtual segments Direct only to isolate the three checked reductions. It does not claim the required virtual-spartan regime is met. IncState remains directly committed; this work does not replace it with unauthenticated recursive labels.

## Native evidence and limits

Production consumer source `9903f702ef1fd3a6e082c514410eea46785c9e7f`; program-free native driver `5a0185693fc2f8eb1a84f7089f8780fc4b5c6d5a`. Both are based on root40cb0bb and include terminal442edfa/C3domainv4. No mmem, field, evalarg, terminal, parameters or C3 production file changed.

- Locked offline release build, selfcheck14/14 and fresh current-binding PASS on production source; all47 mspartan tests PASS (including8 consumer properties/scenarios).
- Exact immutable CLI controls on hot-cell: requested8192, retired27, padded32. Honest accepts; four proof-byte changes, two public changes, cross-key and two request changes reject. Exact native store replay2816B; lower PCS erases350 one-bits across the three virtual segments and authenticates all9 leaves.
- Same controls on delivered w-store-parity guest: requested8192, retired331, padded512. Its source includes SB at every offset, SH at every even offset, SW/SD lanes, initialized-image tails and load readback. Exact native store replay3968B; lower PCS erases12686 one-bits; changing each of9 residual scalars rejects.
- Fresh program-free lower branch opens only key, seed, original public header, VS proof, three consumer payloads and PCS proof. No ELF, execution trace or witness is read. Honest replay prints PROGRAM_FREE_LOWER_VERIFY_PASS. This is a diagnostic executable, not a hardened public codec or a full zkVM verifier: its wrapper uses assertions and the lower scenario omits other C3 argument stages.

The current exact-source2^20 profile remains UNKNOWN. The source target remains7.2Mcycles/s with every required soundness premise. No speedup, proof-size gain, release, promotion, independent reviewer ruling or gap closure is claimed. S149/rho1/8 is conditional, full established bits0; rc3opt3,1.92x,1000x remain historical pending bound-workload validation; c309bb08b9af remains open. Root separately integrates and measures. Every other inherited required gap remains open.
