---
kind: evidence
---
# Memory address regime: required repair

The commission's guest ABI admits byte-addressed data memory below 2^32, with initial segment contents/BSS and zero elsewhere. The micro interpreter stores mutable bytes under full u32 keys. The active RAM argument instead takes a 27-bit word address, which retains only 30 byte-address bits. The trace auxiliary extraction applies the same 30-bit projection, and the store-address relation checks only sum/address bits3 through29. These source predicates do not establish the ABI's full address semantics. This is a source-audit finding, not an accepted dishonest-proof demonstration.

Bound evidence on442edfa: crates/mprove/src/memwire256.rs RAM_A and ram_word_addr/ram_load_word_addr; crates/marith/src/trace.rs auxiliary extraction near845; crates/marith/src/s2.rs store.wa near275; crates/mvm/src/micro.rs Mem<u32,u8> near118; commission Guest execution ABI line78. Preprocessing also caps nonzero initial words at2^25 words, so a sparse high-address initializer allowed by the ABI needs a faithful compact representation rather than an unsupported address rejection.

Reorder before engine choices or tuning. Hypothesis: full32bit address linking and a suitable padded word-domain/chunk geometry can restore semantics without breaking shared primitive interfaces; a sparse initializer reduction may be required for high segments. Kill criterion: any dropped high bit, host-only guard, rejected ABI-valid address, unsupported initialized image, unauthenticated residual claim, weakened soundness parameter or regression in honest/rejection/reference behavior stops promotion. Compute actual word/address widths, component dimensions, field-support/degree losses and query union before adopting the engine. Preserve the exact32bit ABI and 4096 instruction ceiling. Root owns integration; a separate engineer proposes changes on an isolated restricted ref.

The current521.621s profile remains valid as a diagnostic of its exact low-address workload and source. It establishes no complete ISA certificate or paper-level performance result. Full-system security remains0,target120; all earlier construction/extraction/compiler gaps remain open.
