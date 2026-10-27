# Guest ABI required by the commission

Transcribed without changing the commission; current cycle-budget deviation is disclosed in gaps.json.

  **Guest execution ABI.** Guests are little-endian ELF64 `ET_EXEC`, `e_machine=243`, `e_flags=0`, with 56-byte program headers and nonoverlapping `PT_LOAD` segments below 2^32. Each segment is at most 64 MiB. `PF_X` segments form immutable instruction memory. Data memory is byte-addressed, initially the segment contents followed by zero-filled BSS; other data addresses below 2^32 initially read zero. Stores into instruction memory fault. All registers initially contain zero except `sp=0xfffff000`; execution starts at `e_entry`. Use uncompressed RV64I base instructions only, with naturally aligned loads/stores and 4-byte-aligned instruction fetches. No M/A/F/D/C extensions, privileged instructions or CSR calls. `FENCE` is a no-op in this single-threaded VM; `EBREAK` faults. Every retired instruction, including an `ECALL`, costs one cycle. Exit must occur within `--cycles N`; the remaining trace rows repeat the halted state without further output. A fault or nonzero exit is invalid.

  `ECALL` reads `a7` and has exactly these effects, leaving other registers unchanged:

  | a7 | Effect |
  |---|---|
  | 1 | Set `a0` to the input length, always 32. |
  | 2 | Read up to eight bytes at input byte offset `a0`, zero-pad on the right, and return their little-endian u64 in `a0`. Offsets at or beyond 32 return zero. |
  | 3 | Append the low `a1` bytes of `a0` in little-endian order to the public output. Require `1 <= a1 <= 8`; total output is at most 1 MiB. |
  | 93 | Halt successfully only if `a0=0`. |

  **Workload input and output ABI.** Each prove receives a fresh hidden 32-byte seed. The public JSON `input` is its exact lowercase hex, and `output` is the exact lowercase hex of the bytes emitted by the guest, with no prefix. `program` is a nonempty lowercase hex identity bound by the proof and verifying key. The following expansions are mandatory, not implementer-selected. Let `(a,b,c,d)` be the seed's four little-endian u64 words. `LE64` emits eight bytes; u64 arithmetic wraps modulo 2^64 unless a row says otherwise. Lists emit concatenated encodings. All hash outputs use standard digest byte order.

  | Workload | Seed expansion and exact output bytes |
  |---|---|
  | fibonacci | Start `(x,y)=(b,c)`; repeat `(x,y)=(y,x+y)` exactly `16+(a&31)` times. Emit `LE64(x)`. |
  | hot-cell-increment | Initialize a memory cell to `b`, increment it `16+(a&31)` times. Emit `LE64(cell)`. |
  | stream-copy | Copy `[a,b,c,d]` between disjoint arrays using loads and stores. Emit the destination as four `LE64` words. |
  | pointer-chase | The four-entry next table is `[a&3,b&3,c&3,d&3]`. Start at `(d>>2)&3`, follow it `16+((d>>4)&31)` times, emit `LE64(index)`. |
  | binary-search | Sort `[a,b,c]` as unsigned words. Search for the lower-bound insertion index of `d`, emit `LE64(index)`. |
  | radix-sort-u64 | Radix-sort `[a,b,c,d]` unsigned ascending, emit four `LE64` words. |
  | lz4-decode | Decode the raw LZ4 block `88 || seed[0:8] || 08 00 c0 || seed[8:20]` where constants are hex bytes. It contains eight literals, an offset-eight overlapping match of length twelve, and twelve final literals. Emit the decoded 32 bytes. |
  | varint-decode | Encode each of `[a,b,c,d] & (2^56-1)` as canonical unsigned LEB128, then decode the four values. Emit four `LE64` words. |
  | sha256 | Emit `hashlib.sha256(seed).digest()` as 32 bytes. |
  | keccak-f1600 | Initialize 25 little-endian u64 lanes, indexed `x+5*y`, to `[a,b,c,d,0,...,0]`. Apply all 24 rounds of Keccak-f[1600] once, emit all 25 lanes as `LE64`. This is the raw permutation, without SHA3 padding. |
  | sha256-merkle-path | Start `h=SHA256(seed)`. For levels `i=0,1`, let `s=SHA256(seed || byte(i))`; replace `h` by `SHA256(s || h)` if bit `i` of `a` is one, otherwise `SHA256(h || s)`. Emit the final 32-byte `h`. |
  | erc20-transfer | See token-state definitions below. Emit `LE64(success) || LE256(from) || LE256(to)` after a checked transfer of `amount` from `from` to `to`. |
  | erc20-transfer-from | Also require `allowance >= amount` and decrement it on success. Emit `LE64(success) || LE256(from) || LE256(to) || LE256(allowance)`. |
  | erc20-mixed-block | Start four balances `[from,to,amount,allowance]`. For `i=0..7` in order, transfer `seed[i]` from account `i%4` to `(i+1)%4` with the same checked rules. Emit `LE64(status_mask)` followed by four `LE256` balances; bit `i` is one exactly for a successful transfer. |
  | evm-erc20-transfer | Execute the fixed EVM bytecode below with calldata `BE256(0) || BE256(1) || BE256(amount)` and storage slots `{0:from,1:to}`. Emit `LE64(success) || LE256(slot0) || LE256(slot1)`. A revert restores storage and emits success zero. |

  Token-state definitions: `LE256` and `BE256` encode unsigned 256-bit integers as 32 bytes in the named byte order. `from`, `to`, `amount`, `allowance` are the little-endian integers of the seed rotated left by 0, 8, 16, 24 bytes respectively. Checked transfers succeed exactly when `from >= amount` and `to+amount < 2^256`; on failure all state stays unchanged. The fixed EVM bytecode is `60403560003554818110601d5781900360003555602035540160203555005b60006000fd`. It checks sender balance, subtracts the amount, adds it to the recipient with EVM's modulo-2^256 arithmetic, and reverts on insufficient balance. The guest must interpret this bytecode with EVM stack/storage semantics.

