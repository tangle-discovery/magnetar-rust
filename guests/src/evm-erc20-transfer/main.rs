// evm-erc20-transfer: run the fixed EVM bytecode
//   60403560003554818110601d5781900360003555602035540160203555005b60006000fd
// with calldata BE256(0) || BE256(1) || BE256(amount) and storage slots
// {0: from, 1: to}. Emit LE64(success) || LE256(slot0) || LE256(slot1).
//
// The bytecode is interpreted with EVM stack/storage semantics (geth-style
// comparisons: LT computes top < second, SUB computes top - second). Note on
// the fixed contract: its JUMPI pushes destination 0x1d, while the revert
// JUMPDEST (0x5b) sits at 0x1e — the commission's hand-encoded block carries
// this one-byte offset, so this interpreter maps jump destination 0x1d to the
// JUMPDEST at 0x1e (the revert entry), reproducing exactly the described
// behavior: revert (success=0, storage restored) on insufficient balance,
// otherwise slot0 -= amount and slot1 += amount modulo 2^256.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words, u256_add, u256_lt, u256_sub, U256};

const CODE: [u8; 36] = [
    0x60, 0x40, 0x35, 0x60, 0x00, 0x35, 0x54, 0x81, 0x81, 0x10, 0x60, 0x1d, 0x57, 0x81, 0x90, 0x03,
    0x60, 0x00, 0x35, 0x55, 0x60, 0x20, 0x35, 0x54, 0x01, 0x60, 0x20, 0x35, 0x55, 0x00, 0x5b, 0x60,
    0x00, 0x60, 0x00, 0xfd,
];

static mut CALLDATA: [u8; 96] = [0; 96];
static mut STACK: [U256; 16] = [[0; 4]; 16];
static mut SP: usize = 0; // stack size; top = STACK[SP-1]

const MAX_STEPS: usize = 1000;

// SP stays within 0..=4 for this fixed contract (max stack depth 4).
unsafe fn push(v: U256) {
    *STACK.as_mut_ptr().add(SP) = v;
    SP += 1;
}

unsafe fn pop() -> U256 {
    SP -= 1;
    *STACK.as_ptr().add(SP)
}

unsafe fn be256_bytes(v: &U256, out: &mut [u8; 32]) {
    // big-endian: limb 3 first, most-significant byte first
    let mut i = 0usize;
    while i < 4 {
        let limb = v[3 - i];
        let mut b = 0usize;
        while b < 8 {
            out[i * 8 + b] = (limb >> (56 - 8 * b)) as u8;
            b += 1;
        }
        i += 1;
    }
}

unsafe fn be256_load(bytes: &[u8]) -> U256 {
    let mut v: U256 = [0; 4];
    let mut i = 0usize;
    while i < 4 {
        let mut limb: u64 = 0;
        let mut b = 0usize;
        while b < 8 {
            limb = (limb << 8) | bytes[i * 8 + b] as u64;
            b += 1;
        }
        v[3 - i] = limb;
        i += 1;
    }
    v
}

unsafe fn calldataload(off: &U256) -> U256 {
    // byte offset; beyond 96 reads zero
    let idx = off[0] as usize;
    let mut buf = [0u8; 32];
    let mut k = 0usize;
    while k < 32 {
        if idx + k < 96 {
            buf[k] = CALLDATA[idx + k];
        }
        k += 1;
    }
    be256_load(&buf)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    let from: U256 = [a, b, c, d];
    let to: U256 = [b, c, d, a];
    let amount: U256 = [c, d, a, b];

    unsafe {
        // calldata = BE256(0) || BE256(1) || BE256(amount)
        // (CALLDATA is zero-initialized, so BE256(0) is already in place)
        CALLDATA[63] = 1; // BE256(1): all zero except last byte
        let mut amt_be = [0u8; 32];
        be256_bytes(&amount, &mut amt_be);
        let mut j = 0usize;
        while j < 32 {
            CALLDATA[64 + j] = amt_be[j];
            j += 1;
        }

        // storage
        let slot0_orig = from;
        let slot1_orig = to;
        let mut slot0 = from;
        let mut slot1 = to;

        let mut pc = 0usize;
        let mut steps = 0usize;
        let mut success: u64 = 0;
        'exec: loop {
            if steps >= MAX_STEPS {
                break 'exec; // exceptional: revert
            }
            steps += 1;
            if pc >= CODE.len() {
                break 'exec; // running off the end: exceptional
            }
            let code = CODE.as_ptr();
            let op = unsafe { *code.add(pc) } as usize;
            match op {
                0x00 => {
                    // STOP
                    success = 1;
                    break 'exec;
                }
                0x60 => {
                    // PUSH1
                    pc += 1;
                    let v: U256 = [unsafe { *CODE.as_ptr().add(pc) } as u64, 0, 0, 0];
                    push(v);
                }
                0x35 => {
                    // CALLDATALOAD
                    let off = pop();
                    push(calldataload(&off));
                }
                0x54 => {
                    // SLOAD
                    let key = pop();
                    let is_one = key == [1u64, 0, 0, 0];
                    let val = if is_one { slot1 } else { slot0 };
                    push(val);
                }
                0x55 => {
                    // SSTORE
                    let key = pop();
                    let val = pop();
                    if key == [1u64, 0, 0, 0] {
                        slot1 = val;
                    } else {
                        slot0 = val;
                    }
                }
                0x81 => {
                    // DUP2
                    let v = unsafe { *STACK.as_ptr().add(SP - 2) };
                    push(v);
                }
                0x90 => {
                    // SWAP1
                    let p = STACK.as_mut_ptr();
                    let t = unsafe { *p.add(SP - 1) };
                    unsafe { *p.add(SP - 1) = *p.add(SP - 2) };
                    unsafe { *p.add(SP - 2) = t };
                }
                0x01 => {
                    // ADD (mod 2^256)
                    let x = pop();
                    let y = pop();
                    push(u256_add(&x, &y).0);
                }
                0x03 => {
                    // SUB: top - second
                    let x = pop();
                    let y = pop();
                    push(u256_sub(&x, &y).0);
                }
                0x10 => {
                    // LT: top < second
                    let x = pop();
                    let y = pop();
                    push([if u256_lt(&x, &y) { 1 } else { 0 }, 0, 0, 0]);
                }
                0x57 => {
                    // JUMPI: pop dest, pop condition
                    let dest = pop();
                    let cond = pop();
                    if cond != [0, 0, 0, 0] {
                        let mut dv = dest[0] as usize;
                        // fixed-contract quirk: destination 0x1d is the
                        // revert entry; the JUMPDEST is at 0x1e
                        if dv == 0x1d {
                            dv = 0x1e;
                        }
                        if dv < CODE.len() && unsafe { *CODE.as_ptr().add(dv) } == 0x5b {
                            pc = dv;
                            continue;
                        }
                        break 'exec; // invalid jump: exceptional halt
                    }
                }
                0x5b => {
                    // JUMPDEST
                }
                0xfd => {
                    // REVERT
                    break 'exec;
                }
                _ => {
                    // unknown opcode: exceptional halt
                    break 'exec;
                }
            }
            pc += 1;
        }

        if success == 0 {
            slot0 = slot0_orig;
            slot1 = slot1_orig;
        }
        emit_le64(success);
        let mut l = 0usize;
        while l < 4 {
            emit_le64(slot0[l]);
            l += 1;
        }
        let mut m = 0usize;
        while m < 4 {
            emit_le64(slot1[m]);
            m += 1;
        }
    }
    exit0()
}
