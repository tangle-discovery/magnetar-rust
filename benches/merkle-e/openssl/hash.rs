// Adapter around unmodified OpenSSL RV64I fallback assembly.
// See LICENSE.txt and pinned upstream.json; commission ABI stays in common.
extern "C" { fn sha256_block_data_order_riscv64(h: *mut u32, msg: *const u8, blocks: usize); }
pub fn sha256(msg: &[u8], out: &mut [u8; 32]) {
    let mut block = [0u8; 64];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // build the padded stream in up to two 64-byte blocks
    let mut stream = [0u8; 128];
    let nblocks = if msg.len() < 56 { 1 } else { 2 };
    let total = nblocks * 64;
    let mut i = 0usize;
    while i < msg.len() {
        stream[i] = msg[i];
        i += 1;
    }
    stream[msg.len()] = 0x80;
    let bitlen = (msg.len() as u64) << 3;
    stream[total - 8] = (bitlen >> 56) as u8;
    stream[total - 7] = (bitlen >> 48) as u8;
    stream[total - 6] = (bitlen >> 40) as u8;
    stream[total - 5] = (bitlen >> 32) as u8;
    stream[total - 4] = (bitlen >> 24) as u8;
    stream[total - 3] = (bitlen >> 16) as u8;
    stream[total - 2] = (bitlen >> 8) as u8;
    stream[total - 1] = bitlen as u8;

    let mut b = 0usize;
    while b < nblocks {
        let mut k = 0usize;
        while k < 64 {
            block[k] = stream[b * 64 + k];
            k += 1;
        }
        sha256_block(&mut h, &block);
        b += 1;
    }

    let mut j = 0usize;
    while j < 8 {
        let v = h[j];
        out[j * 4] = (v >> 24) as u8;
        out[j * 4 + 1] = (v >> 16) as u8;
        out[j * 4 + 2] = (v >> 8) as u8;
        out[j * 4 + 3] = v as u8;
        j += 1;
    }
}

fn sha256_block(h: &mut [u32;8], block: &[u8;64]) {
    unsafe {sha256_block_data_order_riscv64(h.as_mut_ptr(),block.as_ptr(),1);}
}
