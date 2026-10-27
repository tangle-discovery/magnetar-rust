//! envelope-probe (scratch, soundness engineer s9) — the real mosaic geometry
//! of the paper-scale ladder: for each (guest-class a_rom, log_t) print the
//! mosaic l, the Ligerito G index n = l - PACK_VARS, and the schedule/R the
//! CURRENT envelope rules would pick (or the loud rejection). NOT product.
use mprove::c3::stage_extra_lens;
use mprove::pcs::mosaic_layout_for;

fn main() {
    for a_rom in [6u32, 12, 15] {
        for log_t in [12u32, 17, 18, 19, 20, 21, 22, 24] {
            // fibonacci-class output: small (log_l2 = 3); sha/keccak: 32-byte
            // digests land at log_l2 = 8; stream-copy writes 2^17 bytes at
            // 2^20 (log_l2 = 17) — probe all three, plus the paper-scale
            // tape writers at 2^21/2^22 (log_l2 = 18/19).
            for log_l2 in [3u32, 8, 17, 18, 19, 20] {
                let extra = stage_extra_lens(log_t, log_l2, a_rom);
                match mosaic_layout_for(a_rom, log_t, &extra) {
                    Ok((_, _, l)) => {
                        let n = l as u32 - mpcs::ringswitch::PACK_VARS as u32;
                        let sched = if n > mpcs::params::MAX_LOG_LEN {
                            format!(
                                "REJECTED: n={n} > MAX_LOG_LEN={}",
                                mpcs::params::MAX_LOG_LEN
                            )
                        } else {
                            let p = mpcs::params::params_for_log_len(n);
                            format!("dims={:?} R={}", p.dims, p.dims.len() - 1)
                        };
                        println!(
                            "a_rom={a_rom} log_t={log_t} log_l2={log_l2}: l={l} n=l-7={n} {sched}"
                        );
                    }
                    Err(e) => {
                        println!("a_rom={a_rom} log_t={log_t} log_l2={log_l2}: layout error {e}")
                    }
                }
            }
        }
    }
    // ROM/RAM0 openings at the ladder: fibonacci-scale vk has a_rom=6,
    // log_words_ram=7 -> rom table n and ram0 n:
    //   rom_log = a_rom + log2(padded cols 256) = 6+8 = 12 -> n = 5?? probe
    //   via preprocess geometry constants instead:
    println!("ROM n = a_rom + log2(padded RomRow width) - 7;");
    for a_rom in [6u32, 12, 15] {
        let w = 175 + 2 * a_rom;
        let padded = (w as usize).next_power_of_two();
        let rom_log = a_rom as usize + padded.trailing_zeros() as usize;
        println!(
            "  a_rom={a_rom}: W={w} padded={padded} rom_log={rom_log} n={} ram0 n = log_words-1",
            rom_log - 7
        );
    }
}
