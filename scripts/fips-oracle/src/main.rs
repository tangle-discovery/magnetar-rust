//! Independent hash oracle for scripts/reference-fips.py.
//!
//! Reads one request per stdin line and answers one lowercase hex line each:
//!   sha256 <message-hex or ->       -> 32-byte digest (RustCrypto sha2, vendored); "-" is the empty message
//!   keccakf1600 <200-byte-state-hex> -> the state after one Keccak-f[1600]
//!                                      (RustCrypto keccak, vendored; lanes little-endian, index x+5y)
//! It shares no code with the guests or the Magnetar crates.
use std::io::{self, BufRead, Write};

use sha2::{Digest, Sha256};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new(); // the empty message
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let stdin = io::stdin();
    let mut out = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("read");
        let mut it = line.split_whitespace();
        let (Some(cmd), Some(arg)) = (it.next(), it.next()) else { continue };
        match cmd {
            "sha256" => {
                let digest = Sha256::digest(unhex(arg));
                writeln!(out, "{}", hex(&digest)).unwrap();
            }
            "keccakf1600" => {
                let bytes = unhex(arg);
                assert_eq!(bytes.len(), 200, "state is 200 bytes");
                let mut state = [0u64; 25];
                for (i, lane) in state.iter_mut().enumerate() {
                    *lane = u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap());
                }
                keccak::Keccak::new().with_f1600(|f| f(&mut state));
                let mut back = Vec::with_capacity(200);
                for lane in state {
                    back.extend_from_slice(&lane.to_le_bytes());
                }
                writeln!(out, "{}", hex(&back)).unwrap();
            }
            other => panic!("unknown request {other}"),
        }
        out.flush().unwrap();
    }
}
