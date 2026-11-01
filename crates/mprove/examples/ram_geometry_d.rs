//! Measured candidate geometry, retaining real verifier degree/codec shapes.
use mhash::Transcript;
use mmem::twist::TwistTrace;
use mprove::memwire256::*;

fn main() {
    let n = std::env::args()
        .nth(1)
        .unwrap_or("3".into())
        .parse::<usize>()
        .unwrap();
    for (a, d) in [(27, 3), (30, 3), (32, 4)] {
        let t = 1 << n;
        let addresses = [
            0,
            1,
            (1 << 26) - 1,
            1 << 26,
            (1 << 27) - 1,
            1 << 27,
            (1 << 28) + 1,
            (1 << 29) - 1,
            1 << 29,
        ];
        let mask = (1usize << a) - 1;
        let ra: Vec<_> = (0..t)
            .map(|j| addresses[j % addresses.len()] & mask)
            .collect();
        let wa: Vec<_> = (0..t)
            .map(|j| addresses[(j + 2) % addresses.len()] & mask)
            .collect();
        let trace = TwistTrace {
            n,
            a,
            read_addrs: vec![ra],
            write_addrs: wa,
            incs: (0..t).map(|j| (j as u64 + 1) * 0x1234567).collect(),
            m0: vec![0],
        };
        let params = TwistStageParams {
            a,
            d,
            n,
            p: 1,
            log_words: 7,
            sparse_initial: false,
            regs: false,
            inc_code: AUX_INC_RAM,
            prior_row_low: false,
        };
        let codes = vec![4, 6];
        let mut tr = Transcript::new("ram-geometry-d");
        let out = twist_stage_prove(&mut tr, &trace, &params, &[0; 128], codes.clone());
        let bytes = twist_stage_to_bytes(&out.proof);
        let proof = twist_stage_from_bytes(&bytes).expect("canonical codec");
        let mut tv = Transcript::new("ram-geometry-d");
        let claims = twist_stage_verify(&mut tv, &params, &codes, &proof).expect("honest geometry");
        assert_eq!(claims.len(), out.claims.len());
        for (got, want) in claims.iter().zip(&out.claims) {
            assert_eq!(got.code, want.code);
            assert_eq!(got.point, want.point);
            assert_eq!(got.value, want.value);
        }
        println!("{{\"a\":{a},\"d\":{d},\"w\":{},\"n\":{n},\"twist_bytes\":{},\"claims\":{},\"aux_bits\":{},\"honest\":true}}",
            a/d, bytes.len(), claims.len(), (2*d*(1usize << (n+a/d))) + 64*t);
    }
}
