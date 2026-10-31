//! Measure the active Ligerito serializer without doing any proving.
//! The synthetic objects are codec fixtures, not accepting cryptographic proofs.
use mfield::{tower256::F256, K};
use mpcs::{evalarg::LigeritoProof, params::params_for_log_len};

fn main() {
    println!("log_len,queries,log_inverse_rate,dims,actual_codec_bytes,rows,path_hashes,deeper_roots,field_elements");
    for n in [6u32, 12, 17, 27, 31, 33, 36] {
        let frozen = params_for_log_len(n);
        for queries in [149usize, 300, 303, 445] {
            let mut p = frozen.clone();
            p.queries = queries;
            let mut rows = Vec::new();
            let mut paths = Vec::new();
            let mut row_count = 0;
            let mut hash_count = 0;
            for (i, &(mu, nu)) in p.dims.iter().enumerate() {
                let s = queries.min(1usize << (mu + p.log_inv_rate));
                let cols = 1usize << (nu + u32::from(i > 0));
                rows.push(vec![vec![K::ZERO; cols]; s]);
                paths.push(vec![vec![[0u8; 32]; (mu + p.log_inv_rate) as usize]; s]);
                row_count += s;
                hash_count += s * (mu + p.log_inv_rate) as usize;
            }
            let roots = p.dims.len() - 1;
            let field_elements = 3 * p.dims[0].0 as usize + 1;
            let fixture = LigeritoProof {
                roots: vec![[0u8; 32]; roots],
                rows,
                paths,
                rounds: vec![[F256::ZERO; 3]; p.dims[0].0 as usize],
                w: F256::ZERO,
            };
            let bytes = fixture.to_bytes(&p);
            assert_eq!(
                LigeritoProof::from_bytes(&bytes, &p).unwrap().to_bytes(&p),
                bytes
            );
            let dims = p
                .dims
                .iter()
                .map(|(m, v)| format!("{m}:{v}"))
                .collect::<Vec<_>>()
                .join(";");
            println!(
                "{n},{queries},{},{dims},{},{row_count},{hash_count},{roots},{field_elements}",
                p.log_inv_rate,
                bytes.len()
            );
        }
    }
}
