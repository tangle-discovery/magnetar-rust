//! Independent local PCS terminal review; no production implementation changes.
use std::collections::BTreeSet;
use mfield::{tower256::F256, K};
use mhash::{dom, sha256, Transcript};
use mpcs::{commit::{commit, LigeritoParams}, evalarg::{verify, LigeritoProof, LigeritoProver}, rs::PcsBasis};

const DOMAIN: &str = "independent-bottom-vector-review-d";

// Implements the published hash framing directly, without Transcript methods.
struct Raw { state: [u8;32], counter: u32 }
impl Raw {
    fn new() -> Self { let mut b=b"MAGNETAR-TS".to_vec(); b.extend(DOMAIN.as_bytes()); Self {state:sha256(&b),counter:0} }
    fn absorb(&mut self, b: &[u8]) {
        let mut x=b"MAGNETAR-ABS".to_vec(); x.extend(dom::PCS.to_be_bytes());
        x.extend((b.len() as u32).to_be_bytes()); x.extend(b); x.extend(self.state); self.state=sha256(&x);
    }
    fn draw(&mut self, tag: &[u8]) -> [u8;32] {
        let mut x=tag.to_vec(); x.extend(dom::PCS.to_be_bytes()); x.extend(self.state); x.extend(self.counter.to_be_bytes());
        self.counter+=1; sha256(&x)
    }
    fn field(&mut self) -> F256 { F256::from_canonical_bytes(self.draw(b"MAGNETAR-CHAL")) }
    fn queries(&mut self, n: u32, s: usize) -> Vec<usize> {
        let mut out=BTreeSet::new(); let limit=(u32::MAX/n)*n;
        while out.len()<s { let v=u32::from_be_bytes(self.draw(b"MAGNETAR-U32")[..4].try_into().unwrap()); if v<limit {out.insert((v%n) as usize);} }
        out.into_iter().collect()
    }
}
fn blob(v: &[F256]) -> Vec<u8> { v.iter().flat_map(|x|x.canonical_bytes()).collect() }
fn native(cm: &[u8;32], r: &[F256], v: F256) -> Transcript {
    let mut t=Transcript::new(DOMAIN); t.absorb_bytes(dom::PCS,cm);
    for &x in r { t.absorb_field256(dom::PCS,x); } t.absorb_field256(dom::PCS,v); t
}
fn raw(cm: &[u8;32], r: &[F256], v: F256) -> Raw {
    let mut t=Raw::new(); t.absorb(cm); for x in r {t.absorb(&x.canonical_bytes());} t.absorb(&v.canonical_bytes()); t
}
// A sum over Boolean equality-basis weights, not the implementation's fold.
fn direct_mle(table: &[F256], r: &[F256]) -> F256 {
    assert_eq!(table.len(),1usize<<r.len());
    table.iter().enumerate().fold(F256::ZERO,|sum,(i,&x)| {
        let weight=r.iter().enumerate().fold(F256::ONE,|w,(j,&rj)|w*if (i>>j)&1==1 {rj} else {F256::ONE+rj}); sum+x*weight
    })
}
// mode 0: exact schedule; 1: omit terminal; 2: disclose after last queries.
fn replay(p: &LigeritoParams, cm: &[u8;32], r: &[F256], v: F256, proof: &LigeritoProof, mode: u8) -> (Vec<F256>,Vec<usize>,F256) {
    let mut t=raw(cm,r,v); let rr=p.r_levels(); let mut cs=Vec::new(); let mut ri=0; let mut last=Vec::new();
    for i in 0..=rr {
        if i>0 {for _ in 0..p.dims[i].1 {t.absorb(&blob(&proof.rounds[ri]));ri+=1;cs.push(t.field());}}
        let terminal=i==rr;
        if !terminal {t.absorb(&proof.roots[i]);} else if mode==0 {t.absorb(b"LIGERITO-TERMINAL-V1");t.absorb(&blob(&proof.terminal));}
        let rows=1u32<<(p.dims[i].0+p.log_inv_rate); let q=t.queries(rows,p.queries.min(rows as usize));
        if terminal {last=q; if mode==2 {t.absorb(b"LIGERITO-TERMINAL-V1");t.absorb(&blob(&proof.terminal));}}
        for row in &proof.rows[i] {let b:Vec<u8>=row.iter().flat_map(|x|x.canonical_bytes()).collect(); t.absorb(&b);}
        t.field(); t.field();
    }
    while ri<proof.rounds.len() {t.absorb(&blob(&proof.rounds[ri]));ri+=1;cs.push(t.field());}
    (cs,last,t.field())
}
fn check(p: &LigeritoParams, cm: &[u8;32], r: &[F256], v: F256, proof: &LigeritoProof) -> bool { verify(p,cm,r,v,proof,&mut native(cm,r,v)) }
fn main() {
    let mut honest=0; let mut rejects=0; let mut wire_rejects=0; let mut independent=0; let mut order_controls=0;
    let shapes=vec![vec![(6,2)],vec![(8,2),(5,3)],vec![(11,2),(8,3),(5,3)],vec![(4,2),(0,4)],vec![(0,6)]];
    for basis in [PcsBasis::Lagrange,PcsBasis::Tensor] {for dims in &shapes {for seed in [0x43u64,0xb7] {
        let p=LigeritoParams {dims:dims.clone(),queries:149,log_inv_rate:3,basis};
        let n=(dims[0].0+dims[0].1) as usize; let bottom=dims.last().unwrap().0 as usize;
        let table:Vec<K>=(0..1usize<<n).map(|i|K((i as u128+seed as u128)*1000003+17)).collect();
        let ext:Vec<F256>=table.iter().map(|&x|F256::from_k(x)).collect();
        let r:Vec<F256>=(0..n).map(|i|F256 {lo:K(29+seed as u128+71*i as u128),hi:K(103+seed as u128+257*i as u128)}).collect();
        let v=direct_mle(&ext,&r); let (cm,_)=commit(&table,&p); let mut tp=native(&cm,&r,v);
        let proof=LigeritoProver::new(p.clone(),table.clone()).open(&mut tp,&r,v);
        let mut tv=native(&cm,&r,v); assert!(verify(&p,&cm,&r,v,&proof,&mut tv)); honest+=1;
        let (cs,qs,next)=replay(&p,&cm,&r,v,&proof,0);
        assert_eq!(tp.challenge_field256(dom::PCS),next);assert_eq!(tv.challenge_field256(dom::PCS),next);
        let consumed=dims[0].0 as usize-bottom;
        let mut low=r[..dims[0].1 as usize].to_vec();low.extend_from_slice(&cs[..consumed]);
        let stride=1usize<<low.len();
        let expected:Vec<F256>=ext.chunks_exact(stride).map(|t|direct_mle(t,&low)).collect();
        assert_eq!(proof.terminal,expected);assert_eq!(proof.w,direct_mle(&proof.terminal,&cs[consumed..])); independent+=1;
        let mut changed=proof.clone(); changed.terminal[0].hi=changed.terminal[0].hi+K::ONE;
        let (_,changed_qs,changed_next)=replay(&p,&cm,&r,v,&changed,0); assert_ne!(changed_next,next);
        // For a non-exhaustive final row sample, omission/delay changes the sampled set itself.
        if (1usize<<(bottom+3))>149 {
            assert_ne!(qs,changed_qs);
            for mode in [1,2] {let (_,wrong_qs,wrong_next)=replay(&p,&cm,&r,v,&proof,mode);assert_ne!(qs,wrong_qs);assert_ne!(next,wrong_next);order_controls+=1;}
        }
        let bytes=proof.to_bytes(&p); let terminal_start=bytes.len()-32*(1+proof.terminal.len());
        assert_eq!(&bytes[terminal_start..bytes.len()-32],blob(&proof.terminal));
        assert_eq!(&bytes[bytes.len()-32..],proof.w.canonical_bytes());
        assert_eq!(LigeritoProof::from_bytes(&bytes,&p).unwrap().to_bytes(&p),bytes);
        for cut in [1,16,32,32*proof.terminal.len()] {assert!(LigeritoProof::from_bytes(&bytes[..bytes.len()-cut],&p).is_none()); wire_rejects+=1;}
        for extra in [1,16,32] {let mut b=bytes.clone();b.extend(vec![0;extra]);assert!(LigeritoProof::from_bytes(&b,&p).is_none());wire_rejects+=1;}
        for mode in 0..7 {
            let mut bad=proof.clone();
            match mode {
                0=>bad.terminal[0].lo=bad.terminal[0].lo+K::ONE,
                1=>bad.terminal[0].hi=bad.terminal[0].hi+K::ONE,
                2=>bad.w=bad.w+F256::ONE,
                3=>{bad.terminal.pop();},
                4=>bad.terminal.push(F256::ZERO),
                5=>{let x=bad.terminal[0];bad.terminal[0]=F256{lo:x.hi,hi:x.lo};},
                _=>{bad.terminal[0].hi=bad.terminal[0].hi+K::ONE;bad.w=direct_mle(&bad.terminal,&cs[consumed..]);},
            }
            assert!(!check(&p,&cm,&r,v,&bad),"mode={mode} dims={dims:?}"); rejects+=1;
        }
        assert!(!check(&p,&cm,&r,v+F256{lo:K::ZERO,hi:K::ONE},&proof));rejects+=1;
        let mut changed_r=r.clone();changed_r[n-1].hi=changed_r[n-1].hi+K::ONE;
        assert!(!check(&p,&cm,&changed_r,v,&proof));rejects+=1;
        let mut changed_cm=cm;changed_cm[31]^=1;assert!(!check(&p,&changed_cm,&r,v,&proof));rejects+=1;
        println!("CASE basis={basis:?} dims={dims:?} seed={seed} bytes={} bottom={} honest=1 verification_rejects=10 wire_length_rejects=7",bytes.len(),proof.terminal.len());
    }}}
    assert_eq!((honest,rejects,wire_rejects,independent,order_controls),(20,200,140,20,24));
    println!("INDEPENDENT_TERMINAL_PASS honest={honest} verification_rejects={rejects} wire_length_rejects={wire_rejects} direct_mle={independent} order_controls={order_controls}");
    println!("SCOPE exact local PCS repair review; no extractor, NI compiler or full-system security conclusion");
}
