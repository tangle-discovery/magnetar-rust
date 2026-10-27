//! Non-mutating research comparator for the public-output boundary fold.
use mfield::K;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::Instant;
struct Count;
static ON: AtomicBool = AtomicBool::new(false);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self,l:Layout)->*mut u8 {
        if ON.load(Relaxed) {BYTES.fetch_add(l.size(),Relaxed);CALLS.fetch_add(1,Relaxed);}
        unsafe {System.alloc(l)}
    }
    unsafe fn alloc_zeroed(&self,l:Layout)->*mut u8 {
        if ON.load(Relaxed) {BYTES.fetch_add(l.size(),Relaxed);CALLS.fetch_add(1,Relaxed);}
        unsafe {System.alloc_zeroed(l)}
    }
    unsafe fn dealloc(&self,p:*mut u8,l:Layout){unsafe{System.dealloc(p,l)}}
    unsafe fn realloc(&self,p:*mut u8,l:Layout,n:usize)->*mut u8 {
        if ON.load(Relaxed) {BYTES.fetch_add(n,Relaxed);CALLS.fetch_add(1,Relaxed);}
        unsafe {System.realloc(p,l,n)}
    }
}
#[global_allocator] static ALLOC:Count=Count;

// DFS over output-byte coordinates; zero tail pruned. O(output) field work,
// O(log output) stack, no division or heap, including Boolean challenges.
fn stream(output:&[u8],lq:u32,pt:&[K])->K {
    let mut bit_weights=[K::ZERO;8];
    for b in 0..8 {
        bit_weights[b]=(0..3).fold(K::ONE,|z,i|z*(if b>>i&1==1 {pt[lq as usize+i]} else {K::ONE+pt[lq as usize+i]}));
    }
    fn walk(output:&[u8],pt:&[K],bw:&[K;8],depth:usize,base:usize,weight:K)->K {
        if base>=output.len(){return K::ZERO;}
        if depth==0 {
            let byte=output[base];
            let mut v=K::ZERO;
            for b in 0..8 {if byte>>b&1!=0 {v=v+bw[b];}}
            return weight*v;
        }
        let i=depth-1;
        walk(output,pt,bw,i,base,weight*(K::ONE+pt[i]))+
        walk(output,pt,bw,i,base|(1<<i),weight*pt[i])
    }
    walk(output,pt,&bit_weights,lq as usize,0,K::ONE)
}
fn measure(f:impl FnOnce()->K)->(K,f64,usize,usize){
    BYTES.store(0,Relaxed);CALLS.store(0,Relaxed);ON.store(true,Relaxed);
    let start=Instant::now();let v=std::hint::black_box(f());let ms=start.elapsed().as_secs_f64()*1000.;
    ON.store(false,Relaxed);(v,ms,BYTES.load(Relaxed),CALLS.load(Relaxed))
}
fn main(){
    println!("output_bytes,padded_bytes,dense_ms_median,stream_ms_median,dense_alloc_bytes,stream_alloc_bytes,dense_alloc_calls,stream_alloc_calls");
    for len in [0usize,1,7,8,9,31,127,4097,65536,1048576] {
        let l2=len.max(1).next_power_of_two();let lq=l2.trailing_zeros();
        let output:Vec<u8>=(0..len).map(|i|i.wrapping_mul(73).wrapping_add(17) as u8).collect();
        let pt:Vec<K>=(0..lq+3).map(|i|K((1u128<<(i+11))|((i+23) as u128))).collect();
        let baseline=mprove::memstages::q8_public_mle(&output,lq,&pt);
        assert_eq!(baseline,stream(&output,lq,&pt));
        for boolean in [K::ZERO,K::ONE] {
            let bp=vec![boolean;pt.len()];
            assert_eq!(mprove::memstages::q8_public_mle(&output,lq,&bp),stream(&output,lq,&bp));
        }
        let mut dense=Vec::new();let mut streamed=Vec::new();let mut counts=(0,0,0,0);
        for _ in 0..5 {
            let (a,t,ab,ac)=measure(||mprove::memstages::q8_public_mle(&output,lq,&pt));
            let (b,s,sb,sc)=measure(||stream(&output,lq,&pt));
            assert_eq!(a,b);dense.push(t);streamed.push(s);counts=(ab,sb,ac,sc);
        }
        dense.sort_by(f64::total_cmp);streamed.sort_by(f64::total_cmp);
        println!("{len},{l2},{:.6},{:.6},{},{},{},{}",dense[2],streamed[2],counts.0,counts.1,counts.2,counts.3);
    }
    println!("OUTPUT_ORACLE_PASS sizes=10 random_and_boolean_points no_product_edit_no_whole_pipeline_gain_claim");
}
