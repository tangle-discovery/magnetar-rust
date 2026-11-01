// FIPS180-4 SHA256 word construction specialized to the commission lengths.
// Retains full64 rounds and256-bit digests. No input-specific constants.
pub const IV: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const fn padding_schedule() -> [u32;64] {
    let mut w=[0u32;64]; w[0]=0x80000000; w[15]=512;
    let mut i=16;
    while i<64 {
        let x=w[i-15]; let y=w[i-2];
        w[i]=w[i-16].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3))
            .wrapping_add(w[i-7]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));
        i+=1;
    }
    w
}
const PAD: [u32;64] = padding_schedule();
// A duplicated32-bit input permits right-rotation results to be read from
// the low32 bits of a single64-bit logical shift. The upper result bits are
// deliberately unspecified: every consumer casts back to a FIPS u32 word.
#[inline(always)]
fn wide(x:u32)->u64 {(x as u64)|((x as u64)<<32)}
#[inline(always)]
fn big0(x:u32)->u32 {let d=wide(x);((d>>2)^(d>>13)^(d>>22)) as u32}
#[inline(always)]
fn big1(x:u32)->u32 {let d=wide(x);((d>>6)^(d>>11)^(d>>25)) as u32}
#[inline(always)]
fn small0(x:u32)->u32 {let d=wide(x);((d>>7)^(d>>18)^((x>>3) as u64)) as u32}
#[inline(always)]
fn small1(x:u32)->u32 {let d=wide(x);((d>>17)^(d>>19)^((x>>10) as u64)) as u32}
macro_rules! round {
    ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident,$f:ident,$g:ident,$h:ident,$kw:expr) => {{
        let t1=$h.wrapping_add(big1($e))
            .wrapping_add($g^($e&($f^$g))).wrapping_add($kw);
        let t2=(big0($a))
            .wrapping_add(($a&$b)^($c&($a^$b)));
        $d=$d.wrapping_add(t1);
        $h=t1.wrapping_add(t2);
    }};
}
// Full input-independent16-bit linear maps: low sigma0/high sigma1.
// Alignment and little-endian encoding are explicit; every index is bounded.
#[repr(align(8))]
struct AlignedTable([u8;1048576]);
static SIGMAS:AlignedTable=AlignedTable(*include_bytes!("sigma-pair.bin"));
#[inline(always)]
fn small_both(x:u32)->[u32;2] {
    let p=SIGMAS.0.as_ptr() as *const u64;
    let value=unsafe {*p.add((x&65535) as usize)^*p.add(65536+(x>>16) as usize)};
    [value as u32,(value>>32) as u32]
}
macro_rules! extend {
    ($w:ident,$z0:ident,$z1:ident,$i:literal) => {{
        let next=$w[$i&15]
            .wrapping_add($z0[($i+1)&15])
            .wrapping_add($w[($i+9)&15])
            .wrapping_add($z1[$i&1]);
        $w[$i&15]=next;
        if $i<=48 {
            let pair=small_both(next);
            $z0[$i&15]=pair[0]; $z1[$i&1]=pair[1];
        } else if $i<=61 {$z1[$i&1]=small1(next);}
    }};
}
#[inline(never)]
pub fn compress(state: &mut [u32;8], block: [u32;16]) {
    let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h]=*state;
    let mut w=block;
    let mut z0=[0u32;16]; let mut z1=[0u32;2];
    z0[1]=small0(w[1]);
    z0[2]=small0(w[2]);
    z0[3]=small0(w[3]);
    z0[4]=small0(w[4]);
    z0[5]=small0(w[5]);
    z0[6]=small0(w[6]);
    z0[7]=small0(w[7]);
    z0[8]=small0(w[8]);
    z0[9]=small0(w[9]);
    z0[10]=small0(w[10]);
    z0[11]=small0(w[11]);
    z0[12]=small0(w[12]);
    z0[13]=small0(w[13]);
    {let s=small_both(w[14]);z0[14]=s[0];z1[0]=s[1];}
    {let s=small_both(w[15]);z0[15]=s[0];z1[1]=s[1];}
    round!(a,b,c,d,e,f,g,h,K[0].wrapping_add(w[0]));
    round!(h,a,b,c,d,e,f,g,K[1].wrapping_add(w[1]));
    round!(g,h,a,b,c,d,e,f,K[2].wrapping_add(w[2]));
    round!(f,g,h,a,b,c,d,e,K[3].wrapping_add(w[3]));
    round!(e,f,g,h,a,b,c,d,K[4].wrapping_add(w[4]));
    round!(d,e,f,g,h,a,b,c,K[5].wrapping_add(w[5]));
    round!(c,d,e,f,g,h,a,b,K[6].wrapping_add(w[6]));
    round!(b,c,d,e,f,g,h,a,K[7].wrapping_add(w[7]));
    round!(a,b,c,d,e,f,g,h,K[8].wrapping_add(w[8]));
    round!(h,a,b,c,d,e,f,g,K[9].wrapping_add(w[9]));
    round!(g,h,a,b,c,d,e,f,K[10].wrapping_add(w[10]));
    round!(f,g,h,a,b,c,d,e,K[11].wrapping_add(w[11]));
    round!(e,f,g,h,a,b,c,d,K[12].wrapping_add(w[12]));
    round!(d,e,f,g,h,a,b,c,K[13].wrapping_add(w[13]));
    round!(c,d,e,f,g,h,a,b,K[14].wrapping_add(w[14]));
    round!(b,c,d,e,f,g,h,a,K[15].wrapping_add(w[15]));
    extend!(w,z0,z1,16);
    round!(a,b,c,d,e,f,g,h,K[16].wrapping_add(w[0]));
    extend!(w,z0,z1,17);
    round!(h,a,b,c,d,e,f,g,K[17].wrapping_add(w[1]));
    extend!(w,z0,z1,18);
    round!(g,h,a,b,c,d,e,f,K[18].wrapping_add(w[2]));
    extend!(w,z0,z1,19);
    round!(f,g,h,a,b,c,d,e,K[19].wrapping_add(w[3]));
    extend!(w,z0,z1,20);
    round!(e,f,g,h,a,b,c,d,K[20].wrapping_add(w[4]));
    extend!(w,z0,z1,21);
    round!(d,e,f,g,h,a,b,c,K[21].wrapping_add(w[5]));
    extend!(w,z0,z1,22);
    round!(c,d,e,f,g,h,a,b,K[22].wrapping_add(w[6]));
    extend!(w,z0,z1,23);
    round!(b,c,d,e,f,g,h,a,K[23].wrapping_add(w[7]));
    extend!(w,z0,z1,24);
    round!(a,b,c,d,e,f,g,h,K[24].wrapping_add(w[8]));
    extend!(w,z0,z1,25);
    round!(h,a,b,c,d,e,f,g,K[25].wrapping_add(w[9]));
    extend!(w,z0,z1,26);
    round!(g,h,a,b,c,d,e,f,K[26].wrapping_add(w[10]));
    extend!(w,z0,z1,27);
    round!(f,g,h,a,b,c,d,e,K[27].wrapping_add(w[11]));
    extend!(w,z0,z1,28);
    round!(e,f,g,h,a,b,c,d,K[28].wrapping_add(w[12]));
    extend!(w,z0,z1,29);
    round!(d,e,f,g,h,a,b,c,K[29].wrapping_add(w[13]));
    extend!(w,z0,z1,30);
    round!(c,d,e,f,g,h,a,b,K[30].wrapping_add(w[14]));
    extend!(w,z0,z1,31);
    round!(b,c,d,e,f,g,h,a,K[31].wrapping_add(w[15]));
    extend!(w,z0,z1,32);
    round!(a,b,c,d,e,f,g,h,K[32].wrapping_add(w[0]));
    extend!(w,z0,z1,33);
    round!(h,a,b,c,d,e,f,g,K[33].wrapping_add(w[1]));
    extend!(w,z0,z1,34);
    round!(g,h,a,b,c,d,e,f,K[34].wrapping_add(w[2]));
    extend!(w,z0,z1,35);
    round!(f,g,h,a,b,c,d,e,K[35].wrapping_add(w[3]));
    extend!(w,z0,z1,36);
    round!(e,f,g,h,a,b,c,d,K[36].wrapping_add(w[4]));
    extend!(w,z0,z1,37);
    round!(d,e,f,g,h,a,b,c,K[37].wrapping_add(w[5]));
    extend!(w,z0,z1,38);
    round!(c,d,e,f,g,h,a,b,K[38].wrapping_add(w[6]));
    extend!(w,z0,z1,39);
    round!(b,c,d,e,f,g,h,a,K[39].wrapping_add(w[7]));
    extend!(w,z0,z1,40);
    round!(a,b,c,d,e,f,g,h,K[40].wrapping_add(w[8]));
    extend!(w,z0,z1,41);
    round!(h,a,b,c,d,e,f,g,K[41].wrapping_add(w[9]));
    extend!(w,z0,z1,42);
    round!(g,h,a,b,c,d,e,f,K[42].wrapping_add(w[10]));
    extend!(w,z0,z1,43);
    round!(f,g,h,a,b,c,d,e,K[43].wrapping_add(w[11]));
    extend!(w,z0,z1,44);
    round!(e,f,g,h,a,b,c,d,K[44].wrapping_add(w[12]));
    extend!(w,z0,z1,45);
    round!(d,e,f,g,h,a,b,c,K[45].wrapping_add(w[13]));
    extend!(w,z0,z1,46);
    round!(c,d,e,f,g,h,a,b,K[46].wrapping_add(w[14]));
    extend!(w,z0,z1,47);
    round!(b,c,d,e,f,g,h,a,K[47].wrapping_add(w[15]));
    extend!(w,z0,z1,48);
    round!(a,b,c,d,e,f,g,h,K[48].wrapping_add(w[0]));
    extend!(w,z0,z1,49);
    round!(h,a,b,c,d,e,f,g,K[49].wrapping_add(w[1]));
    extend!(w,z0,z1,50);
    round!(g,h,a,b,c,d,e,f,K[50].wrapping_add(w[2]));
    extend!(w,z0,z1,51);
    round!(f,g,h,a,b,c,d,e,K[51].wrapping_add(w[3]));
    extend!(w,z0,z1,52);
    round!(e,f,g,h,a,b,c,d,K[52].wrapping_add(w[4]));
    extend!(w,z0,z1,53);
    round!(d,e,f,g,h,a,b,c,K[53].wrapping_add(w[5]));
    extend!(w,z0,z1,54);
    round!(c,d,e,f,g,h,a,b,K[54].wrapping_add(w[6]));
    extend!(w,z0,z1,55);
    round!(b,c,d,e,f,g,h,a,K[55].wrapping_add(w[7]));
    extend!(w,z0,z1,56);
    round!(a,b,c,d,e,f,g,h,K[56].wrapping_add(w[8]));
    extend!(w,z0,z1,57);
    round!(h,a,b,c,d,e,f,g,K[57].wrapping_add(w[9]));
    extend!(w,z0,z1,58);
    round!(g,h,a,b,c,d,e,f,K[58].wrapping_add(w[10]));
    extend!(w,z0,z1,59);
    round!(f,g,h,a,b,c,d,e,K[59].wrapping_add(w[11]));
    extend!(w,z0,z1,60);
    round!(e,f,g,h,a,b,c,d,K[60].wrapping_add(w[12]));
    extend!(w,z0,z1,61);
    round!(d,e,f,g,h,a,b,c,K[61].wrapping_add(w[13]));
    extend!(w,z0,z1,62);
    round!(c,d,e,f,g,h,a,b,K[62].wrapping_add(w[14]));
    extend!(w,z0,z1,63);
    round!(b,c,d,e,f,g,h,a,K[63].wrapping_add(w[15]));
    let end=[a,b,c,d,e,f,g,h];
    let mut i=0; while i<8 { state[i]=state[i].wrapping_add(end[i]); i+=1; }
}

#[inline(never)]
pub fn parent_padding(state: &mut [u32;8]) {
    let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h]=*state;
    round!(a,b,c,d,e,f,g,h,K[0].wrapping_add(PAD[0]));
    round!(h,a,b,c,d,e,f,g,K[1].wrapping_add(PAD[1]));
    round!(g,h,a,b,c,d,e,f,K[2].wrapping_add(PAD[2]));
    round!(f,g,h,a,b,c,d,e,K[3].wrapping_add(PAD[3]));
    round!(e,f,g,h,a,b,c,d,K[4].wrapping_add(PAD[4]));
    round!(d,e,f,g,h,a,b,c,K[5].wrapping_add(PAD[5]));
    round!(c,d,e,f,g,h,a,b,K[6].wrapping_add(PAD[6]));
    round!(b,c,d,e,f,g,h,a,K[7].wrapping_add(PAD[7]));
    round!(a,b,c,d,e,f,g,h,K[8].wrapping_add(PAD[8]));
    round!(h,a,b,c,d,e,f,g,K[9].wrapping_add(PAD[9]));
    round!(g,h,a,b,c,d,e,f,K[10].wrapping_add(PAD[10]));
    round!(f,g,h,a,b,c,d,e,K[11].wrapping_add(PAD[11]));
    round!(e,f,g,h,a,b,c,d,K[12].wrapping_add(PAD[12]));
    round!(d,e,f,g,h,a,b,c,K[13].wrapping_add(PAD[13]));
    round!(c,d,e,f,g,h,a,b,K[14].wrapping_add(PAD[14]));
    round!(b,c,d,e,f,g,h,a,K[15].wrapping_add(PAD[15]));
    round!(a,b,c,d,e,f,g,h,K[16].wrapping_add(PAD[16]));
    round!(h,a,b,c,d,e,f,g,K[17].wrapping_add(PAD[17]));
    round!(g,h,a,b,c,d,e,f,K[18].wrapping_add(PAD[18]));
    round!(f,g,h,a,b,c,d,e,K[19].wrapping_add(PAD[19]));
    round!(e,f,g,h,a,b,c,d,K[20].wrapping_add(PAD[20]));
    round!(d,e,f,g,h,a,b,c,K[21].wrapping_add(PAD[21]));
    round!(c,d,e,f,g,h,a,b,K[22].wrapping_add(PAD[22]));
    round!(b,c,d,e,f,g,h,a,K[23].wrapping_add(PAD[23]));
    round!(a,b,c,d,e,f,g,h,K[24].wrapping_add(PAD[24]));
    round!(h,a,b,c,d,e,f,g,K[25].wrapping_add(PAD[25]));
    round!(g,h,a,b,c,d,e,f,K[26].wrapping_add(PAD[26]));
    round!(f,g,h,a,b,c,d,e,K[27].wrapping_add(PAD[27]));
    round!(e,f,g,h,a,b,c,d,K[28].wrapping_add(PAD[28]));
    round!(d,e,f,g,h,a,b,c,K[29].wrapping_add(PAD[29]));
    round!(c,d,e,f,g,h,a,b,K[30].wrapping_add(PAD[30]));
    round!(b,c,d,e,f,g,h,a,K[31].wrapping_add(PAD[31]));
    round!(a,b,c,d,e,f,g,h,K[32].wrapping_add(PAD[32]));
    round!(h,a,b,c,d,e,f,g,K[33].wrapping_add(PAD[33]));
    round!(g,h,a,b,c,d,e,f,K[34].wrapping_add(PAD[34]));
    round!(f,g,h,a,b,c,d,e,K[35].wrapping_add(PAD[35]));
    round!(e,f,g,h,a,b,c,d,K[36].wrapping_add(PAD[36]));
    round!(d,e,f,g,h,a,b,c,K[37].wrapping_add(PAD[37]));
    round!(c,d,e,f,g,h,a,b,K[38].wrapping_add(PAD[38]));
    round!(b,c,d,e,f,g,h,a,K[39].wrapping_add(PAD[39]));
    round!(a,b,c,d,e,f,g,h,K[40].wrapping_add(PAD[40]));
    round!(h,a,b,c,d,e,f,g,K[41].wrapping_add(PAD[41]));
    round!(g,h,a,b,c,d,e,f,K[42].wrapping_add(PAD[42]));
    round!(f,g,h,a,b,c,d,e,K[43].wrapping_add(PAD[43]));
    round!(e,f,g,h,a,b,c,d,K[44].wrapping_add(PAD[44]));
    round!(d,e,f,g,h,a,b,c,K[45].wrapping_add(PAD[45]));
    round!(c,d,e,f,g,h,a,b,K[46].wrapping_add(PAD[46]));
    round!(b,c,d,e,f,g,h,a,K[47].wrapping_add(PAD[47]));
    round!(a,b,c,d,e,f,g,h,K[48].wrapping_add(PAD[48]));
    round!(h,a,b,c,d,e,f,g,K[49].wrapping_add(PAD[49]));
    round!(g,h,a,b,c,d,e,f,K[50].wrapping_add(PAD[50]));
    round!(f,g,h,a,b,c,d,e,K[51].wrapping_add(PAD[51]));
    round!(e,f,g,h,a,b,c,d,K[52].wrapping_add(PAD[52]));
    round!(d,e,f,g,h,a,b,c,K[53].wrapping_add(PAD[53]));
    round!(c,d,e,f,g,h,a,b,K[54].wrapping_add(PAD[54]));
    round!(b,c,d,e,f,g,h,a,K[55].wrapping_add(PAD[55]));
    round!(a,b,c,d,e,f,g,h,K[56].wrapping_add(PAD[56]));
    round!(h,a,b,c,d,e,f,g,K[57].wrapping_add(PAD[57]));
    round!(g,h,a,b,c,d,e,f,K[58].wrapping_add(PAD[58]));
    round!(f,g,h,a,b,c,d,e,K[59].wrapping_add(PAD[59]));
    round!(e,f,g,h,a,b,c,d,K[60].wrapping_add(PAD[60]));
    round!(d,e,f,g,h,a,b,c,K[61].wrapping_add(PAD[61]));
    round!(c,d,e,f,g,h,a,b,K[62].wrapping_add(PAD[62]));
    round!(b,c,d,e,f,g,h,a,K[63].wrapping_add(PAD[63]));
    let end=[a,b,c,d,e,f,g,h];
    let mut i=0; while i<8 { state[i]=state[i].wrapping_add(end[i]); i+=1; }
}

// The three32/33-byte messages have the same first eight message words.
// Reuse the exact SHA state after round7; each hash still feeds forward IV.
#[inline(never)]
pub fn seed_prefix(seed: [u32;8]) -> [u32;8] {
    let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h]=IV;
    round!(a,b,c,d,e,f,g,h,K[0].wrapping_add(seed[0]));
    round!(h,a,b,c,d,e,f,g,K[1].wrapping_add(seed[1]));
    round!(g,h,a,b,c,d,e,f,K[2].wrapping_add(seed[2]));
    round!(f,g,h,a,b,c,d,e,K[3].wrapping_add(seed[3]));
    round!(e,f,g,h,a,b,c,d,K[4].wrapping_add(seed[4]));
    round!(d,e,f,g,h,a,b,c,K[5].wrapping_add(seed[5]));
    round!(c,d,e,f,g,h,a,b,K[6].wrapping_add(seed[6]));
    round!(b,c,d,e,f,g,h,a,K[7].wrapping_add(seed[7]));
    [a,b,c,d,e,f,g,h]
}

#[inline(never)]
pub fn seed_hash(seed:[u32;8],prefix:[u32;8],word8:u32,bits:u32)->[u32;8] {
    let mut w=[0u32;16]; w[..8].copy_from_slice(&seed); w[8]=word8; w[15]=bits;
    let mut z0=[0u32;16]; let mut z1=[0u32;2];
    z0[1]=small0(w[1]);
    z0[2]=small0(w[2]);
    z0[3]=small0(w[3]);
    z0[4]=small0(w[4]);
    z0[5]=small0(w[5]);
    z0[6]=small0(w[6]);
    z0[7]=small0(w[7]);
    z0[8]=small0(w[8]);
    z0[9]=small0(w[9]);
    z0[10]=small0(w[10]);
    z0[11]=small0(w[11]);
    z0[12]=small0(w[12]);
    z0[13]=small0(w[13]);
    {let s=small_both(w[14]);z0[14]=s[0];z1[0]=s[1];}
    {let s=small_both(w[15]);z0[15]=s[0];z1[1]=s[1];}
    let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h]=prefix;
    round!(a,b,c,d,e,f,g,h,K[8].wrapping_add(w[8]));
    round!(h,a,b,c,d,e,f,g,K[9].wrapping_add(w[9]));
    round!(g,h,a,b,c,d,e,f,K[10].wrapping_add(w[10]));
    round!(f,g,h,a,b,c,d,e,K[11].wrapping_add(w[11]));
    round!(e,f,g,h,a,b,c,d,K[12].wrapping_add(w[12]));
    round!(d,e,f,g,h,a,b,c,K[13].wrapping_add(w[13]));
    round!(c,d,e,f,g,h,a,b,K[14].wrapping_add(w[14]));
    round!(b,c,d,e,f,g,h,a,K[15].wrapping_add(w[15]));
    extend!(w,z0,z1,16);
    round!(a,b,c,d,e,f,g,h,K[16].wrapping_add(w[0]));
    extend!(w,z0,z1,17);
    round!(h,a,b,c,d,e,f,g,K[17].wrapping_add(w[1]));
    extend!(w,z0,z1,18);
    round!(g,h,a,b,c,d,e,f,K[18].wrapping_add(w[2]));
    extend!(w,z0,z1,19);
    round!(f,g,h,a,b,c,d,e,K[19].wrapping_add(w[3]));
    extend!(w,z0,z1,20);
    round!(e,f,g,h,a,b,c,d,K[20].wrapping_add(w[4]));
    extend!(w,z0,z1,21);
    round!(d,e,f,g,h,a,b,c,K[21].wrapping_add(w[5]));
    extend!(w,z0,z1,22);
    round!(c,d,e,f,g,h,a,b,K[22].wrapping_add(w[6]));
    extend!(w,z0,z1,23);
    round!(b,c,d,e,f,g,h,a,K[23].wrapping_add(w[7]));
    extend!(w,z0,z1,24);
    round!(a,b,c,d,e,f,g,h,K[24].wrapping_add(w[8]));
    extend!(w,z0,z1,25);
    round!(h,a,b,c,d,e,f,g,K[25].wrapping_add(w[9]));
    extend!(w,z0,z1,26);
    round!(g,h,a,b,c,d,e,f,K[26].wrapping_add(w[10]));
    extend!(w,z0,z1,27);
    round!(f,g,h,a,b,c,d,e,K[27].wrapping_add(w[11]));
    extend!(w,z0,z1,28);
    round!(e,f,g,h,a,b,c,d,K[28].wrapping_add(w[12]));
    extend!(w,z0,z1,29);
    round!(d,e,f,g,h,a,b,c,K[29].wrapping_add(w[13]));
    extend!(w,z0,z1,30);
    round!(c,d,e,f,g,h,a,b,K[30].wrapping_add(w[14]));
    extend!(w,z0,z1,31);
    round!(b,c,d,e,f,g,h,a,K[31].wrapping_add(w[15]));
    extend!(w,z0,z1,32);
    round!(a,b,c,d,e,f,g,h,K[32].wrapping_add(w[0]));
    extend!(w,z0,z1,33);
    round!(h,a,b,c,d,e,f,g,K[33].wrapping_add(w[1]));
    extend!(w,z0,z1,34);
    round!(g,h,a,b,c,d,e,f,K[34].wrapping_add(w[2]));
    extend!(w,z0,z1,35);
    round!(f,g,h,a,b,c,d,e,K[35].wrapping_add(w[3]));
    extend!(w,z0,z1,36);
    round!(e,f,g,h,a,b,c,d,K[36].wrapping_add(w[4]));
    extend!(w,z0,z1,37);
    round!(d,e,f,g,h,a,b,c,K[37].wrapping_add(w[5]));
    extend!(w,z0,z1,38);
    round!(c,d,e,f,g,h,a,b,K[38].wrapping_add(w[6]));
    extend!(w,z0,z1,39);
    round!(b,c,d,e,f,g,h,a,K[39].wrapping_add(w[7]));
    extend!(w,z0,z1,40);
    round!(a,b,c,d,e,f,g,h,K[40].wrapping_add(w[8]));
    extend!(w,z0,z1,41);
    round!(h,a,b,c,d,e,f,g,K[41].wrapping_add(w[9]));
    extend!(w,z0,z1,42);
    round!(g,h,a,b,c,d,e,f,K[42].wrapping_add(w[10]));
    extend!(w,z0,z1,43);
    round!(f,g,h,a,b,c,d,e,K[43].wrapping_add(w[11]));
    extend!(w,z0,z1,44);
    round!(e,f,g,h,a,b,c,d,K[44].wrapping_add(w[12]));
    extend!(w,z0,z1,45);
    round!(d,e,f,g,h,a,b,c,K[45].wrapping_add(w[13]));
    extend!(w,z0,z1,46);
    round!(c,d,e,f,g,h,a,b,K[46].wrapping_add(w[14]));
    extend!(w,z0,z1,47);
    round!(b,c,d,e,f,g,h,a,K[47].wrapping_add(w[15]));
    extend!(w,z0,z1,48);
    round!(a,b,c,d,e,f,g,h,K[48].wrapping_add(w[0]));
    extend!(w,z0,z1,49);
    round!(h,a,b,c,d,e,f,g,K[49].wrapping_add(w[1]));
    extend!(w,z0,z1,50);
    round!(g,h,a,b,c,d,e,f,K[50].wrapping_add(w[2]));
    extend!(w,z0,z1,51);
    round!(f,g,h,a,b,c,d,e,K[51].wrapping_add(w[3]));
    extend!(w,z0,z1,52);
    round!(e,f,g,h,a,b,c,d,K[52].wrapping_add(w[4]));
    extend!(w,z0,z1,53);
    round!(d,e,f,g,h,a,b,c,K[53].wrapping_add(w[5]));
    extend!(w,z0,z1,54);
    round!(c,d,e,f,g,h,a,b,K[54].wrapping_add(w[6]));
    extend!(w,z0,z1,55);
    round!(b,c,d,e,f,g,h,a,K[55].wrapping_add(w[7]));
    extend!(w,z0,z1,56);
    round!(a,b,c,d,e,f,g,h,K[56].wrapping_add(w[8]));
    extend!(w,z0,z1,57);
    round!(h,a,b,c,d,e,f,g,K[57].wrapping_add(w[9]));
    extend!(w,z0,z1,58);
    round!(g,h,a,b,c,d,e,f,K[58].wrapping_add(w[10]));
    extend!(w,z0,z1,59);
    round!(f,g,h,a,b,c,d,e,K[59].wrapping_add(w[11]));
    extend!(w,z0,z1,60);
    round!(e,f,g,h,a,b,c,d,K[60].wrapping_add(w[12]));
    extend!(w,z0,z1,61);
    round!(d,e,f,g,h,a,b,c,K[61].wrapping_add(w[13]));
    extend!(w,z0,z1,62);
    round!(c,d,e,f,g,h,a,b,K[62].wrapping_add(w[14]));
    extend!(w,z0,z1,63);
    round!(b,c,d,e,f,g,h,a,K[63].wrapping_add(w[15]));
    let end=[a,b,c,d,e,f,g,h];
    let mut h=IV;
    for i in 0..8 {h[i]=h[i].wrapping_add(end[i]);}
    h
}
#[inline(never)]
pub fn parent(left: [u32;8], right: [u32;8]) -> [u32;8] {
    let mut block=[0u32;16];
    block[..8].copy_from_slice(&left); block[8..].copy_from_slice(&right);
    let mut h=IV; compress(&mut h,block); parent_padding(&mut h); h
}
