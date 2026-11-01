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
macro_rules! round {
    ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident,$f:ident,$g:ident,$h:ident,$kw:expr) => {{
        let t1=$h.wrapping_add($e.rotate_right(6)^$e.rotate_right(11)^$e.rotate_right(25))
            .wrapping_add($g^($e&($f^$g))).wrapping_add($kw);
        let t2=($a.rotate_right(2)^$a.rotate_right(13)^$a.rotate_right(22))
            .wrapping_add(($a&$b)^($c&($a^$b)));
        $d=$d.wrapping_add(t1);
        $h=t1.wrapping_add(t2);
    }};
}
macro_rules! extend {
    ($w:ident,$i:literal) => {{
        let x=$w[($i+1)&15]; let y=$w[($i+14)&15];
        $w[$i&15]=$w[$i&15]
            .wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3))
            .wrapping_add($w[($i+9)&15])
            .wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));
    }};
}

// Diagnostic decomposition: explicit schedule materialization and rounds.
// Measures this staged algorithm, not source-line attribution of a fused ELF.
#[inline(never)]
pub fn schedule(block:[u32;16])->[u32;64] {
    let mut w=[0u32;64]; w[..16].copy_from_slice(&block);
    {let x=w[1];let y=w[14];w[16]=w[0].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[9]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[2];let y=w[15];w[17]=w[1].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[10]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[3];let y=w[16];w[18]=w[2].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[11]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[4];let y=w[17];w[19]=w[3].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[12]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[5];let y=w[18];w[20]=w[4].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[13]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[6];let y=w[19];w[21]=w[5].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[14]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[7];let y=w[20];w[22]=w[6].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[15]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[8];let y=w[21];w[23]=w[7].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[16]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[9];let y=w[22];w[24]=w[8].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[17]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[10];let y=w[23];w[25]=w[9].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[18]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[11];let y=w[24];w[26]=w[10].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[19]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[12];let y=w[25];w[27]=w[11].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[20]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[13];let y=w[26];w[28]=w[12].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[21]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[14];let y=w[27];w[29]=w[13].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[22]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[15];let y=w[28];w[30]=w[14].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[23]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[16];let y=w[29];w[31]=w[15].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[24]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[17];let y=w[30];w[32]=w[16].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[25]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[18];let y=w[31];w[33]=w[17].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[26]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[19];let y=w[32];w[34]=w[18].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[27]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[20];let y=w[33];w[35]=w[19].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[28]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[21];let y=w[34];w[36]=w[20].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[29]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[22];let y=w[35];w[37]=w[21].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[30]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[23];let y=w[36];w[38]=w[22].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[31]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[24];let y=w[37];w[39]=w[23].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[32]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[25];let y=w[38];w[40]=w[24].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[33]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[26];let y=w[39];w[41]=w[25].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[34]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[27];let y=w[40];w[42]=w[26].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[35]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[28];let y=w[41];w[43]=w[27].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[36]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[29];let y=w[42];w[44]=w[28].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[37]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[30];let y=w[43];w[45]=w[29].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[38]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[31];let y=w[44];w[46]=w[30].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[39]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[32];let y=w[45];w[47]=w[31].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[40]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[33];let y=w[46];w[48]=w[32].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[41]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[34];let y=w[47];w[49]=w[33].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[42]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[35];let y=w[48];w[50]=w[34].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[43]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[36];let y=w[49];w[51]=w[35].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[44]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[37];let y=w[50];w[52]=w[36].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[45]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[38];let y=w[51];w[53]=w[37].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[46]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[39];let y=w[52];w[54]=w[38].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[47]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[40];let y=w[53];w[55]=w[39].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[48]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[41];let y=w[54];w[56]=w[40].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[49]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[42];let y=w[55];w[57]=w[41].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[50]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[43];let y=w[56];w[58]=w[42].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[51]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[44];let y=w[57];w[59]=w[43].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[52]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[45];let y=w[58];w[60]=w[44].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[53]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[46];let y=w[59];w[61]=w[45].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[54]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[47];let y=w[60];w[62]=w[46].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[55]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    {let x=w[48];let y=w[61];w[63]=w[47].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[56]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
    w
}
#[inline(never)]
pub fn compress_rounds(state:&mut [u32;8],w:&[u32;64]) {
    let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h]=*state;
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
    round!(a,b,c,d,e,f,g,h,K[16].wrapping_add(w[16]));
    round!(h,a,b,c,d,e,f,g,K[17].wrapping_add(w[17]));
    round!(g,h,a,b,c,d,e,f,K[18].wrapping_add(w[18]));
    round!(f,g,h,a,b,c,d,e,K[19].wrapping_add(w[19]));
    round!(e,f,g,h,a,b,c,d,K[20].wrapping_add(w[20]));
    round!(d,e,f,g,h,a,b,c,K[21].wrapping_add(w[21]));
    round!(c,d,e,f,g,h,a,b,K[22].wrapping_add(w[22]));
    round!(b,c,d,e,f,g,h,a,K[23].wrapping_add(w[23]));
    round!(a,b,c,d,e,f,g,h,K[24].wrapping_add(w[24]));
    round!(h,a,b,c,d,e,f,g,K[25].wrapping_add(w[25]));
    round!(g,h,a,b,c,d,e,f,K[26].wrapping_add(w[26]));
    round!(f,g,h,a,b,c,d,e,K[27].wrapping_add(w[27]));
    round!(e,f,g,h,a,b,c,d,K[28].wrapping_add(w[28]));
    round!(d,e,f,g,h,a,b,c,K[29].wrapping_add(w[29]));
    round!(c,d,e,f,g,h,a,b,K[30].wrapping_add(w[30]));
    round!(b,c,d,e,f,g,h,a,K[31].wrapping_add(w[31]));
    round!(a,b,c,d,e,f,g,h,K[32].wrapping_add(w[32]));
    round!(h,a,b,c,d,e,f,g,K[33].wrapping_add(w[33]));
    round!(g,h,a,b,c,d,e,f,K[34].wrapping_add(w[34]));
    round!(f,g,h,a,b,c,d,e,K[35].wrapping_add(w[35]));
    round!(e,f,g,h,a,b,c,d,K[36].wrapping_add(w[36]));
    round!(d,e,f,g,h,a,b,c,K[37].wrapping_add(w[37]));
    round!(c,d,e,f,g,h,a,b,K[38].wrapping_add(w[38]));
    round!(b,c,d,e,f,g,h,a,K[39].wrapping_add(w[39]));
    round!(a,b,c,d,e,f,g,h,K[40].wrapping_add(w[40]));
    round!(h,a,b,c,d,e,f,g,K[41].wrapping_add(w[41]));
    round!(g,h,a,b,c,d,e,f,K[42].wrapping_add(w[42]));
    round!(f,g,h,a,b,c,d,e,K[43].wrapping_add(w[43]));
    round!(e,f,g,h,a,b,c,d,K[44].wrapping_add(w[44]));
    round!(d,e,f,g,h,a,b,c,K[45].wrapping_add(w[45]));
    round!(c,d,e,f,g,h,a,b,K[46].wrapping_add(w[46]));
    round!(b,c,d,e,f,g,h,a,K[47].wrapping_add(w[47]));
    round!(a,b,c,d,e,f,g,h,K[48].wrapping_add(w[48]));
    round!(h,a,b,c,d,e,f,g,K[49].wrapping_add(w[49]));
    round!(g,h,a,b,c,d,e,f,K[50].wrapping_add(w[50]));
    round!(f,g,h,a,b,c,d,e,K[51].wrapping_add(w[51]));
    round!(e,f,g,h,a,b,c,d,K[52].wrapping_add(w[52]));
    round!(d,e,f,g,h,a,b,c,K[53].wrapping_add(w[53]));
    round!(c,d,e,f,g,h,a,b,K[54].wrapping_add(w[54]));
    round!(b,c,d,e,f,g,h,a,K[55].wrapping_add(w[55]));
    round!(a,b,c,d,e,f,g,h,K[56].wrapping_add(w[56]));
    round!(h,a,b,c,d,e,f,g,K[57].wrapping_add(w[57]));
    round!(g,h,a,b,c,d,e,f,K[58].wrapping_add(w[58]));
    round!(f,g,h,a,b,c,d,e,K[59].wrapping_add(w[59]));
    round!(e,f,g,h,a,b,c,d,K[60].wrapping_add(w[60]));
    round!(d,e,f,g,h,a,b,c,K[61].wrapping_add(w[61]));
    round!(c,d,e,f,g,h,a,b,K[62].wrapping_add(w[62]));
    round!(b,c,d,e,f,g,h,a,K[63].wrapping_add(w[63]));
    let end=[a,b,c,d,e,f,g,h];for i in 0..8 {state[i]=state[i].wrapping_add(end[i]);}
}
#[inline(never)]
pub fn compress(state:&mut [u32;8],block:[u32;16]) {
    let w=schedule(block);compress_rounds(state,&w);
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
    let w=schedule(w);
    let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h]=prefix;
    round!(a,b,c,d,e,f,g,h,K[8].wrapping_add(w[8]));
    round!(h,a,b,c,d,e,f,g,K[9].wrapping_add(w[9]));
    round!(g,h,a,b,c,d,e,f,K[10].wrapping_add(w[10]));
    round!(f,g,h,a,b,c,d,e,K[11].wrapping_add(w[11]));
    round!(e,f,g,h,a,b,c,d,K[12].wrapping_add(w[12]));
    round!(d,e,f,g,h,a,b,c,K[13].wrapping_add(w[13]));
    round!(c,d,e,f,g,h,a,b,K[14].wrapping_add(w[14]));
    round!(b,c,d,e,f,g,h,a,K[15].wrapping_add(w[15]));
    round!(a,b,c,d,e,f,g,h,K[16].wrapping_add(w[16]));
    round!(h,a,b,c,d,e,f,g,K[17].wrapping_add(w[17]));
    round!(g,h,a,b,c,d,e,f,K[18].wrapping_add(w[18]));
    round!(f,g,h,a,b,c,d,e,K[19].wrapping_add(w[19]));
    round!(e,f,g,h,a,b,c,d,K[20].wrapping_add(w[20]));
    round!(d,e,f,g,h,a,b,c,K[21].wrapping_add(w[21]));
    round!(c,d,e,f,g,h,a,b,K[22].wrapping_add(w[22]));
    round!(b,c,d,e,f,g,h,a,K[23].wrapping_add(w[23]));
    round!(a,b,c,d,e,f,g,h,K[24].wrapping_add(w[24]));
    round!(h,a,b,c,d,e,f,g,K[25].wrapping_add(w[25]));
    round!(g,h,a,b,c,d,e,f,K[26].wrapping_add(w[26]));
    round!(f,g,h,a,b,c,d,e,K[27].wrapping_add(w[27]));
    round!(e,f,g,h,a,b,c,d,K[28].wrapping_add(w[28]));
    round!(d,e,f,g,h,a,b,c,K[29].wrapping_add(w[29]));
    round!(c,d,e,f,g,h,a,b,K[30].wrapping_add(w[30]));
    round!(b,c,d,e,f,g,h,a,K[31].wrapping_add(w[31]));
    round!(a,b,c,d,e,f,g,h,K[32].wrapping_add(w[32]));
    round!(h,a,b,c,d,e,f,g,K[33].wrapping_add(w[33]));
    round!(g,h,a,b,c,d,e,f,K[34].wrapping_add(w[34]));
    round!(f,g,h,a,b,c,d,e,K[35].wrapping_add(w[35]));
    round!(e,f,g,h,a,b,c,d,K[36].wrapping_add(w[36]));
    round!(d,e,f,g,h,a,b,c,K[37].wrapping_add(w[37]));
    round!(c,d,e,f,g,h,a,b,K[38].wrapping_add(w[38]));
    round!(b,c,d,e,f,g,h,a,K[39].wrapping_add(w[39]));
    round!(a,b,c,d,e,f,g,h,K[40].wrapping_add(w[40]));
    round!(h,a,b,c,d,e,f,g,K[41].wrapping_add(w[41]));
    round!(g,h,a,b,c,d,e,f,K[42].wrapping_add(w[42]));
    round!(f,g,h,a,b,c,d,e,K[43].wrapping_add(w[43]));
    round!(e,f,g,h,a,b,c,d,K[44].wrapping_add(w[44]));
    round!(d,e,f,g,h,a,b,c,K[45].wrapping_add(w[45]));
    round!(c,d,e,f,g,h,a,b,K[46].wrapping_add(w[46]));
    round!(b,c,d,e,f,g,h,a,K[47].wrapping_add(w[47]));
    round!(a,b,c,d,e,f,g,h,K[48].wrapping_add(w[48]));
    round!(h,a,b,c,d,e,f,g,K[49].wrapping_add(w[49]));
    round!(g,h,a,b,c,d,e,f,K[50].wrapping_add(w[50]));
    round!(f,g,h,a,b,c,d,e,K[51].wrapping_add(w[51]));
    round!(e,f,g,h,a,b,c,d,K[52].wrapping_add(w[52]));
    round!(d,e,f,g,h,a,b,c,K[53].wrapping_add(w[53]));
    round!(c,d,e,f,g,h,a,b,K[54].wrapping_add(w[54]));
    round!(b,c,d,e,f,g,h,a,K[55].wrapping_add(w[55]));
    round!(a,b,c,d,e,f,g,h,K[56].wrapping_add(w[56]));
    round!(h,a,b,c,d,e,f,g,K[57].wrapping_add(w[57]));
    round!(g,h,a,b,c,d,e,f,K[58].wrapping_add(w[58]));
    round!(f,g,h,a,b,c,d,e,K[59].wrapping_add(w[59]));
    round!(e,f,g,h,a,b,c,d,K[60].wrapping_add(w[60]));
    round!(d,e,f,g,h,a,b,c,K[61].wrapping_add(w[61]));
    round!(c,d,e,f,g,h,a,b,K[62].wrapping_add(w[62]));
    round!(b,c,d,e,f,g,h,a,K[63].wrapping_add(w[63]));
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
