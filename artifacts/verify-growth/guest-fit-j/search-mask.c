/* Host-only search over public lane-complement representations, no seed data. */
#include <stdint.h>
#include <stdio.h>
static uint32_t tab[4][256];
static uint32_t theta_pi(uint32_t m) {
    int c[5]; uint32_t out=0;
    for(int x=0;x<5;x++) { c[x]=0;for(int y=0;y<5;y++)c[x]^=(m>>(x+5*y))&1; }
    for(int x=0;x<5;x++)for(int y=0;y<5;y++)
        out|=(((m>>(x+5*y))&1)^c[(x+4)%5]^c[(x+1)%5])<<(y+5*((2*x+3*y)%5));
    return out;
}
static uint32_t next(uint32_t t) {
    return ((t>>1)&0x0f7bdef) | ((t&0x0108421)<<4);
}
int main(void) {
    for(int k=0;k<4;k++)for(int v=0;v<256;v++)tab[k][v]=theta_pi((uint32_t)v<<(8*k));
    unsigned best=0;uint32_t winner=0;uint64_t histogram[26]={0};
    for(uint32_t m=0;m<(1u<<25);m++) {
        uint32_t t=tab[0][m&255]^tab[1][(m>>8)&255]^tab[2][(m>>16)&255]^tab[3][m>>24];
        uint32_t j=next(t),k=next(j);
        unsigned n=__builtin_popcount((j^k)&~(m^t^k)&0x1ffffff);
        histogram[n]++;
        if(n>best) { best=n;winner=m;printf("best=%u mask=%u\n",best,winner); }
    }
    printf("FIXED_MASK_SEARCH masks=33554432 best_zero_not_terms=%u mask=%u\n",best,winner);
    for(int i=0;i<26;i++)if(histogram[i])printf("score=%d count=%llu\n",i,(unsigned long long)histogram[i]);
    return 0;
}
