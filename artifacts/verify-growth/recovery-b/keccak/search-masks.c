/* Exact affine-mask cost for the inherited RV64I Chi emitter.+ * Search is heuristic; the recorded result is never an optimality claim.
 * cc -O3 search-masks.c -lm -o target/recovery-b-mask-search
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <string.h>
#define MASK ((1u<<25)-1)
static uint64_t rng=0x9ecaf160020261101ULL;
static uint32_t rand32(void){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return (uint32_t)rng;}
static int pc(uint32_t x){return __builtin_popcount(x);}
static uint32_t linear(uint32_t a){
  int p[5]={0}; uint32_t b=0;
  for(int x=0;x<5;x++)for(int y=0;y<5;y++)p[x]^=(a>>(x+5*y))&1;
  for(int x=0;x<5;x++)for(int y=0;y<5;y++)
    b|=(((a>>(x+5*y))&1)^p[(x+4)%5]^p[(x+1)%5])<<(y+5*((2*x+3*y)%5));
  return b;
}
static int chi(uint32_t a,uint32_t o){
 uint32_t b=0,c=0;
 for(int y=0;y<5;y++){
  uint32_t row=(a>>(5*y))&31;
  b|=((row>>1)|((row&1)<<4))<<(5*y);
  c|=((row>>2)|((row&3)<<3))<<(5*y);
 }
 uint32_t d=b^c;
 return 50+pc((~d)&MASK)+pc(d&(a^o^c));
}
static int score(uint32_t *m){int s=pc(m[23]);for(int r=0;r<24;r++)s+=chi(r?linear(m[r-1]):0,m[r]);return s;}
int main(int argc,char**argv){
 int starts=argc>1?atoi(argv[1]):24,steps=argc>2?atoi(argv[2]):2000000;
 uint32_t best[24],m[24],l[24],delta[25];
 uint32_t known=(1<<1)|(1<<2)|(1<<8)|(1<<12)|(1<<17)|(1<<20);
 for(int r=0;r<24;r++)best[r]=known;
 int bestscore=score(best),initial=bestscore;
 for(int i=0;i<25;i++)delta[i]=linear(1u<<i);
 for(int start=0;start<starts;start++){
  for(int r=0;r<24;r++){m[r]=start==0?known:(start%2?best[r]:(rand32()&MASK));l[r]=linear(m[r]);}
  int s=score(m);
  for(int iter=0;iter<steps;iter++){
   int r=rand32()%24,k=rand32()%25;
   uint32_t bit=1u<<k;
   int before=chi(r?l[r-1]:0,m[r]),after=chi(r?l[r-1]:0,m[r]^bit);
   if(r<23){before+=chi(l[r],m[r+1]);after+=chi(l[r]^delta[k],m[r+1]);}
   else {before+=pc(m[r]);after+=pc(m[r]^bit);}
   int d=after-before;
   double phase=(double)iter/steps;
   double temp=2.6*(1.0-phase)*(1.0-phase)+0.08;
   if(d<=0 || (double)rand32()/4294967296.0<exp(-d/temp)){
    m[r]^=bit;l[r]^=delta[k];s+=d;
    if(s<bestscore){bestscore=s;memcpy(best,m,sizeof(best));
      fprintf(stderr,"MASK_SEARCH_BEST start=%d iter=%d score=%d initial=%d saving=%d\n",start,iter,s,initial,initial-s);fflush(stderr);
      FILE *f=fopen(argv[3],"w");
      fprintf(f,"{\"initial_chi_plus_final\":%d,\"chi_plus_final\":%d,\"saving\":%d,\"method\":\"deterministic simulated annealing, not exhaustive\",\"masks\":[",initial,bestscore,initial-bestscore);
      for(int a=0;a<24;a++){fprintf(f,"%s[",a?",":"");int n=0;for(int b=0;b<25;b++)if((best[a]>>b)&1)fprintf(f,"%s%d",n++?",":"",b);fprintf(f,"]");}
      fprintf(f,"]}\n");fclose(f);
    }
   }
  }
 }
 if(score(best)!=bestscore)return 2;
 printf("MASK_SEARCH_DONE baseline=%d best=%d saving=%d starts=%d steps=%d\n",initial,bestscore,initial-bestscore,starts,steps);
 return 0;
}
