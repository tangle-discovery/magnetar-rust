// Exact min-plus DP over the3125cyclic10gate-chi mask states.
// All transitions allowed; cost is the number of XORI-1 corrections needed.
// Component mask cost only: a guest still needs register allocation/ABI checks.
#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <limits>
#include <vector>
using U=uint32_t;
int pc(U x){return __builtin_popcount(x);}
U chi5(U x){U o=0;for(int i=0;i<5;i++)o|=(((x>>i)&1)^(((~x>>((i+1)%5))&1)&((x>>((i+2)%5))&1)))<<i;return o;}
U linear(U k){U c[5]={},o=0;for(int x=0;x<5;x++)for(int y=0;y<5;y++)c[x]^=k>>(x+5*y)&1;
 for(int y=0;y<5;y++)for(int x=0;x<5;x++)o|=((k>>(x+5*y)&1)^c[(x+4)%5]^c[(x+1)%5])<<(y+5*((2*x+3*y)%5));return o;}
int main(){
 std::array<uint64_t,25> rows{};
 for(int i=0;i<25;i++){rows[i]=uint64_t(1)<<(25+i);for(int j=0;j<25;j++)rows[i]|=uint64_t((linear(U(1)<<j)>>i)&1)<<j;}
 for(int j=0;j<25;j++){int pivot=j;while(pivot<25&&!((rows[pivot]>>j)&1))pivot++;if(pivot==25)return 2;std::swap(rows[j],rows[pivot]);for(int i=0;i<25;i++)if(i!=j&&((rows[i]>>j)&1))rows[i]^=rows[j];}
 auto inv=[&](U p){U k=0;for(int i=0;i<25;i++)k|=U(pc(U(rows[i]>>25)&p)&1)<<i;return k;};
 std::vector<U> states;
 const int masks[5]={5,9,10,18,20};
 for(int a:masks)for(int b:masks)for(int c:masks)for(int d:masks)for(int e:masks)states.push_back(U(a)|(U(b)<<5)|(U(c)<<10)|(U(d)<<15)|(U(e)<<20));
 std::sort(states.begin(),states.end());int n=states.size();std::vector<U> decode(n),output(n);
 for(int i=0;i<n;i++){decode[i]=inv(states[i]);if(linear(decode[i])!=states[i])return 3;for(int y=0;y<5;y++)output[i]|=chi5(states[i]>>(5*y)&31)<<(5*y);}
 std::vector<int> dp(n),next(n),parents(24*n,-1);
 for(int i=0;i<n;i++)dp[i]=pc(decode[i]);
 for(int step=1;step<24;step++){
  std::fill(next.begin(),next.end(),1000000);
  for(int j=0;j<n;j++)for(int i=0;i<n;i++){
   int cost=dp[i]+pc(output[i]^decode[j]);
   if(cost<next[j]){next[j]=cost;parents[step*n+j]=i;}
  }
  dp.swap(next);
 }
 int winner=0,best=1000000;for(int i=0;i<n;i++)if(dp[i]+pc(output[i])<best){best=dp[i]+pc(output[i]);winner=i;}
 std::array<int,24> path{};path[23]=winner;for(int s=23;s>0;s--)path[s-1]=parents[s*n+path[s]];
 int recompute=pc(decode[path[0]])+pc(output[path[23]]);for(int s=1;s<24;s++)recompute+=pc(output[path[s-1]]^decode[path[s]]);if(recompute!=best)return 4;
 std::cout<<"{\"status\":\"exact_for3125state_family\",\"states\":"<<n<<",\"rounds\":24,\"edges_per_transition\":"<<n*n<<",\"mask_cost\":"<<best<<",\"chi_cost\":1200,\"entry\":"<<pc(decode[path[0]])<<",\"exit\":"<<pc(output[path[23]])<<",\"path\":[";
 for(int s=0;s<24;s++){if(s)std::cout<<",";int i=path[s];std::cout<<"{\"p\":"<<states[i]<<",\"k\":"<<decode[i]<<",\"chi_p\":"<<output[i]<<",\"correction_to_next\":"<<(s==23?0:pc(output[i]^decode[path[s+1]]))<<"}";}
 std::cout<<"]}\n";
}
