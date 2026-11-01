// Finite local linear-DAG search. Host analysis only; no guest ISA changes.
#include <array>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <vector>
using Map=std::array<uint32_t,64>;
struct Op { int op,a,b,sh; };
Map input() { Map x{}; for(int i=0;i<64;i++) x[i]=uint32_t(1)<<std::min(i,31); return x; }
Map apply(const Op& o,const Map& a,const Map& b) {
 Map r{};int sh=o.sh;
 if(o.op==6) {for(int i=0;i<64;i++)r[i]=a[i]^b[i];return r;}
 if(o.op<0||o.op>6||sh<0||sh>=(o.op>=3?32:64))throw std::runtime_error("invalid instruction");
 if(o.op==0)for(int i=sh;i<64;i++)r[i]=a[i-sh];
 if(o.op==1)for(int i=0;i+sh<64;i++)r[i]=a[i+sh];
 if(o.op==2)for(int i=0;i<64;i++)r[i]=a[std::min(i+sh,63)];
 if(o.op==3)for(int i=0;i+sh<32;i++)r[i]=a[i+sh];
 if(o.op==4)for(int i=sh;i<32;i++)r[i]=a[i-sh];
 if(o.op==5)for(int i=0;i<32;i++)r[i]=a[std::min(i+sh,31)];
 if(o.op>=3)for(int i=32;i<64;i++)r[i]=r[31];
 return r;
}
std::vector<Op> known(int sigma) {
 int r=sigma?6:2, r1=sigma?11:13, r2=sigma?25:22;
 return {{0,0,1,32-r},{3,0,1,r},{6,2,3,0},{1,4,1,r1-r},{6,4,5,0},{1,4,1,r2-r},{6,6,7,0}};
}
Map target(int sigma) {
 int r[3]={sigma?6:2,sigma?11:13,sigma?25:22};Map t{};
 for(int i=0;i<32;i++)for(int n:r)t[i]^=uint32_t(1)<<((i+n)%32);
 return t;
}
bool equals(const Map& a,const Map& b) {return std::equal(a.begin(),a.begin()+32,b.begin());}
struct Sweep {
 std::vector<Op> program;int root;Map wanted;std::array<Map,9> value;std::vector<int> positions;
 uint64_t instances=0,matches=0;
 void recurse(int i) {
  if(i==int(program.size())) {
   instances++;
   if(equals(value[root],wanted)) {
    matches++;std::cerr<<"{\"hit\":true,\"root\":"<<root<<",\"program\":[";
    for(size_t j=0;j<program.size();j++){if(j)std::cerr<<",";auto o=program[j];std::cerr<<"["<<o.op<<","<<o.a<<","<<o.b<<","<<o.sh<<"]";}
    std::cerr<<"]}\n";
   }
   return;
  }
  Op& o=program[i];
  if(std::find(positions.begin(),positions.end(),i)==positions.end()) {
   value[i+2]=apply(o,value[o.a],value[o.b]);recurse(i+1);
  } else {
   int prior=o.sh,domain=o.op>=3?32:64;
   for(int sh=0;sh<domain;sh++){o.sh=sh;value[i+2]=apply(o,value[o.a],value[o.b]);recurse(i+1);}
   o.sh=prior;
  }
 }
 void run() {value[0]=input();value[1]=Map{};recurse(0);}
};
void print_array(const std::vector<int>& v) {std::cout<<"[";for(size_t i=0;i<v.size();i++){if(i)std::cout<<",";std::cout<<v[i];}std::cout<<"]";}
int main(int argc,char**argv)try {
 if(argc==2&&std::string(argv[1])=="eval") {
  int n,root;if(!(std::cin>>n>>root)||n<0||n>7||root<0||root>=n+2)throw std::runtime_error("bad program header");
  std::array<Map,9> v;v[0]=input();v[1]=Map{};
  for(int i=0;i<n;i++){Op o;if(!(std::cin>>o.op>>o.a>>o.b>>o.sh)||o.a<0||o.b<0||o.a>=i+2||o.b>=i+2)throw std::runtime_error("bad operand");v[i+2]=apply(o,v[o.a],v[o.b]);}
  std::cout<<"[";for(int i=0;i<32;i++){if(i)std::cout<<",";std::cout<<v[root][i];}std::cout<<"]\n";return 0;
 }
 if((argc!=5&&argc!=6)||std::string(argv[1])!="search")throw std::runtime_error("usage: linear-sweep search SIGMA MIN_MUTATIONS MAX_MUTATIONS | eval");
 int sigma=std::stoi(argv[2]),lo=std::stoi(argv[3]),hi=std::stoi(argv[4]);
 int opcode_mode=argc==6?std::stoi(argv[5]):0;
 if(opcode_mode<0||opcode_mode>1)throw std::runtime_error("bad opcode mode");
 if(sigma<0||sigma>1||lo<0||hi>4||lo>hi)throw std::runtime_error("bad range");
 auto baseline=known(sigma);Map wanted=target(sigma);
 for(int deleted=0;deleted<7;deleted++)for(int replacement=0;replacement<deleted+2;replacement++) {
  auto remap=[&](int v){return v==deleted+2?replacement:v>deleted+2?v-1:v;};
  std::vector<Op> base;
  for(int i=0;i<7;i++)if(i!=deleted){auto o=baseline[i];o.a=remap(o.a);o.b=remap(o.b);base.push_back(o);}
  int root=remap(8);std::vector<int> shifts;for(int i=0;i<6;i++)if(base[i].op!=6)shifts.push_back(i);
  std::vector<std::pair<int,int>> changes;
  if(opcode_mode) {
   for(int pos:shifts)for(int op=0;op<6;op++)if(op!=base[pos].op)changes.push_back({pos,op});
  } else changes.push_back({-1,-1});
  for(auto change:changes) {
  auto variant=base;if(change.first>=0)variant[change.first].op=change.second;
  for(unsigned mask=0;mask<(1u<<shifts.size());mask++) {
   if(opcode_mode&&mask!=(1u<<shifts.size())-1)continue;
   int count=__builtin_popcount(mask);if(count<lo||count>hi)continue;
   Sweep sweep;sweep.program=variant;sweep.root=root;sweep.wanted=wanted;
   std::vector<int> domains;
   for(size_t i=0;i<shifts.size();i++)if(mask&(1u<<i)){sweep.positions.push_back(shifts[i]);domains.push_back(variant[shifts[i]].op>=3?32:64);}
   auto start=std::chrono::steady_clock::now();sweep.run();
   double elapsed=std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
   std::cout<<"{\"deleted_instruction\":"<<deleted<<",\"replacement_node\":"<<replacement<<",\"mutated_positions\":";print_array(sweep.positions);
   if(opcode_mode)std::cout<<",\"changed_opcode_position\":"<<change.first<<",\"new_opcode\":"<<change.second;
   std::cout<<",\"immediate_domains\":";print_array(domains);
   std::cout<<",\"program_instances\":"<<sweep.instances<<",\"matching\":"<<sweep.matches<<",\"elapsed_s\":"<<elapsed<<"}\n"<<std::flush;
  }
  }
 }
 return 0;
} catch(const std::exception&e){std::cerr<<e.what()<<"\n";return 1;}
