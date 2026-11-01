#!/usr/bin/env python3
"""Heuristic stationary lane-complement search; no optimality assertion."""
import random, math, json
from pathlib import Path
r=random.Random(20261101)
def cost(s):
    p=[0]*5
    for x in range(5):
        for y in range(5):p[x]^=s[x+5*y]
    t=[0]*25
    for x in range(5):
        for y in range(5):t[y+5*((2*x+3*y)%5)]=s[x+5*y]^p[(x-1)%5]^p[(x+1)%5]
    return sum(2 if (t[(x+1)%5+5*y],t[(x+2)%5+5*y],t[x+5*y]^s[x+5*y]) in [(1,0,0),(0,1,1)] else 3 for y in range(5) for x in range(5))
best=(99,None)
for restart in range(20):
    s=[r.randrange(2) for _ in range(25)]; v=cost(s)
    for i in range(4000):
        j=r.randrange(25); s[j]^=1; n=cost(s)
        temp=max(.1,2*(1-i/4000))
        if n<=v or r.random()<math.exp((v-n)/temp):v=n
        else:s[j]^=1
        if v<best[0]:best=v,s[:]
result={'seed':20261101,'method':'annealing, 20 restarts x 4000 proposals; no global optimum claim','chi_gate_cost':best[0],'lanes':[i for i,v in enumerate(best[1]) if v]}
assert best[0]==61
known={1,2,8,12,17,20}
assert cost([int(i in known) for i in range(25)])==58
(Path(__file__).parent/'complement-search.json').write_text(json.dumps(result,indent=2)+'\n')
print('COMPLEMENT_SEARCH_REPRODUCED heuristic61 known_pattern58; no emitted guest gain')
