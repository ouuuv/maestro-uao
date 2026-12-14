import sys,collections
self_=collections.Counter(); inc=collections.Counter(); tot=0
for line in open(sys.argv[1]):
    line=line.rstrip()
    if not line: continue
    stack,_,n=line.rpartition(" "); n=int(n); tot+=n
    frames=stack.split(";")
    self_[frames[-1]]+=n
    seen=set()
    for f in frames:
        if f in seen: continue
        seen.add(f); inc[f]+=n
print("total",tot)
print("== self"); [print(v,k[:150]) for k,v in self_.most_common(25)]
print("== inclusive uao"); [print(v,k[:150]) for k,v in inc.most_common(400) if "uao" in k][:0]
c=0
for k,v in inc.most_common(1000):
    if "uao/" in k and c<45: print(v,k[:150]); c+=1
