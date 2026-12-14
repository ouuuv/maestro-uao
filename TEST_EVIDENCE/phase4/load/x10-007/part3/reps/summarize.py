import json,glob,re,statistics as S
def hdr(p):
    m=re.match(r"elapsed ([\d.]+) statements (\d+) transactions (\d+)(?: connects (\d+))?",open(p).readline()); return [float(x) if x else 0 for x in m.groups()]
for v in ["before","after"]:
    rows=[]
    for rep in "123":
        P="prof-%s-%s"%(v,rep)
        a=hdr(P+"/s1.txt"); b=hdr(P+"/s2.txt"); dt=b[0]-a[0]
        st=json.load(open(P+"/r10.json"))["steps"][0]
        s40=json.load(open("r40-%s-%s.json"%(v,rep)))["steps"][0]
        rows.append(dict(stmt=(b[1]-a[1])/dt,tx=(b[2]-a[2])/dt,conn=(b[3]-a[3])/dt,cpu10=st["resources"]["cp-1"]["cpu_util_pct"],thr10=st["throughput_wf_s"],p50_10=st.get("e2e_p50_ms",st.get("e2e_ms",{})),thr40=s40["throughput_wf_s"],cpu40=s40["resources"]["cp-1"]["cpu_util_pct"],ok40=s40["statuses"]))
    for r in rows: print(v,{k:(round(x,1) if isinstance(x,float) else x) for k,x in r.items()})
    for k in ["stmt","tx","conn","cpu10","thr40","cpu40"]:
        xs=[r[k] for r in rows]; print("  ",v,k,"median",round(S.median(xs),1),"range",round(min(xs),1),round(max(xs),1))
