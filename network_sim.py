import numpy as np, networkx as nx, random, json
rng = random.Random(0); np.random.seed(0)
N=1000; BETA=0.35; TRIALS=150
def graphs():
    g={}
    g['ER']=nx.gnp_random_graph(N, 6/(N-1), seed=1)
    g['BA']=nx.barabasi_albert_graph(N, 3, seed=1)      # scale-free
    g['WS']=nx.watts_strogatz_graph(N, 6, 0.1, seed=1)  # small-world
    return g
def adj(G): return [list(G.neighbors(i)) for i in range(N)]
def cascade(A, q, seed):
    r=random.Random(seed)
    eff=BETA*(1.0-q)
    infected=[False]*N
    s=r.randrange(N); infected[s]=True
    frontier=[s]; total=1; wave=[1]
    while frontier:
        nxt=[]
        for u in frontier:
            for v in A[u]:
                if not infected[v] and r.random()<eff:
                    infected[v]=True; nxt.append(v); total+=1
        if nxt: wave.append(len(nxt))
        frontier=nxt
    return total/N, wave
def sweep(A):
    qs=[round(x,2) for x in np.arange(0,1.0001,0.05)]
    means=[]; stds=[]
    for q in qs:
        vals=[cascade(A,q,1000*q+t)[0] for t in range(TRIALS)]
        means.append(float(np.mean(vals))); stds.append(float(np.std(vals)))
    return qs, means, stds
G=graphs()
res={}
for name,g in G.items():
    A=adj(g)
    deg=[d for _,d in g.degree()]; k1=np.mean(deg); k2=np.mean(np.square(deg))
    qs,m,s=sweep(A)
    # threshold q* where mean infected fraction first drops below 0.05
    qstar=next((qs[i] for i in range(len(qs)) if m[i]<0.05), None)
    res[name]={'qs':qs,'mean':[round(x,3) for x in m],'std':[round(x,3) for x in s],
               'k1':round(k1,2),'k2':round(k2,1),'tau_c':round(k1/k2,3),'qstar':qstar}
    print(f"\n=== {name}  <k>={k1:.2f} <k^2>={k2:.1f} tau_c={k1/k2:.3f}  q*={qstar}")
    for q,mm,ss in zip(qs,m,s): print(f"  q={q:.2f}  inf={mm:.3f}±{ss:.3f}")
# time series BA q=0 vs q=0.9
A=adj(G['BA'])
def avgwave(q,trials=200):
    W=[]
    for t in range(trials):
        _,w=cascade(A,q,7000+t); W.append(w)
    L=max(len(w) for w in W); acc=[0.0]*L
    for w in W:
        for i in range(L): acc[i]+= (w[i] if i<len(w) else 0)
    return [round(a/trials,2) for a in acc]
res['BA_wave_q0']=avgwave(0.0)
res['BA_wave_q090']=avgwave(0.90)
print("\nBA newly-infected per round q=0 :", res['BA_wave_q0'][:12])
print("BA newly-infected per round q=0.90:", res['BA_wave_q090'][:12])
json.dump(res, open('sim_results.json','w'), indent=0)
print("\nsaved sim_results.json")
