#!/usr/bin/env python3
"""z0 fork, M5 design: proof-size model for PQ (+ZK) SWIRL proofs.

Inputs are measured on payment-air proofs with `examples/proof_breakdown.rs` (stark-sdk):
common-main stacked width, 36 per-AIR preprocessed commitments of width 1, ~38 k column
openings. Per WHIR round the query count meets 260 RBR bits, by unique decoding
(-log2((1+rho)/2) bits per query) or by the Johnson bound (-1/2 log2 rho); the rate falls by
2^(k-1) per round. Opened rows cost 2^k x width base elements per tree; later rounds 2^k EF
values; Merkle paths the expected number of distinct sibling nodes for uniform queries (the
`compact-proof` encoding, 4-byte count + one index byte per query and level) or full paths.
Calibration: the M2 root-preset toy proof (blowup 16, 809 queries) is modelled at 1.37 MB,
measured 1.36 MB. Estimates, not measurements; BabyBear^10 (40-byte EF), 64-byte digests
(52-byte root digests where noted, [CR] P-2; 48 bytes fail the M-QROM binding term). The
Johnson-regime rows use multiplicity m = 2 (research memo 2.3), pending the cryptographer.

Usage: python3 size_model.py
"""
import math
F=4; EF=40; DG=64; K=4
def distinct(q,D):
    # expected distinct sibling nodes per level for q uniform queries over 2^D leaves
    return [ (2**(D-l))*(1-(1-2**-(D-l))**q) for l in range(D)]
def tree_paths(q,D,compact):
    if not compact: return q*D*DG
    return sum(4+d*DG+q*(2 if d>256 else 1) for d in distinct(q,D))
def q_unique(rho,bits=260): return math.ceil(bits/-math.log2((1+rho)/2))
def q_johnson(rho,bits=260,m=2):
    # Johnson regime at finite multiplicity m: proximity 1 - sqrt(rho)(1 + 1/(2m)); never worse
    # than unique decoding. m <= 2 only: the O(n) MCA bound behind it is unrefereed; m -> infinity
    # has no theorem.
    err=min((1+rho)/2, math.sqrt(rho)*(1+1/(2*m)))
    return math.ceil(bits/-math.log2(err))
def whir(logH,widths,logb,qfun,compact,final_log=8,ef=EF,dg=DG):
    global DG; DG=dg
    rounds=math.ceil((logH-final_log)/K)
    tot=0; rho=2**-logb; D=logH+logb-K
    qs=[]
    for r in range(rounds):
        q=qfun(rho); qs.append(q)
        if r==0:
            for w in widths: tot+= q*(2**K)*w*F + tree_paths(q,D,compact)
        else:
            tot+= q*(2**K)*ef + tree_paths(q,D,compact)
        rho/= 2**(K-1); D-=1
    tot+= (2**final_log)*ef + rounds*(DG+ef)
    return tot,qs
def show(name,b,qs): print(f"  {name:58s} {b/1e6:6.2f} MB  queries {qs} (sum {sum(qs)})")
shapes={"1->2 (52 M cells)":(71,38109),"8->8 (265 M cells)":(362,38300)}
for sname,(mainw,colopen) in shapes.items():
    print(sname)
    other=colopen*EF+12520*EF/16+40_000   # column openings + GKR(scaled) + stacking/misc
    pre=[1]*36
    for name,logH,widths,logb,qf,comp in [
        ("D0 PQ today: 37 trees, H=2^20, rho=1/4, unique",20,[mainw]+pre,2,q_unique,False),
        ("D1 + compact paths",20,[mainw]+pre,2,q_unique,True),
        ("D2 + one preprocessed commitment",20,[mainw,36],2,q_unique,True),
        ("D3 + stacked height 2^22",22,[math.ceil(mainw/4),9],2,q_unique,True),
        ("D4 D3 at rho=1/16 (unique)",22,[math.ceil(mainw/4),9],4,q_unique,True),
        ("D5 D3 with Johnson m=2 queries [CR P-1]",22,[math.ceil(mainw/4),9],2,q_johnson,True),
    ]:
        b,qs=whir(logH,widths,logb,qf,comp); show(name,b+other,qs)
    print(f"  (column openings alone: {colopen*EF/1e6:.2f} MB)")
print("Root proof of a recursion layer (narrow circuit, w=18 main + 4 preprocessed, SHA3-512, H=2^20)")
for co in (2000,4000):
    other=co*EF+15000
    for name,logb,qf,comp in [("R0 rho=1/16 unique, plain paths",4,q_unique,False),("R1 rho=1/16 unique, compact",4,q_unique,True),
                              ("R2 rho=1/64 unique, compact",6,q_unique,True),
                              ("R3 rho=1/16 Johnson m=2 [CR P-1], compact",4,q_johnson,True),("R4 rho=1/64 Johnson m=2 [CR P-1], compact",6,q_johnson,True)]:
        b,qs=whir(20,[18,4],logb,qf,comp); show(f"{name}, {co} col. openings",b+other,qs)
print("Calibration: M2 root preset toy AIR (measured 1.36 MB):")
b,qs=whir(20,[2],4,q_unique,False); show("model",b+2000,qs)

def whir2(logH,widths,logb,qfun,k,final_log,compact=True):
    rounds=max(1,math.ceil((logH-final_log)/k))
    tot=0; rho=2**-logb; D=logH+logb-k; qs=[]
    for r in range(rounds):
        q=qfun(rho); qs.append(q)
        if r==0:
            for w in widths: tot+= q*(2**k)*w*F + tree_paths(q,D,compact)
        else:
            tot+= q*(2**k)*EF + tree_paths(q,D,compact)
        rho/=2**(k-1); D-=1
    rem=logH-rounds*k
    tot+= (2**max(rem,0))*EF + rounds*(DG+EF)
    return tot,qs
def best(cells,cols_pre,other,logbs,qfun,logHs):
    res=None
    for logH in logHs:
        w=math.ceil(cells/2**logH)
        wp=max(1,math.ceil(cols_pre*2**20/2**logH)) if cols_pre else 0
        widths=[w]+([wp] if wp else [])
        for k in range(2,7):
            for fl in range(4,15):
                for lb in logbs:
                    b,qs=whir2(logH,widths,lb,qfun,k,fl)
                    if res is None or b<res[0]: res=(b,qs,dict(logH=logH,k=k,final=fl,logb=lb,w=widths))
    return res[0]+other,res[1],res[2]
print("\nGrid-optimized (k, final poly, rate, stacked height):")
for sname,(mainw,colopen) in shapes.items():
    cells=mainw*2**20; other=colopen*EF+12520*EF/16+40_000
    for nm,qf in (("unique",q_unique),("Johnson m=2 [CR P-1]",q_johnson)):
        b,qs,p=best(cells,36,other,[1,2,3],qf,[20,21,22,23,24])
        print(f"  {sname} direct, one preprocessed commit, compact, {nm}: {b/1e6:.2f} MB {qs} {p}")
for co in (2000,4000):
    for cells in (2**20*18, 2**22*18):
        for nm,qf in (("unique",q_unique),("Johnson m=2 [CR P-1]",q_johnson)):
            b,qs,p=best(cells,4,co*EF+15000,[2,3,4,5,6],qf,[18,19,20,21,22,23,24])
            print(f"  root {cells/1e6:.0f}M cells, {co} openings, {nm}: {b/1e6:.2f} MB {qs} {p}")

print("\nRoot with prover-feasible blowup (55M-cell recursion circuit, logb<=3), 2000 openings:")
for dg in (64,52):
    DG=dg
    for nm,qf in (("unique",q_unique),("Johnson m=2 [CR P-1]",q_johnson)):
        b,qs,p=best(55_000_000,4,2000*EF+15000,[2,3],qf,[20,21,22,23,24])
        print(f"  digest {dg} B, {nm}: {b/1e3:.0f} KB {qs} {p}")
print("\nRoot, 19M cells, rate free (rate 1/64 is ~8x the root prover's LDE), 2000 openings:")
for dg in (64,52):
    DG=dg
    for nm,qf in (("unique",q_unique),("Johnson m=2 [CR P-1]",q_johnson)):
        b,qs,p=best(2**20*18,4,2000*EF+15000,[2,3,4,5,6],qf,[19,20,21,22])
        print(f"  digest {dg} B, {nm}: {b/1e3:.0f} KB {qs} logb={p['logb']}")
DG=64
