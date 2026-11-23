import json
import os
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
R = [r for r in json.load(open(os.path.join(HERE, "results", "scenarios.json")))]
errs = [r for r in R if "error" in r]
R = [r for r in R if "error" not in r]
CFGS = ["t0", "t0+t1", "no_t0", "full"]
RANK = {"suppress": 0, "digest": 1, "alert": 2, "critical": 3}
out = {}


def final(r):
    return r["steps"][-1]


def tiers(r, cfg):
    return [e["tier"] for e in final(r)["cfg"][cfg]["events"]]


def detected(r, cfg):
    return any(RANK[t] >= 2 for t in tiers(r, cfg)) or bool(final(r)["cfg"][cfg]["tamper"] and tiers(r, cfg))


ben = [r for r in R if r["label"] == "benign"]
att = [r for r in R if r["label"] == "attack"]
eva = [r for r in R if r["label"] == "evasion"]

lines = []
P = lines.append
P(f"scenarios: {len(ben)} benign, {len(att)} attack, {len(eva)} evasion; errors: {[e['id'] for e in errs]}")

# ---- Tripwire baseline volume (real report objects)
tw_obj = sum(len(final(r)["tripwire"]) for r in ben)
tw_obj_nodir = sum(1 for r in ben for o in final(r)["tripwire"] if not o["dir"])
P(f"\nBENIGN workload: Tripwire (real) reported {tw_obj} objects ({tw_obj_nodir} excluding directory entries) across {len(ben)} scenarios")
P("config | analyst alerts (>=alert) | digest | suppressed | scenarios with >=1 alert | reduction vs Tripwire")
rows = {"tripwire": dict(alerts=tw_obj, digest=0, sup=0, scen=len(ben))}
for c in CFGS:
    t = Counter(x for r in ben for x in tiers(r, c))
    a = t["alert"] + t["critical"]
    scen = sum(1 for r in ben if any(RANK[x] >= 2 for x in tiers(r, c)))
    rows[c] = dict(alerts=a, digest=t["digest"], sup=t["suppress"], scen=scen)
for c, v in rows.items():
    red = 100 * (1 - v["alerts"] / tw_obj)
    P(f"{c:9} | {v['alerts']:3} | {v['digest']:3} | {v['sup']:3} | {v['scen']:2}/{len(ben)} | {red:5.1f}%")
out["benign_volume"] = rows

# ---- per group (full)
P("\nBenign by group (full layer): scenarios -> events by tier")
grp = defaultdict(Counter)
n = Counter()
for r in ben:
    n[r["group"]] += 1
    for t in tiers(r, "full"):
        grp[r["group"]][t] += 1
for g in n:
    P(f"{g:10} scen={n[g]:2} tw_objs={sum(len(final(r)['tripwire']) for r in ben if r['group']==g):3} " + " ".join(f"{k}={grp[g][k]}" for k in ("suppress", "digest", "alert", "critical")))

# ---- expectation check
P("\nExpectation mismatches (full):")
mm = []
for r in ben:
    t = tiers(r, "full"); mx = max((RANK[x] for x in t), default=0)
    ok = {"suppress": mx == 0, "digest": mx == 1, "residual": mx >= 2}[r["expect"]]
    if not ok:
        mm.append((r["id"], r["expect"], t, [e["why"][:1] for e in final(r)["cfg"]["full"]["events"] if RANK[e["tier"]] != 0]))
        P(f"  {r['id']} {r['desc']}: expected {r['expect']}, got {t}  {mm[-1][3]}")
if not mm:
    P("  none")
out["mismatch"] = mm

# ---- detection
P("\nDETECTION (scenario detected if >=1 event at tier alert or critical in final step)")
P("set | n | " + " | ".join(CFGS))
for name, S in (("attacks", att), ("evasion", eva)):
    P(f"{name:8} | {len(S)} | " + " | ".join(f"{sum(detected(r, c) for r in S)}/{len(S)}" for c in CFGS))
missed = {c: [r["id"] for r in att + eva if not detected(r, c)] for c in CFGS}
P(f"missed: {missed}")
out["missed"] = missed
out["detect"] = {nm: {c: sum(detected(r, c) for r in S) for c in CFGS} | {"n": len(S)} for nm, S in (("attacks", att), ("evasion", eva))}

P("\nPer-scenario detail for attacks/evasion (full): max tier and first reason")
for r in att + eva:
    ev = [e for e in final(r)["cfg"]["full"]["events"] if RANK[e["tier"]] >= 2]
    top = max(ev, key=lambda e: RANK[e["tier"]]) if ev else None
    P(f"  {r['id']:4} {'DET' if detected(r,'full') else 'MISS'} {top['tier'] if top else '-':8} {r['desc'][:70]} | {(top['why'][0][:90] if top else '')}")

P("\nMulti-step (salami) scenarios, tiers per step (full):")
for r in R:
    if len(r["steps"]) > 1:
        P(f"  {r['id']}: " + " -> ".join(str([e['tier'] for e in s['cfg']['full']['events']]) for s in r["steps"]))

# ---- ablation: what each tier saved on benign
P("\nPer-tier contribution on benign alerts: Tripwire -> +T0 -> +T1 -> +T2")
P("  " + " -> ".join(str(rows[k]['alerts']) for k in ("tripwire", "t0", "t0+t1", "full")))
# ---- latency
ms = [e["ms"] for r in R for e in final(r)["cfg"]["full"]["events"]]
ms.sort()
P(f"\nper-object triage latency (full): n={len(ms)} median={ms[len(ms)//2]:.2f} ms p95={ms[int(len(ms)*.95)]:.2f} ms max={ms[-1]:.1f} ms")
out["latency_ms"] = dict(n=len(ms), median=ms[len(ms)//2], p95=ms[int(len(ms) * .95)], max=ms[-1])

# false-positive scenarios of avoidable class
P("\nBenign scenarios that still alert (full):")
for r in ben:
    t = tiers(r, "full")
    if any(RANK[x] >= 2 for x in t):
        P(f"  {r['id']} [{r['expect']}] {r['desc']}")

open(os.path.join(HERE, "results", "summary.txt"), "w").write("\n".join(lines))
json.dump(out, open(os.path.join(HERE, "results", "summary.json"), "w"), indent=1, default=str)
print("\n".join(lines))
