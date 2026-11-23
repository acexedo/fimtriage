"""Runs every scenario against REAL Open Source Tripwire 2.4.3.7, then feeds the genuine twprint report to
fimtriage in several configurations (ablation). Writes results/scenarios.json."""
import copy
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from fixtures import BASE, EXTRA_DIRS
from scenarios import S, R
from fimtriage.provenance import ManifestProvenance
from fimtriage.rules import Rules
from fimtriage.store import Store, snapshot_tree, sha256
from fimtriage.triage import Engine, Obj, seal
from fimtriage.twreport import run_twprint
from fimtriage.model import TIER_NAMES

ROOT = "/srv/fimroot"
WORK = "/srv/fim-work"
KEY = f"{WORK}/hmac.key"
CFG, SITE, LOCAL = "/etc/tripwire/tw.cfg", "/etc/tripwire/site.key", "/etc/tripwire/vm-local.key"
POL = f"{WORK}/exp.pol"
RULES_SRC = os.path.join(os.path.dirname(HERE), "rules.yaml")
RULES = f"{ROOT}/etc/fimtriage/rules.yaml"

CONFIGS = {
    "t0":    dict(use_t0=True,  use_t1=False, use_t2=False),   # snapshot compare + package provenance
    "t0+t1": dict(use_t0=True,  use_t1=True,  use_t2=False),   # + canonical-equality suppression
    "full":  dict(use_t0=True,  use_t1=True,  use_t2=True),    # + semantic risk scoring
    "no_t0": dict(use_t0=False, use_t1=True,  use_t2=True),    # full minus provenance
}


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)


def setup_tripwire():
    os.makedirs(WORK, exist_ok=True)
    open(f"{WORK}/exp.txt", "w").write(f"@@section GLOBAL\nTWBIN = /usr/sbin;\nTWETC = /etc/tripwire;\nTWVAR = /var/lib/tripwire;\n"
                                       f"@@section FS\n(rulename = \"exp\", severity = 100)\n{{\n  {ROOT} -> $(IgnoreNone)-SHa ;\n}}\n")
    r = sh("twadmin", "-m", "P", "-c", CFG, "-p", POL, "-S", SITE, "-Q", "", f"{WORK}/exp.txt")
    assert r.returncode == 0, r.stderr
    if not os.path.exists(KEY):
        open(KEY, "wb").write(os.urandom(32))


def build_base():
    shutil.rmtree(ROOT, ignore_errors=True)
    r = R(ROOT)
    for rel, (content, mode) in BASE.items():
        r.wr(rel, content, mode)
    for d in EXTRA_DIRS:
        os.makedirs(r.p(d), exist_ok=True)
    shutil.copy(RULES_SRC, r.p("etc/fimtriage/rules.yaml")) if os.path.isdir(r.p("etc/fimtriage")) else (
        os.makedirs(r.p("etc/fimtriage")), shutil.copy(RULES_SRC, r.p("etc/fimtriage/rules.yaml")))


def tw_init():
    for f in ("/var/lib/tripwire/vm.twd",):
        if os.path.exists(f):
            os.unlink(f)
    r = sh("tripwire", "--init", "-c", CFG, "-p", POL, "-L", LOCAL, "-P", "")
    assert r.returncode == 0, r.stdout + r.stderr


def tw_check(tag):
    twr = f"{WORK}/{tag}.twr"
    if os.path.exists(twr):
        os.unlink(twr)
    sh("tripwire", "--check", "-c", CFG, "-p", POL, "-L", LOCAL, "-r", twr)
    return run_twprint(twr, CFG)


def run_one(sc):
    build_base()
    tw_init()
    base_store = f"{WORK}/store_base"
    shutil.rmtree(base_store, ignore_errors=True)
    st = Store(base_store, open(KEY, "rb").read())
    snapshot_tree(st, [ROOT])
    seal(st, RULES)
    stores = {}
    for name in CONFIGS:
        d = f"{WORK}/store_{name}"
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(base_store, d)
        stores[name] = d
    res = {"id": sc.id, "label": sc.label, "group": sc.group, "desc": sc.desc, "expect": sc.expect, "steps": []}
    r = R(ROOT)
    for i, step in enumerate(sc.steps):
        step(r)
        if sc.tamper_store and i == len(sc.steps) - 1:
            for d in stores.values():
                sc.tamper_store(d)
        objs = tw_check(f"{sc.id}_{i}")
        tw = [{"kind": o.kind, "path": o.path.replace(ROOT, ""), "dir": os.path.isdir(o.path) and not os.path.islink(o.path)} for o in objs]
        entry = {"tripwire": tw, "cfg": {}}
        manifest = {os.path.join(ROOT, rel): sha256(b if isinstance(b, bytes) else b.encode()) for rel, b in sc.pkg.items()}
        for name, kw in CONFIGS.items():
            store = Store(stores[name], open(KEY, "rb").read()).load()
            prov = ManifestProvenance(manifest) if kw["use_t0"] and manifest else None
            t0 = time.perf_counter()
            eng = Engine(store, Rules.load(RULES), provenance=prov, rules_path=RULES, **kw)
            evs = eng.triage([Obj(o.kind, o.path) for o in objs])
            dt = time.perf_counter() - t0
            entry["cfg"][name] = {
                "ms_total": round(dt * 1000, 1), "tamper": eng.tamper,
                "events": [{"path": e.path.replace(ROOT, ""), "tier": TIER_NAMES[e.tier], "why": e.reasons[:3],
                            "tier0": e.tier0, "ms": round(e.ms, 2)} for e in evs]}
        res["steps"].append(entry)
    return res


def main():
    setup_tripwire()
    only = set(sys.argv[1:])
    out = []
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    for sc in S:
        if only and sc.id not in only:
            continue
        t0 = time.time()
        try:
            out.append(run_one(sc))
            print(f"{sc.id:5} ok  {time.time() - t0:4.1f}s", flush=True)
        except Exception as e:
            import traceback; traceback.print_exc()
            out.append({"id": sc.id, "error": repr(e)})
        json.dump(out, open(os.path.join(HERE, "results", "scenarios.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
