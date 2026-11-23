"""CPU / memory / storage cost: real Tripwire check vs the same check followed by fimtriage."""
import json
import os
import random
import resource
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PERF, WORK = "/srv/fimperf", "/srv/fim-work"
CFG, SITE, LOCAL = "/etc/tripwire/tw.cfg", "/etc/tripwire/site.key", "/etc/tripwire/vm-local.key"
N_FILES, N_BIN, N_COS, N_SEM = 2000, 100, 50, 50
env = dict(os.environ, PYTHONPATH=ROOT)
rng = random.Random(7)


def timed(*cmd, **kw):
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    dt = time.perf_counter() - t0
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    return p, dict(wall_s=round(dt, 3), cpu_s=round((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime), 3))


def dir_bytes(p):
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(p) for f in fs)


shutil.rmtree(PERF, ignore_errors=True)
os.makedirs(f"{PERF}/etc/sysctl.d")
os.makedirs(f"{PERF}/usr/bin")
for i in range(N_FILES):
    body = "# generated\n" + "".join(f"net.core.opt{i}_{j} = {rng.randrange(10**6)}\n" for j in range(60))
    open(f"{PERF}/etc/sysctl.d/{i:04d}.conf", "w").write(body)
for i in range(N_BIN):
    open(f"{PERF}/usr/bin/bin{i:03d}", "wb").write(b"\x7fELF" + os.urandom(20000))
data_bytes = dir_bytes(PERF)

open(f"{WORK}/perf.txt", "w").write(f"@@section GLOBAL\nTWBIN = /usr/sbin;\nTWETC = /etc/tripwire;\nTWVAR = /var/lib/tripwire;\n@@section FS\n(rulename = \"perf\", severity = 100)\n{{\n  {PERF} -> $(IgnoreNone)-SHa ;\n}}\n")
subprocess.run(["twadmin", "-m", "P", "-c", CFG, "-p", f"{WORK}/perf.pol", "-S", SITE, "-Q", "", f"{WORK}/perf.txt"], check=True, capture_output=True)
if os.path.exists("/var/lib/tripwire/vm.twd"):
    os.unlink("/var/lib/tripwire/vm.twd")
res = {"files": N_FILES + N_BIN, "data_mb": round(data_bytes / 1e6, 1)}
_, res["tripwire_init"] = timed("tripwire", "--init", "-c", CFG, "-p", f"{WORK}/perf.pol", "-L", LOCAL, "-P", "")
_, res["tripwire_check_0_changes"] = timed("tripwire", "--check", "-c", CFG, "-p", f"{WORK}/perf.pol", "-L", LOCAL, "-r", f"{WORK}/perf0.twr")

# layer baseline
key = f"{WORK}/hmac.key"
store = f"{WORK}/perf_store"
shutil.rmtree(store, ignore_errors=True)
rules = os.path.join(ROOT, "rules.yaml")
_, res["layer_init"] = timed(sys.executable, "-m", "fimtriage", "init", "--store", store, "--key", key, "--rules", rules, PERF, env=env)
res["snapshot_store_mb"] = round(dir_bytes(store) / 1e6, 2)

# changes: half cosmetic, half semantic
idx = rng.sample(range(N_FILES), N_COS + N_SEM)
for i in idx[:N_COS]:
    p = f"{PERF}/etc/sysctl.d/{i:04d}.conf"
    open(p, "a").write("# reviewed\n")
for i in idx[N_COS:]:
    p = f"{PERF}/etc/sysctl.d/{i:04d}.conf"
    open(p, "a").write("kernel.sysrq = 1\n")
_, res["tripwire_check_100_changes"] = timed("tripwire", "--check", "-c", CFG, "-p", f"{WORK}/perf.pol", "-L", LOCAL, "-r", f"{WORK}/perf1.twr")
WRAP = "import sys,resource;from fimtriage.cli import main;main(sys.argv[1:]);print(round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,1),file=sys.stderr)"
p, res["layer_triage_100_changes_end_to_end"] = timed(sys.executable, "-c", WRAP, "triage", "--store", store, "--key", key, "--rules", rules,
                                                      "--twr", f"{WORK}/perf1.twr", "--no-auto-accept", "--json", env=env)
res["layer_triage_peak_rss_mb"] = float(p.stderr.strip().splitlines()[-1])
evs = json.loads(p.stdout)
from collections import Counter
res["layer_tiers"] = dict(Counter(e["tier"] for e in evs))
ms = sorted(e["ms"] for e in evs)
res["per_object_ms"] = {"median": ms[len(ms) // 2], "p95": ms[int(len(ms) * .95)], "max": ms[-1]}
json.dump(res, open(os.path.join(HERE, "results", "resources.json"), "w"), indent=1)
print(json.dumps(res, indent=1))
shutil.rmtree(PERF, ignore_errors=True)
