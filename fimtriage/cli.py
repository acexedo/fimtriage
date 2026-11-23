"""fimtriage command line.

  fimtriage keygen  --key KEY
  fimtriage init    --store DIR --key KEY --rules rules.yaml PATH [PATH ...]     (baseline + seal)
  fimtriage triage  --store DIR --key KEY --rules rules.yaml  (--twr REPORT.twr [--tw-config tw.cfg] | --twprint-text FILE | --scan)
  fimtriage accept  --store DIR --key KEY --rules rules.yaml PATH ...            (human accepts a reviewed change)
  fimtriage restore --store DIR --key KEY --rules rules.yaml PATH ...            (self-heal one file)
  fimtriage verify-self --store DIR --key KEY --rules rules.yaml
  fimtriage digest  --store DIR [--last-hours 24]
"""
from __future__ import annotations
import argparse
import json
import os
import sys
import time

from .provenance import Chain, DpkgProvenance
from .rules import Rules
from .store import Store, snapshot_tree
from .triage import Engine, Obj, scan_candidates, seal, verify_seal
from .twreport import parse_twprint, run_twprint
from .model import TIER_NAMES, ALERT


def _store(a) -> Store:
    with open(a.key, "rb") as f:
        return Store(a.store, f.read()).load()


def main(argv=None):
    p = argparse.ArgumentParser(prog="fimtriage")
    sub = p.add_subparsers(dest="cmd", required=True)
    def common(sp, need_paths=False):
        sp.add_argument("--store", default="/var/lib/fimtriage")
        sp.add_argument("--key", default=os.environ.get("FIMTRIAGE_KEY_FILE", "/etc/fimtriage/hmac.key"))
        sp.add_argument("--rules", default="/etc/fimtriage/rules.yaml")
        if need_paths:
            sp.add_argument("paths", nargs="+")
    k = sub.add_parser("keygen"); k.add_argument("--key", required=True)
    i = sub.add_parser("init"); common(i, True); i.add_argument("--keep-binaries", action="store_true")
    t = sub.add_parser("triage"); common(t)
    t.add_argument("--twr"); t.add_argument("--tw-config", default="/etc/tripwire/tw.cfg")
    t.add_argument("--twprint-text"); t.add_argument("--scan", action="store_true")
    t.add_argument("--no-auto-accept", action="store_true"); t.add_argument("--heal", action="store_true")
    t.add_argument("--no-dpkg", action="store_true"); t.add_argument("--out"); t.add_argument("--json", action="store_true")
    a = sub.add_parser("accept"); common(a, True)
    r = sub.add_parser("restore"); common(r, True)
    v = sub.add_parser("verify-self"); common(v)
    d = sub.add_parser("digest"); d.add_argument("--store", default="/var/lib/fimtriage"); d.add_argument("--last-hours", type=float, default=24)
    args = p.parse_args(argv)

    if args.cmd == "keygen":
        os.makedirs(os.path.dirname(os.path.abspath(args.key)), exist_ok=True)
        fd = os.open(args.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, os.urandom(32)); os.close(fd)
        print(f"wrote {args.key}. Keep a copy OFF this host (the key authenticates the baseline).")
        return 0
    if args.cmd == "digest":
        cut = time.time() - args.last_hours * 3600
        with open(os.path.join(args.store, "events.jsonl")) as f:
            rows = [json.loads(l) for l in f if l.strip()]
        rows = [r for r in rows if r["ts"] >= cut]
        by = {n: [r for r in rows if r["tier"] == n] for n in TIER_NAMES}
        print(f"fimtriage digest, last {args.last_hours:g}h: " + ", ".join(f"{len(v)} {n}" for n, v in by.items()))
        for r in by["digest"]:
            print(f"  [digest] {r['path']}: {r['reasons'][0] if r['reasons'] else ''}")
        return 0

    store = _store(args)
    rules = Rules.load(args.rules)
    if args.cmd == "init":
        snapshot_tree(store, [os.path.abspath(x) for x in args.paths], keep_binary=args.keep_binaries)
        seal(store, args.rules)
        print(f"baseline: {len(store.entries)} objects; store={args.store} ({store.disk_bytes()} bytes)")
        return 0
    if args.cmd == "verify-self":
        reason = (store.reason if not store.valid else "") or verify_seal(store, args.rules)
        print("OK: layer, rules and snapshot store verify" if not reason else f"FAIL: {reason}")
        return 0 if not reason else 2
    prov = None if getattr(args, "no_dpkg", True) else Chain(DpkgProvenance())
    eng = Engine(store, rules, provenance=prov, auto_accept=not getattr(args, "no_auto_accept", False),
                 heal=getattr(args, "heal", False), rules_path=args.rules)
    if args.cmd == "accept":
        for x in args.paths: eng.accept(os.path.abspath(x))
        return 0
    if args.cmd == "restore":
        for x in args.paths: eng.restore(os.path.abspath(x))
        return 0

    if args.scan:
        objs = [Obj(o.kind, o.path) for o in scan_candidates(store)]
    elif args.twr:
        objs = [Obj(o.kind, o.path) for o in run_twprint(args.twr, args.tw_config)]
    elif args.twprint_text:
        with open(args.twprint_text) as f:
            objs = [Obj(o.kind, o.path) for o in parse_twprint(f.read())]
    else:
        p.error("triage needs --twr, --twprint-text or --scan")
    evs = eng.triage(objs)
    out = args.out or os.path.join(args.store, "events.jsonl")
    with open(out, "a") as f:
        for e in evs:
            f.write(json.dumps(e.to_dict()) + "\n")
    counts = {n: sum(1 for e in evs if TIER_NAMES[e.tier] == n) for n in TIER_NAMES}
    if args.json:
        print(json.dumps([e.to_dict() for e in evs], indent=1))
    else:
        print(f"Tripwire reported {len(evs)} objects -> " + ", ".join(f"{v} {n}" for n, v in counts.items()))
        for e in sorted(evs, key=lambda e: -e.tier):
            if e.tier >= 1:
                print(f"  [{TIER_NAMES[e.tier].upper():8}] {e.path}\n             {e.reasons[0] if e.reasons else ''}")
    return 1 if counts["critical"] else (1 if counts["alert"] else 0)


if __name__ == "__main__":
    sys.exit(main())
