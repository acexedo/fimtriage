"""fimtriage command line.

  fimtriage keygen  --key KEY
  fimtriage init    --store DIR --key KEY --rules rules.yaml PATH [PATH ...]     (baseline + seal)
  fimtriage triage  --store DIR --key KEY --rules rules.yaml  (--twr REPORT.twr [--tw-config tw.cfg] | --twprint-text FILE | --scan)
  fimtriage accept  --store DIR --key KEY --rules rules.yaml PATH ...            (human accepts a reviewed change)
  fimtriage restore --store DIR --key KEY --rules rules.yaml PATH ...            (self-heal one file)
  fimtriage seal    --store DIR --key KEY --rules rules.yaml                   (after you update the tool or its rules)
  fimtriage verify-self --store DIR --key KEY --rules rules.yaml
  fimtriage ui      --store DIR --key KEY --rules rules.yaml [--port 8765]     (the same work, on a screen)
  fimtriage ui      --demo                                                    (try it on a made-up computer)
  fimtriage digest  --store DIR [--last-hours 24]
"""
from __future__ import annotations
import argparse
import json
import os
import sys
import time

from .provenance import Chain, DpkgProvenance
from .desk import Desk, open_engine
from .rules import Rules
from .store import Store, TamperError, snapshot_tree
from .triage import Obj, scan_candidates, seal, verify_seal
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
    s = sub.add_parser("seal"); common(s)
    d = sub.add_parser("digest"); d.add_argument("--store", default="/var/lib/fimtriage"); d.add_argument("--last-hours", type=float, default=24)
    u = sub.add_parser("ui"); common(u)
    u.add_argument("--port", type=int, default=8765); u.add_argument("--no-dpkg", action="store_true")
    u.add_argument("--demo", action="store_true"); u.add_argument("--no-browser", action="store_true")
    args = p.parse_args(argv)
    if not hasattr(os, "O_NOFOLLOW"):
        print("This tool guards Linux computers and needs to run on one (WSL works). To see the demo on Windows: cd web, npm install, npm run dev.", file=sys.stderr)
        return 2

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

    if args.cmd == "ui":
        from .ui import serve
        if args.demo:
            sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "demo"))
            import tempfile
            from machine import Machine
            desk = Machine(tempfile.mkdtemp(prefix="fimtriage-demo-"), args.rules if os.path.exists(args.rules) else None).night()
        else:
            with open(args.key, "rb") as f:
                desk = Desk(args.store, f.read(), args.rules, provenance=None if args.no_dpkg else Chain(DpkgProvenance()),
                            name=os.uname().nodename)
        serve(desk, args.port, not args.no_browser)
        return 0

    store = _store(args)
    if args.cmd == "init":
        snapshot_tree(store, [os.path.abspath(x) for x in args.paths], keep_binary=args.keep_binaries)
        seal(store, args.rules)
        print(f"baseline: {len(store.entries)} objects; store={args.store} ({store.disk_bytes()} bytes)")
        return 0
    if args.cmd == "seal":
        if not store.valid:
            print(f"FAIL: {store.reason}", file=sys.stderr)
            return 2
        Rules.load(args.rules)
        seal(store, args.rules)
        print("sealed: the tool and its rules as they are now")
        return 0
    if args.cmd == "verify-self":
        reason = (store.reason if not store.valid else "") or verify_seal(store, args.rules)
        print("OK: layer, rules and snapshot store verify" if not reason else f"FAIL: {reason}")
        return 0 if not reason else 2
    prov = None if getattr(args, "no_dpkg", True) else Chain(DpkgProvenance())
    eng = open_engine(args.store, store.key, args.rules, provenance=prov, heal=getattr(args, "heal", False),
                      auto_accept=not getattr(args, "no_auto_accept", False))
    if args.cmd in ("accept", "restore"):
        try:
            for x in args.paths: getattr(eng, args.cmd)(os.path.abspath(x))
        except TamperError as e:
            print(f"FAIL: {e}", file=sys.stderr)
            return 2
        return 0

    if args.scan:
        objs = [Obj(o.kind, o.path) for o in scan_candidates(eng.store)]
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
    Desk(args.store, store.key, args.rules).record(evs, eng.tamper)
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
