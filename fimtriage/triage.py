"""The router: Tier 0 provenance -> Tier 1 canonical-equality suppression -> Tier 2 semantic risk scoring.

Fail-closed invariants (each is covered by a test in tests/ and experiments/):
  I1  parse failure / unknown type / oversized file / binary without provenance  => escalate, never suppress
  I2  suspicious characters (control, zero-width, bidi, non-ASCII in configs)    => never suppressed as cosmetic
  I3  symlinks are never followed; a type change or retarget is escalated
  I4  protected paths (Tripwire DB/policy, our own rules, audit rules ...)       => any change is CRITICAL
  I5  if the layer, its rules, or the snapshot store fail their integrity check  => everything is CRITICAL
  I6  only SUPPRESSed files are auto-accepted into the baseline; digest/alert/critical keep the old anchor,
      so split ("salami") edits are always scored cumulatively against the last accepted version.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import time
from collections import Counter
from dataclasses import dataclass, field

from . import canon
from .diff import diff_python, diff_records
from .model import (ALERT, CRITICAL, DIGEST, SUPPRESS, TIER_NAMES, TIER_TO_SEV, Change, ParseError)
from .rules import Rules
from .store import Store, TamperError, meta_of, read_nofollow, sha256, snapshot_tree

PKG_DIR = os.path.dirname(os.path.abspath(__file__))


# ------------------------------------------------------------------ self-integrity (I5)
def _seal_files(rules_path: str) -> list[str]:
    fs = [os.path.join(PKG_DIR, f) for f in sorted(os.listdir(PKG_DIR)) if f.endswith(".py")]
    for d, _, names in sorted(os.walk(os.path.join(PKG_DIR, "web"))):     # a doctored screen could hide a finding
        fs += [os.path.join(d, f) for f in sorted(names)]
    return fs + [os.path.abspath(rules_path)]


def seal(store: Store, rules_path: str):
    files = {}
    for f in _seal_files(rules_path):
        with open(f, "rb") as fh:
            files[f] = sha256(fh.read())
    sig = hmac.new(store.key, json.dumps(files, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    with open(os.path.join(store.root, "seal.json"), "w") as fh:
        json.dump({"files": files, "sig": sig}, fh)


def verify_seal(store: Store, rules_path: str) -> str:
    """Return '' if the layer's code + rules match the signed seal, else a reason string."""
    try:
        with open(os.path.join(store.root, "seal.json")) as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return "seal missing (run `fimtriage seal`)"
    want = hmac.new(store.key, json.dumps(doc["files"], sort_keys=True).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, doc.get("sig", "")):
        return "seal signature mismatch"
    for f in _seal_files(rules_path):
        try:
            with open(f, "rb") as fh:
                h = sha256(fh.read())
            if h != doc["files"].get(f):
                return f"layer file modified: {os.path.basename(f)}"
        except OSError:
            return f"layer file unreadable: {os.path.basename(f)}"
    return ""


# ------------------------------------------------------------------ events
@dataclass
class Event:
    path: str
    tw_kind: str | None = None
    tier: int = SUPPRESS
    reasons: list = field(default_factory=list)
    changes: list = field(default_factory=list)
    old_sha: str = ""
    new_sha: str = ""
    accepted: bool = False
    healed: bool = False
    ms: float = 0.0
    tier0: str = ""

    def to_dict(self):
        return {"ts": time.time(), "path": self.path, "tripwire": self.tw_kind, "tier": TIER_NAMES[self.tier],
                "reasons": self.reasons, "changes": [c.to_dict() for c in self.changes],
                "old_sha256": self.old_sha, "new_sha256": self.new_sha, "accepted_into_baseline": self.accepted,
                "healed": self.healed, "tier0": self.tier0, "ms": round(self.ms, 3)}


@dataclass
class Obj:
    kind: str     # added | removed | modified
    path: str


def _preset(kind, detail, tier, ids, attack=()):
    return Change(kind, detail=detail, tier=tier, severity=TIER_TO_SEV[tier], rule_ids=list(ids),
                  attack=list(attack))


def meta_changes(old: dict | None, new: dict) -> list[Change]:
    om = old.get("mode", 0) if old else 0
    nm = new["mode"]
    out = []
    if (nm & 0o6000) & ~om:
        out.append(_preset("metadata", f"setuid/setgid bit added ({om:04o} -> {nm:04o})", CRITICAL,
                           ["builtin-setuid"], ["T1548.001"]))
    elif (nm & 0o002) and not (om & 0o002) and new["type"] != "symlink":
        out.append(_preset("metadata", f"became world-writable ({om:04o} -> {nm:04o})", ALERT, ["builtin-ww"]))
    elif old and (old.get("uid") != new["uid"] or old.get("gid") != new["gid"]):
        out.append(_preset("metadata", f"ownership changed {old.get('uid')}:{old.get('gid')} -> "
                                       f"{new['uid']}:{new['gid']}", ALERT, ["builtin-owner"]))
    elif old and om != nm and new["type"] != "symlink":
        tight = (nm & ~om) == 0
        out.append(_preset("metadata", f"permissions {'tightened' if tight else 'changed'} "
                                       f"({om:04o} -> {nm:04o})", DIGEST if tight else ALERT, ["builtin-perm"]))
    return out


# ------------------------------------------------------------------ engine
class Engine:
    def __init__(self, store: Store, rules: Rules, provenance=None, auto_accept=True,
                 use_t0=True, use_t1=True, use_t2=True, heal=False, rules_path: str = "",
                 check_seal=True):
        self.store, self.rules, self.prov = store, rules, provenance
        self.auto_accept, self.heal = auto_accept, heal
        self.use_t0, self.use_t1, self.use_t2 = use_t0, use_t1, use_t2
        self.tamper = ""
        if not store.valid:
            self.tamper = store.reason
        elif check_seal and rules_path:
            self.tamper = verify_seal(store, rules_path)

    # -------------------------------------------------------------- public
    def evaluate(self, path: str, tw_kind: str | None = None) -> Event:
        t0 = time.perf_counter()
        ev = Event(path, tw_kind)
        if self.tamper:
            ev.tier = CRITICAL
            ev.reasons = [f"fimtriage integrity failure ({self.tamper}); refusing to suppress anything"]
            return ev
        try:
            self._evaluate(path, ev)
        except TamperError as e:
            ev.tier = CRITICAL; ev.reasons.append(f"tamper/race detected: {e}")
        except Exception as e:                      # fail closed on ANY internal error
            ev.tier = max(ev.tier, ALERT); ev.reasons.append(f"internal error, escalated: {type(e).__name__}: {e}")
        ev.ms = (time.perf_counter() - t0) * 1000
        return ev

    def triage(self, objs: list[Obj]) -> list[Event]:
        evs = [self.evaluate(o.path, o.kind) for o in objs]
        if self.tamper and not evs:      # a doctored index can hide every change from a scan, but not the doctoring itself
            evs = [self.evaluate(os.path.join(self.store.root, "index.json"), "modified")]
        # Never sign an index that failed its own check: that would turn a tampered baseline into a trusted one.
        if self.auto_accept and not self.tamper:
            self.store.save()
        return evs

    def flush(self):
        self.store.save()

    # -------------------------------------------------------------- core
    def _evaluate(self, path: str, ev: Event):
        old = self.store.entry(path)
        prot = self.rules.is_protected(path)
        ev.old_sha = (old or {}).get("sha256", "")
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            st = None
        changes: list[Change] = []
        note = ""
        data = None
        new_meta = None
        content_differs = False

        if st is None:
            if old is None:
                ev.reasons.append("added and removed between scans (no residue)")
                return
            changes.append(Change("file_removed", old=old.get("type", ""), detail="object no longer exists"))
        else:
            link = os.readlink(path) if stat.S_ISLNK(st.st_mode) else None
            new_meta = meta_of(st, link)
            nt = new_meta["type"]
            if old is None:
                changes.append(Change("file_added", detail=nt))
                if nt == "symlink":
                    changes.append(Change("symlink", new=link or "", detail="new symlink"))
                changes += meta_changes(None, new_meta)
            else:
                if old["type"] != nt:
                    changes.append(Change("type_changed", old=old["type"], new=nt,
                                          detail=f"{old['type']} replaced by {nt}"))
                else:
                    if nt == "symlink" and old.get("link") != link:
                        changes.append(Change("symlink", old=old.get("link", ""), new=link or "",
                                              detail="symlink retargeted (never followed)"))
                    changes += meta_changes(old, new_meta)
            if nt == "file":
                try:
                    _, data = read_nofollow(path)
                except TamperError as e:
                    changes.append(Change("race", detail=str(e)))
                    data = None
                if data is not None:
                    ev.new_sha = sha256(data)
                    new_meta["sha256"], new_meta["size"] = ev.new_sha, len(data)
                    content_differs = ev.new_sha != ev.old_sha
                    if content_differs and not prot:
                        cc, note, ev.tier0 = self._content(path, old, data)
                        changes += cc

        if prot and (changes or content_differs):
            changes.append(_preset("protected_change", "protected path (integrity-critical for FIM itself)",
                                   CRITICAL, ["builtin-protected"], ["T1562.001"]))
        for c in changes:
            self.rules.score(path, c, self.use_t2)
        ev.changes = changes
        ev.tier = max([c.tier for c in changes], default=SUPPRESS)
        for c in changes:
            ev.reasons.append(f"{c.describe()} [{','.join(c.rule_ids)}] -> {TIER_NAMES[c.tier]}")
        if not changes and not ev.reasons:
            ev.reasons.append(note or (
                "no content or metadata change versus signed snapshot" if not content_differs else "no change"))
        elif ev.tier == SUPPRESS and note:
            ev.reasons.append(note)

        if ev.tier == SUPPRESS and self.auto_accept and new_meta is not None and st is not None:
            self.store.put(path, data if new_meta["type"] == "file" else None, new_meta)
            ev.accepted = True
        if ev.tier == CRITICAL and self.heal and old and old.get("stored") and old.get("type") == "file":
            self.restore(path, quarantine=True)
            ev.healed = True
            ev.reasons.append("self-heal: restored last accepted version, attacker version quarantined")

    # -------------------------------------------------------------- tiers 0, 1
    def _content(self, path: str, old: dict | None, data: bytes):
        if len(data) > canon.MAX_BYTES:
            return [Change("too_large", detail=f"{len(data)} bytes")], "", ""
        if self.use_t0 and self.prov:                                          # ---- Tier 0
            v = self.prov.verify(path, data)
            if v:
                return [], f"Tier 0: matches installed package ({v.get('package', '')} {v['source']}, {v['algo']})", \
                       v["source"]
        ftype = canon.detect(path, data)
        if ftype == "binary":
            return [Change("binary_changed", detail="binary changed and not verified by a package database")], "", ""
        if ftype == "unknown":
            return [Change("unknown_type", detail="no parser for this file; cannot reason about the change")], "", ""
        if not self.use_t1:
            return [Change("bytes_changed", detail="hash changed")], "", ""
        old_data = self.store.get(path) if old and old.get("type") == "file" else None
        if old and old.get("type") == "file" and old_data is None:
            return [Change("bytes_changed", detail="no stored copy of previous version")], "", ""
        if old_data is not None and old_data != data and \
                old_data.replace(b"\r\n", b"\n") == data.replace(b"\r\n", b"\n"):
            return [Change("line_endings", detail="CRLF/LF conversion only")], "", ""
        config = ftype in canon.CONFIG_CLASS
        try:                                                                    # ---- Tier 1
            cn = canon.parse_any(ftype, path, data)
            co = canon.parse_any(ftype, path, old_data) if old_data is not None else None
        except ParseError as e:
            return [Change("parse_error", detail=str(e))], "", ""
        if ftype == "python":
            ch = diff_python(co, cn)
        else:
            ch = diff_records(co or [], cn, canon.ORDER_SENSITIVE.get(ftype, True))
        new_s = canon.suspicious_chars(data, config)
        old_s = canon.suspicious_chars(old_data, config) if old_data is not None else Counter()
        for k, v in new_s.items():
            extra = v - old_s.get(k, 0)
            if extra > 0:
                ch.append(Change("non_ascii" if k == "non_ascii" else "nonprintable",
                                 detail=f"{extra} new {k} character(s)"))
        if not ch:
            ws = lambda b: re.sub(rb"\s+", b"", b)
            why = "whitespace/blank lines only" if old_data is not None and ws(old_data) == ws(data) \
                else "comments/formatting only"
            return [], f"Tier 1: {why} (canonical form identical)", ""
        return ch, "", ""

    # -------------------------------------------------------------- baseline management
    def _sound(self):
        if self.tamper:
            raise TamperError(f"refusing to touch the baseline: {self.tamper}")

    def accept(self, path: str):
        """Human decision: take the file as it is now as the new signed baseline."""
        self._sound()
        st = os.lstat(path)
        link = os.readlink(path) if stat.S_ISLNK(st.st_mode) else None
        meta = meta_of(st, link)
        if meta["type"] == "file":
            _, data = read_nofollow(path)
            self.store.put(path, data, meta)
        else:
            self.store.put(path, None, meta)
        self.store.save()

    def restore(self, path: str, quarantine: bool = True):
        self._sound()
        old = self.store.entry(path)
        data = self.store.get(path)
        if old is None or data is None:
            raise RuntimeError("no stored copy to restore")
        if quarantine and os.path.lexists(path) and not os.path.islink(path):
            qd = os.path.join(self.store.root, "quarantine")
            os.makedirs(qd, exist_ok=True)
            try:
                with open(path, "rb") as fh:
                    bad = fh.read()
                with open(os.path.join(qd, f"{int(time.time())}-{sha256(bad)[:12]}-{os.path.basename(path)}"), "wb") as qf:
                    qf.write(bad)
            except OSError:
                pass
        tmp = path + ".fimtriage.tmp"
        if os.path.lexists(path):
            os.unlink(path)
        with open(tmp, "wb") as f:
            f.write(data)
        os.chmod(tmp, old["mode"])
        try:
            os.chown(tmp, old["uid"], old["gid"])
        except PermissionError:
            pass
        os.replace(tmp, path)


# ------------------------------------------------------------------ standalone scan (no Tripwire)
def scan_candidates(store: Store) -> list[Obj]:
    """Find added / removed / modified objects relative to the signed snapshot (mimics a Tripwire check)."""
    seen = set()
    out: list[Obj] = []
    for top in store.monitored:
        for d, dirs, files in os.walk(top, followlinks=False):
            for name in dirs + files + [""]:
                p = os.path.join(d, name) if name else d
                if p in seen:
                    continue
                seen.add(p)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                e = store.entry(p)
                if e is None:
                    out.append(Obj("added", p)); continue
                link = os.readlink(p) if stat.S_ISLNK(st.st_mode) else None
                m = meta_of(st, link)
                differs = any(m.get(k) != e.get(k) for k in ("type", "mode", "uid", "gid", "link"))
                if not differs and m["type"] == "file":
                    try:
                        _, data = read_nofollow(p)
                        differs = sha256(data) != e.get("sha256")
                    except (OSError, TamperError):
                        differs = True
                if differs:
                    out.append(Obj("modified", p))
    for p in store.entries:
        if p not in seen and not os.path.lexists(p):
            out.append(Obj("removed", p))
    return out
