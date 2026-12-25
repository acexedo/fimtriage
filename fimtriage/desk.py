"""What the screen talks to: run a check, look at one file, keep a change or put the old file back.

Nothing here decides how serious a change is; that is the engine's job. This only remembers the last check, and makes sure
that a person can only approve exactly what they were shown.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import time

from .rules import Rules
from .store import Store, meta_of, read_nofollow, sha256
from .triage import Engine, Obj, scan_candidates, verify_seal

SHOW_BYTES = 400_000
_HASH = re.compile(r"^([^:\n]*):([^:\n]{4,})(:.*)$", re.M)


class Refused(Exception):
    """The request made sense but must not be carried out. The text is shown to the person."""


def open_engine(store_dir: str, key: bytes, rules_path: str, **kw) -> Engine:
    """Load everything, failing closed: rules that no longer load count as tampering instead of crashing the run."""
    store = Store(store_dir, key).load()
    why = store.reason if not store.valid else verify_seal(store, rules_path)
    try:
        rules = Rules.load(rules_path)
    except Exception as e:
        rules, why = Rules({}), why or f"rules cannot be read: {type(e).__name__}"
    eng = Engine(store, rules, rules_path=rules_path, check_seal=False, **kw)
    eng.tamper = why
    return eng


def _finger(path: str) -> str:
    """Identifies exactly what is on disk now: content, type, permissions, owner and link target."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "gone"
    link = os.readlink(path) if stat.S_ISLNK(st.st_mode) else None
    m = meta_of(st, link)
    m.pop("size", None)
    if m["type"] == "file":
        h = hashlib.sha256()
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            for part in iter(lambda: f.read(1 << 20), b""):
                h.update(part)
        m["sha"] = h.hexdigest()
    return sha256(json.dumps(m, sort_keys=True).encode())


class Desk:
    def __init__(self, store_dir: str, key: bytes, rules_path: str, provenance=None, root: str = "", name: str = ""):
        self.dir, self.key, self.rules_path, self.prov = store_dir, key, rules_path, provenance
        self.root, self.name = root, name

    def _engine(self, **kw) -> Engine:
        return open_engine(self.dir, self.key, self.rules_path, provenance=self.prov, **kw)

    def _short(self, s: str) -> str:
        return s.replace(self.dir, "/var/lib/fimtriage").replace(self.root, "") if self.root else s

    # ---- the last check, signed so that a finding cannot quietly be deleted from it
    def _sign(self, body: dict) -> str:
        return hmac.new(self.key, json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()

    def _write(self, body: dict):
        tmp = os.path.join(self.dir, "last.json.tmp")
        with open(tmp, "w") as f:
            json.dump({"body": body, "sig": self._sign(body)}, f)
        os.replace(tmp, os.path.join(self.dir, "last.json"))

    def _read(self) -> dict | None:
        try:
            with open(os.path.join(self.dir, "last.json")) as f:
                doc = json.load(f)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            doc = {}
        if not hmac.compare_digest(doc.get("sig", ""), self._sign(doc.get("body", {}))):
            return {"at": 0, "events": [], "tamper": "the last result was altered"}
        return doc["body"]

    def record(self, events, tamper: str):
        """Remember a finished run (also used by `fimtriage triage`, so a nightly run shows up on the screen)."""
        rows = []
        for e in events:
            d = e.to_dict()
            rows.append({"path": e.path, "kind": e.tw_kind, "tier": d["tier"], "reasons": e.reasons, "changes": d["changes"],
                         "healed": e.healed, "was": e.old_sha, "seen": _finger(e.path), "done": ""})
        self._write({"at": time.time(), "events": rows, "tamper": tamper})

    # ---- calls made by the screen
    def state(self) -> dict:
        last = self._read()
        eng = self._engine()
        body = last or {"at": 0, "events": [], "tamper": ""}
        events = [dict(e, path=self._short(e["path"]), reasons=[self._short(r) for r in e["reasons"]]) for e in body["events"]]
        return {"name": self.name, "at": body["at"], "tamper": eng.tamper or body["tamper"], "events": events,
                "watched": sum(1 for v in eng.store.entries.values() if v.get("type") == "file")}

    def check(self) -> dict:
        eng = self._engine()
        evs = eng.triage([Obj(o.kind, o.path) for o in scan_candidates(eng.store)])
        with open(os.path.join(self.dir, "events.jsonl"), "a") as f:
            for e in evs:
                f.write(json.dumps(e.to_dict()) + "\n")
        self.record(evs, eng.tamper)
        return self.state()

    def _event(self, path: str):
        full = self.root + path
        last = self._read() or {"events": []}
        ev = next((e for e in last["events"] if e["path"] == full), None)
        if ev is None:
            raise Refused("That file is not in the last check.")
        return full, ev, last

    def detail(self, path: str) -> dict:
        full, ev, _ = self._event(path)
        eng = self._engine()
        before = eng.store.blob(ev["was"])           # the version before this change, even if the new one is approved by now
        after, kind = None, "gone"
        try:
            st = os.lstat(full)
            kind = meta_of(st)["type"]
            if kind == "file":
                after = read_nofollow(full)[1]
        except OSError:
            pass
        out = {"path": path, "seen": _finger(full), "moved": _finger(full) != ev["seen"], "undo": self._can_undo(eng, full, ev),
               "old": self._text(full, before), "new": self._text(full, after), "type": kind,
               "link": self._short(os.readlink(full)) if kind == "symlink" else ""}
        if out["old"] is not None and out["new"] is not None and re.search(r"/g?shadow-?$", full):
            out["old"], out["new"] = self._hide(out["old"], out["new"])
        return out

    @staticmethod
    def _text(path: str, data: bytes | None):
        if data is None or len(data) > SHOW_BYTES or data[:4] == b"\x7fELF":
            return None
        return data.decode("utf-8", "backslashreplace")

    @staticmethod
    def _hide(old: str, new: str):
        """Password hashes never leave the machine, not even to the screen."""
        was = {m[1]: m[2] for m in _HASH.finditer(old)}
        return (_HASH.sub(r"\1:(hidden)\3", old),
                _HASH.sub(lambda m: f"{m[1]}:({'hidden' if was.get(m[1], m[2]) == m[2] else 'hidden, and different'}){m[3]}", new))

    @staticmethod
    def _can_undo(eng: Engine, full: str, ev: dict) -> bool:
        old = eng.store.entry(full)
        if old is None:
            return ev["kind"] == "added"
        if old.get("stored") or old["type"] == "symlink":
            return True
        try:                                         # an untouched binary with new permissions
            st = os.lstat(full)
            return stat.S_ISREG(st.st_mode) and old["type"] == "file" and sha256(read_nofollow(full)[1]) == old.get("sha256")
        except OSError:
            return False

    def _decide(self, path: str, seen: str, did: str):
        full, ev, last = self._event(path)
        eng = self._engine()
        if eng.tamper:
            raise Refused("The tool itself was changed, so nothing can be approved from here until it is set up again.")
        if ev["tier"] == "suppress":
            raise Refused("There is nothing to decide here. This change is already approved.")
        if ev["done"]:
            raise Refused("This one is already settled.")
        if _finger(full) != seen:
            raise Refused("The file changed again after you opened it. Check again before you decide.")
        yield full, ev, eng
        ev["done"], ev["seen"] = did, _finger(full)
        self._write(last)
        with open(os.path.join(self.dir, "decisions.jsonl"), "a") as f:
            f.write(json.dumps({"ts": time.time(), "path": full, "did": did, "was": ev["tier"], "seen": seen}) + "\n")

    def keep(self, path: str, seen: str) -> dict:
        """The change is right: what is on disk now becomes the approved version."""
        for full, _, eng in self._decide(path, seen, "kept"):
            if os.path.lexists(full):
                eng.accept(full)
            else:
                eng.store.remove(full)
                eng.store.save()
        return self.state()

    def undo(self, path: str, seen: str) -> dict:
        """The change is wrong: bring back the approved version, and set the changed one aside instead of deleting it."""
        for full, ev, eng in self._decide(path, seen, "undone"):
            if not self._can_undo(eng, full, ev):
                raise Refused("There is no saved copy of this file to go back to. Reinstall it from its package.")
            old = eng.store.entry(full)
            if old is None:
                self._aside(full)
            elif old.get("stored"):
                eng.restore(full)
            elif old["type"] == "symlink":
                if os.path.lexists(full):
                    self._aside(full)
                os.symlink(old["link"], full)
            else:
                os.chmod(full, old["mode"])
                try:
                    os.chown(full, old["uid"], old["gid"])
                except PermissionError:
                    pass
        return self.state()

    def _aside(self, full: str):
        d = os.path.join(self.dir, "quarantine")
        os.makedirs(d, mode=0o700, exist_ok=True)
        to = os.path.join(d, f"{int(time.time())}-{sha256(full.encode())[:8]}-{os.path.basename(full)}")
        shutil.move(full, to)
        if not os.path.islink(to) and os.path.isfile(to):
            os.chmod(to, 0o600)                      # it can be read later, but not run


CALLS = {"state", "check", "detail", "keep", "undo"}
