"""Tier 2: rule engine. Rules can only RAISE or explicitly LOWER the severity of a typed change;
structural fail-closed kinds have non-overridable floors."""
from __future__ import annotations
import fnmatch
import re
import yaml
from .model import Change, SEV_TO_TIER, TIER_TO_SEV, ALERT, CRITICAL

# floors: (tier) below which a change of this kind can never be scored, whatever the YAML says
FLOORS = {"nonprintable": ALERT, "non_ascii": ALERT, "parse_error": ALERT, "too_large": ALERT,
          "unknown_type": ALERT, "type_changed": ALERT, "symlink": ALERT, "reordered": ALERT,
          "binary_changed": ALERT, "no_snapshot": ALERT, "race": ALERT, "bytes_changed": ALERT,
          "shebang_changed": ALERT, "dangerous_construct": ALERT, "file_removed": ALERT,
          "ast_changed": ALERT}
BUILTIN_DEFAULT = {"line_endings": "low", "docstring_only": "low", "file_added": "info"}


def _globs(v):
    return [v] if isinstance(v, str) else list(v or [])


class Rules:
    def __init__(self, doc: dict):
        self.rules = doc.get("rules", [])
        self.defaults = doc.get("defaults", [])
        self.protected = doc.get("protected", [])
        self.version = doc.get("version", 0)

    @classmethod
    def load(cls, path: str) -> "Rules":
        with open(path) as f:
            return cls(yaml.safe_load(f))

    def is_protected(self, path: str) -> bool:
        return any(fnmatch.fnmatchcase(path, g) for g in self.protected)

    @staticmethod
    def _match(rule: dict, path: str, ch: Change) -> bool:
        if "file" in rule and not any(fnmatch.fnmatchcase(path, g) for g in _globs(rule["file"])):
            return False
        if "change" in rule and ch.kind not in _globs(rule["change"]):
            return False
        if "key" in rule and ch.key.lower() not in [k.lower() for k in _globs(rule["key"])]:
            return False
        if "key_regex" in rule and not re.fullmatch(rule["key_regex"], ch.key, re.I):
            return False
        new = ch.new.strip().lower()
        if "value_in" in rule and new not in [str(v).lower() for v in _globs(rule["value_in"])]:
            return False
        if "value_not_in" in rule and (ch.kind not in ("added", "changed")
                                       or new in [str(v).lower() for v in _globs(rule["value_not_in"])]):
            return False
        if "pattern" in rule and not re.search(rule["pattern"], ch.line or ch.new or ch.old, re.I):
            return False
        for fld, rx in (rule.get("fields") or {}).items():
            if not re.fullmatch(rx, str(ch.fields.get(fld, "")).strip(), re.I):
                return False
        if "field_changed" in rule:
            if not any(ch.fields.get(f) != ch.old_fields.get(f) for f in _globs(rule["field_changed"])):
                return False
        if "only_fields_changed" in rule:
            diff = {f for f in set(ch.fields) | set(ch.old_fields) if ch.fields.get(f) != ch.old_fields.get(f)}
            if not diff or not diff <= set(_globs(rule["only_fields_changed"])):
                return False
        return True

    def score(self, path: str, ch: Change, use_rules: bool = True) -> Change:
        if ch.tier is not None:               # pre-scored (e.g. metadata)
            return ch
        best, ids, attack, pci = None, [], [], []
        if use_rules:
            for r in self.rules:
                if self._match(r, path, ch):
                    t = SEV_TO_TIER[r["severity"]]
                    if best is None or t > best:
                        best = t
                    ids.append(r.get("id", "?")); attack += _globs(r.get("attack")); pci += _globs(r.get("pci"))
        if best is None:
            sev = BUILTIN_DEFAULT.get(ch.kind)
            if sev is None:
                sev = "medium"
                for d in self.defaults:
                    if any(fnmatch.fnmatchcase(path, g) for g in _globs(d["file"])):
                        sev = d["severity"]; break
            best = SEV_TO_TIER[sev]; ids = ids or ["default"]
        if not use_rules:
            best = max(best, ALERT)
        best = max(best, FLOORS.get(ch.kind, 0))
        ch.tier, ch.severity = best, TIER_TO_SEV[best]
        ch.rule_ids = sorted(set(ids)); ch.attack = sorted(set(attack)); ch.pci = sorted(set(pci))
        return ch
