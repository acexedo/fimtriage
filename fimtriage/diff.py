"""Typed semantic diff between two canonical record lists."""
from __future__ import annotations
from collections import Counter
from .model import Change, Rec


def _filtered(seq, common: Counter):
    c, out = Counter(common), []
    for r in seq:
        if c[r] > 0:
            out.append(r); c[r] -= 1
    return out


def diff_records(old: list[Rec], new: list[Rec], order_sensitive: bool) -> list[Change]:
    co, cn = Counter(old), Counter(new)
    removed, added = list((co - cn).elements()), list((cn - co).elements())
    changes: list[Change] = []
    for a in added:
        match = next((r for r in removed if r.key == a.key), None)
        if match is not None:
            removed.remove(match)
            changes.append(Change("changed", a.key, match.value, a.value, a.line, a.fdict(), match.fdict()))
        else:
            changes.append(Change("added", a.key, "", a.value, a.line, a.fdict()))
    for r in removed:
        changes.append(Change("removed", r.key, r.value, "", r.line, {}, r.fdict()))
    common = co & cn
    if _filtered(old, common) != _filtered(new, common):
        dup = any(v > 1 for v in Counter(r.key for r in new).values())
        if order_sensitive or dup:
            changes.append(Change("reordered", detail="records moved; order is significant for this file type"))
    return changes


def diff_python(old, new) -> list[Change]:
    """old/new: PyCanon (old may be None for a brand-new file)."""
    changes: list[Change] = []
    orec = {r.key: r.value for r in (old.records if old else [])}
    nrec = {r.key: r.value for r in new.records}
    for k in sorted(set(orec) | set(nrec)):
        if orec.get(k) != nrec.get(k):
            changes.append(Change("shebang_changed", k, orec.get(k, ""), nrec.get(k, ""),
                                  detail="interpreter/encoding directive (looks like a comment, is not)"))
    if old is not None and old.full == new.full:
        return changes
    if old is not None and old.nodoc == new.nodoc:
        changes.append(Change("docstring_only", detail="only docstrings changed"))
        return changes
    ot = dict(old.toplevel) if old else {}
    nt = dict(new.toplevel)
    names = sorted({n for n in set(ot) | set(nt) if ot.get(n) != nt.get(n)})
    changes.append(Change("ast_changed", key=",".join(names)[:120], detail="executable code changed"))
    base = old.dangerous if old else Counter()
    for name, cnt in (new.dangerous - base).items():
        changes.append(Change("dangerous_construct", key=name, new=name, line=name,
                              detail=f"{cnt} new call(s) to {name}"))
    return changes
