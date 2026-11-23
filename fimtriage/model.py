from __future__ import annotations
from dataclasses import dataclass, field

SUPPRESS, DIGEST, ALERT, CRITICAL = 0, 1, 2, 3
TIER_NAMES = ("suppress", "digest", "alert", "critical")
SEV_TO_TIER = {"info": 0, "suppress": 0, "low": 1, "medium": 2, "high": 2, "critical": 3}
TIER_TO_SEV = {0: "info", 1: "low", 2: "high", 3: "critical"}


class ParseError(Exception):
    """Raised when a file cannot be confidently parsed. Callers must fail closed (escalate)."""


@dataclass(frozen=True)
class Rec:
    """One canonical, order-preserving record of a file (a directive, a passwd line, a statement...)."""
    key: str
    value: str
    line: str = field(default="", compare=False)
    fields: tuple = ()

    def fdict(self) -> dict:
        return dict(self.fields)


@dataclass
class Change:
    """A typed semantic change between two canonical forms."""
    kind: str
    key: str = ""
    old: str = ""
    new: str = ""
    line: str = ""
    fields: dict = field(default_factory=dict)
    old_fields: dict = field(default_factory=dict)
    detail: str = ""
    tier: int | None = None
    severity: str = ""
    rule_ids: list = field(default_factory=list)
    attack: list = field(default_factory=list)
    pci: list = field(default_factory=list)

    def describe(self) -> str:
        bits = [self.kind]
        if self.key:
            bits.append(self.key)
        if self.old or self.new:
            o = self.old if len(self.old) < 60 else self.old[:57] + "..."
            n = self.new if len(self.new) < 60 else self.new[:57] + "..."
            bits.append(f"{o!r} -> {n!r}" if self.old else f"+{n!r}")
        if self.detail:
            bits.append(f"({self.detail})")
        return " ".join(bits)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "key": self.key, "old": self.old[:200], "new": self.new[:200],
                "detail": self.detail, "severity": self.severity, "tier": TIER_NAMES[self.tier or 0],
                "rules": self.rule_ids, "attack": self.attack, "pci": self.pci}
