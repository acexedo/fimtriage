"""Parse the output of `twprint -m r --twrfile REPORT -t 4` (Open Source Tripwire 2.4.x)."""
from __future__ import annotations
import re
import subprocess
from dataclasses import dataclass, field


@dataclass
class TwObject:
    kind: str                      # added | removed | modified
    path: str
    changed: dict = field(default_factory=dict)   # property -> (expected, observed) for '*' lines


_HDR = re.compile(r"^(Added|Removed|Modified) object name:\s+(.+?)\s*$")
_PROP = re.compile(r"^\*\s+(.+?)\s{2,}(.+?)\s{2,}(.+?)\s*$")


def parse_twprint(text: str) -> list[TwObject]:
    out, cur = [], None
    for line in text.splitlines():
        m = _HDR.match(line)
        if m:
            cur = TwObject(m.group(1).lower(), m.group(2)); out.append(cur); continue
        if cur is not None:
            p = _PROP.match(line)
            if p:
                cur.changed[p.group(1)] = (p.group(2), p.group(3))
    return out


def run_twprint(twr: str, cfg: str = "/etc/tripwire/tw.cfg", binary: str = "twprint") -> list[TwObject]:
    r = subprocess.run([binary, "-m", "r", "--twrfile", twr, "-c", cfg, "-t", "4"],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"twprint failed: {r.stderr.strip()[:300]}")
    return parse_twprint(r.stdout)
