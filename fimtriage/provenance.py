"""Tier 0: package provenance. If the new bytes match what the package manager says is installed, accept."""
from __future__ import annotations
import glob
import hashlib
import json
import os
import re
import subprocess


class ManifestProvenance:
    """Generic: a trusted {path: sha256} manifest (e.g. exported & signed from a package/repo build)."""
    def __init__(self, manifest: dict | str):
        if isinstance(manifest, str):
            with open(manifest) as f:
                manifest = json.load(f)
        self.m = manifest

    def verify(self, path, data):
        want = self.m.get(path)
        if want and hashlib.sha256(data).hexdigest() == want:
            return {"source": "manifest", "algo": "sha256"}
        return None


class DpkgProvenance:
    """Debian/Ubuntu: compares against /var/lib/dpkg/info/<pkg>.md5sums and dpkg's recorded conffile md5s.
    NOTE: md5 only; this is weaker evidence than rpm's sha256 (see report, Limitations)."""
    def __init__(self):
        self._conf = None
        self._sums = {}

    def _conffiles(self):
        if self._conf is None:
            self._conf = {}
            try:
                with open("/var/lib/dpkg/status", errors="replace") as f:
                    txt = f.read()
            except OSError:
                return self._conf
            for blk in txt.split("\n\n"):
                m = re.search(r"^Package: (\S+)", blk, re.M)
                if "Conffiles:" in blk and m:
                    for ln in blk.split("Conffiles:")[1].split("\n")[1:]:
                        if not ln.startswith(" "):
                            break
                        p = ln.split()
                        if len(p) >= 2:
                            self._conf[p[0]] = (m.group(1), p[1])
        return self._conf

    def _md5sums(self, pkg):
        if pkg not in self._sums:
            d = {}
            for f in glob.glob(f"/var/lib/dpkg/info/{pkg}.md5sums") + glob.glob(f"/var/lib/dpkg/info/{pkg}:*.md5sums"):
                with open(f, errors="replace") as fh:
                  for ln in fh:
                    p = ln.strip().split(None, 1)
                    if len(p) == 2:
                        d["/" + p[1]] = p[0]
            self._sums[pkg] = d
        return self._sums[pkg]

    def verify(self, path, data):
        md5 = hashlib.md5(data).hexdigest()
        c = self._conffiles().get(path)
        if c and c[1] == md5:
            return {"source": "dpkg-conffile", "package": c[0], "algo": "md5"}
        try:
            out = subprocess.run(["dpkg-query", "-S", path], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        for ln in out.splitlines():
            if ": " not in ln:
                continue
            pkgs, _, p = ln.partition(": ")
            if p.strip() != path:
                continue
            for pkg in [x.strip() for x in pkgs.split(",")]:
                if self._md5sums(pkg).get(path) == md5:
                    return {"source": "dpkg-md5sums", "package": pkg, "algo": "md5"}
        return None


class RpmProvenance:
    """RHEL/Fedora: `rpm -Vf` digest check (rpm records SHA-256). Implemented but NOT tested in this project."""
    def verify(self, path, data):
        try:
            r = subprocess.run(["rpm", "-Vf", "--nomtime", "--nomode", "--nouser", "--nogroup", "--nocaps",
                                "--nolinkto", "--nodeps", "--noscripts", path],
                               capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            return None
        if r.returncode == 0 and not r.stdout.strip():
            return {"source": "rpm -V", "algo": "sha256"}
        for ln in r.stdout.splitlines():
            if ln.endswith(path) and len(ln) > 3 and ln[2] != "5":
                return {"source": "rpm -V", "algo": "sha256"}
        return None


class Chain:
    def __init__(self, *ps):
        self.ps = ps

    def verify(self, path, data):
        for p in self.ps:
            v = p.verify(path, data)
            if v:
                return v
        return None
