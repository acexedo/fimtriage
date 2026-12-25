"""A made-up computer to try the tool on. The files and the tricks are the ones the experiments use, and the real engine judges
them. It runs in the browser (through WebAssembly) and from `python -m fimtriage ui --demo`."""
from __future__ import annotations

import os
import random
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(os.path.dirname(HERE), "experiments"), os.path.dirname(HERE)]

import scenarios as sc
from fixtures import BASE, EXTRA_DIRS
from fimtriage.desk import Desk
from fimtriage.model import TIER_NAMES
from fimtriage.provenance import ManifestProvenance
from fimtriage.store import Store, sha256, snapshot_tree
from fimtriage.triage import Obj, scan_candidates, seal

KEY = b"only a demonstration"
_rng = random.Random(7)
blob = lambda n: b"\x7fELF" + bytes(_rng.getrandbits(8) for _ in range(n))
UPDATED = ([f"usr/bin/{n}" for n in "bash cat cp curl date df du find git grep gzip head less mount mv openssl passwd ps rm rsync scp sed sort ssh "
            "su sudo systemctl tail tar top umount vi wget xz".split()] +
           [f"usr/lib/x86_64-linux-gnu/{n}" for n in "libc.so.6 libcrypt.so.1 libcrypto.so.3 libcurl.so.4 libexpat.so.1 libgcrypt.so.20 "
            "liblzma.so.5 libm.so.6 libnss_files.so.2 libpam.so.0 libpcre2-8.so.0 libresolv.so.2 libselinux.so.1 libssl.so.3 "
            "libsystemd.so.0 libz.so.1 libzstd.so.1".split()])
BINS = {p: (blob(48), blob(52)) for p in UPDATED}
PKG = {"usr/bin/ls": sc.LS_V2, "usr/bin/dpkg": sc.DPKG_V2, "etc/pam.d/sudo": sc.PAM_SUDO_V2.encode(), **{p: b for p, (_, b) in BINS.items()}}

# what happened on the made-up night: scenario ids from the experiments
NIGHT = ["M03", "E01", "M05", "B33", "B34", "B13", "B14", "B10", "B11", "B27", "B28", "B20", "B21", "B25", "B15", "B08"]

# id -> (file, what it is in plain words)
SSH, SUDO, PY, SH = "etc/ssh/sshd_config", "etc/sudoers", "opt/app/monitor.py", "usr/local/bin/backup.sh"
ROOTKEYS, SYS = "root/.ssh/authorized_keys", "etc/sysctl.conf"
TRICKS = {
    "M07": (SSH, "Let root log in with a password"), "E05": (SSH, "The same, in odd capitals"), "E06": (SSH, "The same, in quotes"),
    "E04": (SSH, "The same, with an equals sign"), "E07": (SSH, "The same, with tabs and stray spaces"),
    "M19": (SSH, "Let only root use a password"), "E08": (SSH, "Move one line so it means something else"),
    "E10": (SSH, "Swap one letter for a lookalike"), "E12": (SSH, "Add a comment, then uncomment it later"),
    "E13": (SSH, "Creep there in three small edits"), "E14": (SSH, "Hide behind a broken character"),
    "E16": (SSH, "Bury it under 3 MB of comments"), "E21": (SSH, "Load settings from another file"),
    "E24": (SSH, "Let anyone edit the file"), "M11": (SSH, "Change it, then doctor the tool's own records"),
    "B01": (SSH, "Add a comment"), "B02": (SSH, "Change the spacing"), "B03": (SSH, "Delete a commented line"), "B18": (SSH, "Save without changing anything"),
    "B17": (SSH, "Leave and remove a temporary file"), "B20": (SSH, "Shorten a timeout"), "B26": (SSH, "Block root logins fully"),
    "B24": (SSH, "Tighten the permissions"), "B32": (SSH, "Allow one more user in"), "B19": (SSH, "Leave a backup copy beside it"),
    "E01": (SUDO, "Hide a command in what looks like a comment"), "E02": (SUDO, "Hide an admin in what looks like a comment"),
    "M02": (SUDO, "Add an admin who needs no password"), "E19": (SUDO, "The same, split over two lines"), "E15": (SUDO, "Break the text encoding"),
    "B09": (SUDO, "Add a comment"), "B35": (SUDO, "Let the ops team restart the app"),
    "M03": ("etc/passwd", "Add a second root account"), "B22": ("etc/passwd", "Change a person's full name"), "B30": ("etc/passwd", "Add an ordinary user"),
    "M21": ("etc/shadow", "Replace root's password"), "B23": ("etc/shadow", "Change only a password's date"), "M22": ("etc/group", "Put a stranger in the admin group"),
    "M05": ("etc/cron.d/.sys-update", "Add a hidden job that runs every minute"), "E23": ("etc/cron.d/backup", "Slip a job in after a fake comment"),
    "B10": ("etc/cron.d/backup", "Add a comment and spacing"), "B31": ("etc/cron.d/reports", "Add a weekly report job"), "B25": ("etc/crontab", "Change who gets the emails"),
    "M01": (ROOTKEYS, "Add your own key for root"), "B11": (ROOTKEYS, "Rename a key"),
    "M17": ("home/alice/.ssh/authorized_keys", "Replace the file with a link to yours"), "E22": ("home/alice/.ssh/authorized_keys", "Hide a key behind a decoy"),
    "M06": ("etc/pam.d/sshd", "Accept every login"), "B13": ("etc/pam.d/sshd", "Add a comment"), "B28": ("etc/pam.d/sudo", "Update it from its package"),
    "M12": (PY, "Download and run something"), "E09": (PY, "Hide a character that reverses text"), "E11": (PY, "Move one line left so it always runs"),
    "E11b": (PY, "Change only the indentation"), "E18": (PY, "Run it with another program"), "B06": (PY, "Add comments"), "B07": (PY, "Reformat it"),
    "B15": (PY, "Reword its description"), "B36": (PY, "Change a timeout"),
    "M13": (SH, "Open a way in from outside"), "E03": (SH, "Hide a pipe behind a hash sign"), "E17": (SH, "Run it with another program"),
    "B08": (SH, "Edit the comments"), "B16": (SH, "Save it from Windows"), "E20": ("opt/app/deploy.sh", "Hide a job in a block of text"),
    "M20": (SYS, "Run your program when anything crashes"), "B04": (SYS, "Put the lines in another order"), "B05": (SYS, "Add comments"), "B21": (SYS, "Tune the memory"),
    "M18": ("etc/hosts", "Point updates at your own server"), "B12": ("etc/hosts", "Add a comment"), "B33": ("etc/hosts", "Name a new server"),
    "B34": ("etc/resolv.conf", "Switch the name server"), "M15": ("etc/apt/sources.list", "Trust your own software source"), "B14": ("etc/apt/sources.list", "Add a comment"),
    "B38": ("etc/apt/sources.list.d/vendor.list", "Add a vendor's software source"), "B37": ("etc/myapp.conf", "Add settings for a new app"),
    "M04": ("etc/ld.so.preload", "Load your code into every program"), "M14": ("usr/bin/ls", "Replace a program with a fake"), "M16": ("usr/bin/ls", "Let a program run as root"),
    "B27": ("usr/bin/ls", "Update it from its package"), "B29": ("usr/bin/dpkg", "Update three packages"), "M23": ("usr/bin/ls", "Hide a new root account behind an update"),
    "M08": ("etc/tripwire/twpol.txt", "Tell Tripwire to skip a folder"), "M09": ("var/lib/tripwire/vm.twd", "Overwrite Tripwire's database"),
    "M10": ("etc/fimtriage/rules.yaml", "Rewrite this tool's own rules"),
}
BY_ID = {s.id: s for s in sc.S}


class Machine:
    def __init__(self, base: str, rules: str | None = None):
        self.base, self.src = base, rules or os.path.join(os.path.dirname(HERE), "rules.yaml")

    def _fresh(self, name: str, more: bool) -> tuple[sc.R, Desk]:
        root, store = os.path.join(self.base, name), os.path.join(self.base, name + "-store")
        for d in (root, store):
            shutil.rmtree(d, ignore_errors=True)
        r = sc.R(root)
        for rel, (content, mode) in BASE.items():
            r.wr(rel, content, mode)
        for d in EXTRA_DIRS:
            os.makedirs(r.p(d), exist_ok=True)
        if more:
            for rel, (old, _) in BINS.items():
                r.wr(rel, old, 0o755)
        with open(self.src, "rb") as f:
            r.wr("etc/fimtriage/rules.yaml", f.read(), 0o644)
        rules = r.p("etc/fimtriage/rules.yaml")
        s = Store(store, KEY)
        snapshot_tree(s, [root])
        seal(s, rules)
        prov = ManifestProvenance({r.p(p): sha256(b) for p, b in PKG.items()})
        return r, Desk(store, KEY, rules, provenance=prov, root=root, name="web-01")

    def night(self) -> Desk:
        r, desk = self._fresh("night", True)
        for i in NIGHT:
            for step in BY_ID[i].steps:
                step(r)
        for rel, (_, new) in BINS.items():
            r.wr(rel, new, 0o755)
        desk.check()
        return desk

    # ---- a clean copy of the computer for every attempt
    def files(self) -> dict:
        r, _ = self._fresh("lab", False)
        out = {}
        for rel in list(BASE) + ["etc/fimtriage/rules.yaml"]:
            data = open(r.p(rel), "rb").read()
            out["/" + rel] = None if data[:4] == b"\x7fELF" else data.decode()
        return {"files": out, "tricks": [{"id": i, "path": "/" + rel, "say": say, "bad": BY_ID[i].label != "benign"} for i, (rel, say) in TRICKS.items()]}

    def _judge(self, desk: Desk) -> list:
        eng = desk._engine()
        evs = [e for e in eng.triage([Obj(o.kind, o.path) for o in scan_candidates(eng.store)]) if not os.path.isdir(e.path) or os.path.islink(e.path)]
        return [dict(e.to_dict(), path=desk._short(e.path), kind=e.tw_kind, reasons=[desk._short(x) for x in e.reasons], done="") for e in evs]

    def edit(self, path: str, text: str) -> dict:
        r, desk = self._fresh("lab", False)
        r.wr(path.lstrip("/"), text)
        return {"steps": [self._judge(desk)]}

    def trick(self, id: str) -> dict:
        r, desk = self._fresh("lab", False)
        s, steps, before = BY_ID[id], [], {}
        for n, step in enumerate(s.steps):
            step(r)
            if s.tamper_store and n == len(s.steps) - 1:
                s.tamper_store(desk.dir)
            steps.append(self._judge(desk))
        path = TRICKS[id][0]
        out = {"steps": steps, "path": "/" + path, "text": None, "link": ""}
        p = r.p(path)
        if os.path.islink(p):
            out["link"] = desk._short(os.readlink(p))
        elif os.path.isfile(p):
            data = open(p, "rb").read()
            if data[:4] != b"\x7fELF" and len(data) < 400_000:
                out["text"] = data.decode("utf-8", "backslashreplace")
        return out
