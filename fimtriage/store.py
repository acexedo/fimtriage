"""Signed, content-addressed snapshot store (Tripwire keeps hashes only; we need the old bytes to diff)."""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import stat
import time

from .canon import MAX_BYTES, is_binary


class TamperError(Exception):
    pass


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def meta_of(st, link: str | None = None) -> dict:
    t = "symlink" if stat.S_ISLNK(st.st_mode) else "dir" if stat.S_ISDIR(st.st_mode) else \
        "file" if stat.S_ISREG(st.st_mode) else "special"
    m = {"type": t, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size}
    if link is not None:
        m["link"] = link
    return m


def read_nofollow(path: str):
    """Open without following symlinks and confirm we read the same inode lstat saw (TOCTOU guard)."""
    st0 = os.lstat(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    try:
        st1 = os.fstat(fd)
        if (st0.st_ino, st0.st_dev) != (st1.st_ino, st1.st_dev):
            raise TamperError("file replaced between lstat and open")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    return st1, data


class Store:
    def __init__(self, root: str, key: bytes):
        self.root, self.key = root, key
        self.entries: dict = {}
        self.monitored: list = []
        self.valid = True
        self.reason = ""
        os.makedirs(os.path.join(root, "objects"), exist_ok=True)

    # ---- index
    def _sig(self, payload: dict) -> str:
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return hmac.new(self.key, blob, hashlib.sha256).hexdigest()

    @property
    def _ipath(self):
        return os.path.join(self.root, "index.json")

    def load(self):
        try:
            with open(self._ipath) as f:
                doc = json.load(f)
        except (OSError, ValueError):
            self.valid, self.reason = False, "snapshot index missing or unreadable"
            return self
        payload = {"entries": doc.get("entries", {}), "monitored": doc.get("monitored", [])}
        if not hmac.compare_digest(doc.get("sig", ""), self._sig(payload)):
            self.valid, self.reason = False, "snapshot index signature mismatch"
        self.entries, self.monitored = payload["entries"], payload["monitored"]
        return self

    def save(self):
        payload = {"entries": self.entries, "monitored": self.monitored}
        doc = dict(payload, sig=self._sig(payload), saved=time.time())
        tmp = self._ipath + ".tmp"
        with open(tmp, "w") as f:
            json.dump(doc, f)
        os.replace(tmp, self._ipath)

    # ---- objects
    def _opath(self, h: str) -> str:
        return os.path.join(self.root, "objects", h[:2], h[2:])

    def put(self, path: str, data: bytes | None, meta: dict, keep_binary: bool = False):
        e = dict(meta)
        if data is not None:
            e["sha256"] = sha256(data)
            if keep_binary or not is_binary(data):
                p = self._opath(e["sha256"])
                if not os.path.exists(p):
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "wb") as f:
                        f.write(data)
                e["stored"] = True
        self.entries[path] = e

    def get(self, path: str):
        e = self.entries.get(path)
        if not e or not e.get("stored"):
            return None
        try:
            with open(self._opath(e["sha256"]), "rb") as f:
                data = f.read()
        except OSError as ex:
            raise TamperError(f"snapshot object missing for {path}") from ex
        if sha256(data) != e["sha256"]:
            raise TamperError(f"snapshot object corrupted/tampered for {path}")
        return data

    def blob(self, h: str) -> bytes | None:
        """An earlier version by its hash, if it was kept and is still intact."""
        try:
            with open(self._opath(h), "rb") as f:
                data = f.read()
        except OSError:
            return None
        return data if h and sha256(data) == h else None

    def entry(self, path):
        return self.entries.get(path)

    def remove(self, path):
        self.entries.pop(path, None)

    def disk_bytes(self) -> int:
        tot = 0
        for d, _, fs in os.walk(self.root):
            for f in fs:
                tot += os.path.getsize(os.path.join(d, f))
        return tot


def snapshot_tree(store: Store, paths: list[str], keep_binary=False):
    """Baseline: record every file/dir/symlink under the given paths."""
    store.monitored = sorted(set(store.monitored) | set(paths))
    for top in paths:
        for d, dirs, files in os.walk(top, followlinks=False):
            for name in dirs + files:
                p = os.path.join(d, name)
                _snap_one(store, p, keep_binary)
            _snap_one(store, d, keep_binary)
    store.save()


def _snap_one(store: Store, p: str, keep_binary: bool):
    try:
        st = os.lstat(p)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        store.put(p, None, meta_of(st, os.readlink(p)))
    elif stat.S_ISREG(st.st_mode):
        try:
            _, data = read_nofollow(p)
        except (OSError, TamperError):
            return
        store.put(p, data if len(data) <= MAX_BYTES else None, meta_of(st), keep_binary)
    else:
        store.put(p, None, meta_of(st))
