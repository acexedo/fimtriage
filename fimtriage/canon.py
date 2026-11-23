"""Tier 1: file-type-specific canonicalization.

Design rules (all deliberate, all fail-closed):
  * Only characters that are *provably* insignificant are dropped (full-line comments where the target
    program really ignores them, blank lines, space/tab runs outside quotes).
  * Trailing "inline comments" are KEPT in values unless the grammar guarantees they are comments.
  * Lines that merely look like comments but are interpreted (sudoers #include/#includedir/#<uid>,
    shebang, python coding cookie) are kept as active records.
  * Anything we cannot parse raises ParseError, and the caller escalates.
"""
from __future__ import annotations

import ast
import fnmatch
import re
import shlex
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

from .model import ParseError, Rec

MAX_BYTES = 2 * 1024 * 1024

# ---------------------------------------------------------------- type detection
_PATTERNS = [
    ("sshd", ["*/sshd_config", "*/sshd_config.d/*"]),
    ("sysctl", ["*/sysctl.conf", "*/sysctl.d/*.conf"]),
    ("sudoers", ["*/sudoers", "*/sudoers.d/*"]),
    ("passwd", ["*/etc/passwd"]),
    ("group", ["*/etc/group"]),
    ("shadow", ["*/etc/shadow"]),
    ("crontab", ["*/etc/crontab", "*/cron.d/*", "*/spool/cron/*", "*/spool/cron/crontabs/*"]),
    ("authkeys", ["*/authorized_keys", "*/authorized_keys2"]),
    ("pam", ["*/pam.d/*"]),
    ("raw", ["*/ld.so.preload"]),
    ("lines", ["*/etc/hosts", "*/etc/resolv.conf", "*/etc/fstab", "*/sources.list", "*/sources.list.d/*",
               "*/etc/shells", "*/ld.so.conf", "*/ld.so.conf.d/*", "*/etc/hosts.allow", "*/etc/hosts.deny"]),
    ("python", ["*.py"]),
    ("shell", ["*.sh", "*.bash"]),
]
CONFIG_CLASS = {"sshd", "sysctl", "sudoers", "passwd", "group", "shadow", "crontab", "authkeys", "pam",
                "raw", "lines"}
ORDER_SENSITIVE = {"sshd": True, "sysctl": False, "sudoers": True, "passwd": True, "group": True,
                   "shadow": True, "crontab": False, "authkeys": False, "pam": True, "raw": True,
                   "lines": True, "shell": True}


def is_binary(data: bytes) -> bool:
    return data[:4] == b"\x7fELF" or b"\x00" in data[:8192]


def detect(path: str, data: bytes) -> str:
    """Return a parser name, 'binary', or 'unknown'."""
    for name, globs in _PATTERNS:
        if any(fnmatch.fnmatchcase(path, g) for g in globs):
            if name in ("python", "shell") and is_binary(data):
                return "binary"
            return name
    if is_binary(data):
        return "binary"
    if data.startswith(b"#!"):
        first = data.split(b"\n", 1)[0]
        if re.search(rb"python", first):
            return "python"
        if re.search(rb"\b(ba|da|z)?sh\b", first):
            return "shell"
    return "unknown"


# ---------------------------------------------------------------- helpers
def _decode(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ParseError(f"invalid UTF-8: {e}") from e
    if "\x00" in text:
        raise ParseError("NUL byte in text file")
    return text.replace("\r\n", "\n")


def collapse_ws(s: str) -> str:
    """Collapse runs of space/tab outside quotes to one space; strip ends. Quote-aware, ASCII-only."""
    out, q, i = [], None, 0
    while i < len(s):
        c = s[i]
        if q:
            out.append(c)
            if c == "\\" and q == '"' and i + 1 < len(s):
                out.append(s[i + 1]); i += 1
            elif c == q:
                q = None
        elif c in "'\"":
            q = c; out.append(c)
        elif c == "\\" and i + 1 < len(s):
            out.append(c); out.append(s[i + 1]); i += 1
        elif c in " \t":
            if out and out[-1] != " ":
                out.append(" ")
        else:
            out.append(c)
        i += 1
    return "".join(out).strip(" ")


def _tokens_requote(val: str) -> str:
    """Unquote then re-quote tokens so that "yes" == yes but "a b" != a b (argument boundaries preserved)."""
    try:
        toks = shlex.split(val, posix=True)
    except ValueError:
        return collapse_ws(val)
    return " ".join(shlex.quote(t) for t in toks)


def _join_continuations(lines: list[str]) -> list[str]:
    """Join backslash-newline continuations, but never continue *across* a comment line
    (if the consumer would continue it, we only over-report)."""
    out, cur = [], None
    for ln in lines:
        s = ln.lstrip(" \t")
        if cur is None:
            if s.startswith("#"):
                out.append(ln); continue
            cur = ln
        else:
            cur += ln
        if cur.endswith("\\"):
            cur = cur[:-1]
        else:
            out.append(cur); cur = None
    if cur is not None:
        out.append(cur)
    return out


# ---------------------------------------------------------------- config parsers
_SSHD_RE = re.compile(r"^([^ \t=]+)(?:[ \t]*=[ \t]*|[ \t]+)(.*)$")


def parse_sshd(text: str) -> list[Rec]:
    recs = []
    for raw in text.split("\n"):
        s = raw.strip(" \t")
        if not s or s.startswith("#"):
            continue
        m = _SSHD_RE.match(s)
        key, val = (m.group(1).lower(), _tokens_requote(m.group(2))) if m else (s.lower(), "")
        recs.append(Rec(key, val, f"{key} {val}".strip()))
    return recs


def parse_sysctl(text: str) -> list[Rec]:
    recs = []
    for raw in text.split("\n"):
        s = raw.strip(" \t")
        if not s or s[0] in "#;":
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            k, v = k.strip(" \t"), collapse_ws(v)
        else:
            k, v = s, ""
        recs.append(Rec(k, v, f"{k} = {v}"))
    return recs


_SUDO_ACTIVE_COMMENT = re.compile(r"^#(include|includedir)([ \t]|$)|^#[0-9]")


def parse_sudoers(text: str) -> list[Rec]:
    recs = []
    for raw in _join_continuations(text.split("\n")):
        s = raw.strip(" \t")
        if not s:
            continue
        if s.startswith("#") and not _SUDO_ACTIVE_COMMENT.match(s):
            continue                      # genuine comment
        line = collapse_ws(s)             # trailing "# ..." is deliberately kept
        recs.append(Rec(line.split(" ", 1)[0], line, line))
    return recs


_SCHEMAS = {
    "passwd": ["name", "pw", "uid", "gid", "gecos", "home", "shell"],
    "group": ["name", "pw", "gid", "members"],
    "shadow": ["name", "hash", "lastchg", "min", "max", "warn", "inactive", "expire", "flag"],
}


def parse_colon(text: str, kind: str) -> list[Rec]:
    names = _SCHEMAS[kind]
    recs = []
    for raw in text.split("\n"):
        if not raw.strip(" \t"):
            continue
        parts = raw.split(":")
        if len(parts) != len(names):
            raise ParseError(f"{kind}: expected {len(names)} fields, got {len(parts)}: {raw[:40]!r}")
        recs.append(Rec(parts[0], raw, raw, tuple(zip(names, parts))))
    return recs


def parse_crontab(text: str, path: str) -> list[Rec]:
    user_field = path.endswith("/crontab") or "/cron.d/" in path
    recs = []
    for raw in text.split("\n"):
        s = raw.strip(" \t")
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(.*)$", s)
        if m:
            recs.append(Rec("env:" + m.group(1), m.group(2).strip(" \t"), s)); continue
        n = (1 if s.startswith("@") else 5) + (1 if user_field else 0)
        parts = re.split(r"[ \t]+", s, maxsplit=n)
        if len(parts) <= n:
            recs.append(Rec("job", s, s)); continue
        line = " ".join(parts[:n]) + " " + parts[n]
        recs.append(Rec("job", line, line))
    return recs


_KEYTYPE = re.compile(r"^(ssh-[a-z0-9@.\-]+|ecdsa-sha2-[a-z0-9\-]+|sk-[a-z0-9@.\-]+)$")


def _quote_split(s: str) -> list[str]:
    toks, cur, q = [], [], None
    for c in s:
        if q:
            cur.append(c)
            if c == q:
                q = None
        elif c == '"':
            q = c; cur.append(c)
        elif c in " \t":
            if cur:
                toks.append("".join(cur)); cur = []
        else:
            cur.append(c)
    if q:
        raise ParseError("authorized_keys: unterminated quote")
    if cur:
        toks.append("".join(cur))
    return toks


def parse_authkeys(text: str) -> list[Rec]:
    recs = []
    for raw in text.split("\n"):
        s = raw.strip(" \t")
        if not s or s.startswith("#"):
            continue
        try:
            t = _quote_split(s)
        except ParseError:
            recs.append(Rec("unparsed:" + s, s, s)); continue
        opts = ""
        if t and not _KEYTYPE.match(t[0]) and len(t) > 1 and _KEYTYPE.match(t[1]):
            opts, t = t[0], t[1:]
        if len(t) >= 2 and _KEYTYPE.match(t[0]):
            val = " ".join(x for x in (opts, t[0], t[1]) if x)       # trailing comment is insignificant
            recs.append(Rec(t[0] + " " + t[1], val, val))
        else:
            recs.append(Rec("unparsed:" + s, s, s))
    return recs


def parse_pam(text: str) -> list[Rec]:
    recs = []
    for raw in _join_continuations(text.split("\n")):
        s = raw.strip(" \t")
        if not s or s.startswith("#"):
            continue
        line = collapse_ws(s)
        recs.append(Rec(line.split(" ", 1)[0], line, line))
    return recs


def parse_lines(text: str) -> list[Rec]:
    recs = []
    for raw in text.split("\n"):
        s = raw.strip(" \t")
        if not s or s[0] in "#;":
            continue
        line = collapse_ws(s)
        recs.append(Rec(line.split(" ", 1)[0], line, line))
    return recs


def parse_raw(text: str) -> list[Rec]:
    """No cosmetic suppression at all (used where we are not sure what the consumer ignores)."""
    return [Rec("line", ln, ln) for ln in text.split("\n")]


# ---------------------------------------------------------------- shell
_HEREDOC = re.compile(r"(?<!<)<<(-?)[ \t]*(?:'([^']+)'|\"([^\"]+)\"|\\?([A-Za-z_][A-Za-z0-9_]*))")
_META = set(";&|()<>")


def parse_shell(text: str) -> list[Rec]:
    """Own scanner instead of shlex: in a shell, '#' starts a comment only at the START of a word.
    (shlex treats a mid-word '#' as a comment, which would let `curl x#|sh` hide its payload.)
    A '#' is only dropped as a comment when quotes are balanced and we are not inside $( ), ( ) or backticks."""
    n, i = len(text), 0
    recs: list[Rec] = []
    if text.startswith("#!"):
        j = text.find("\n"); j = n if j < 0 else j
        recs.append(Rec("shebang", text[:j].rstrip(" \t"), text[:j]))
        i = min(j + 1, n)
    buf: list[str] = []
    state, prev, depth, bt = None, "\n", 0, 0

    def finish(body: str = ""):
        nonlocal buf, depth, bt
        line = "".join(buf).strip(" ")
        buf, depth, bt = [], 0, 0
        if line or body:
            val = line + ("\n<<heredoc>>\n" + body if body else "")
            recs.append(Rec(line.split(" ", 1)[0] if line else "", val, val))

    while i < n:
        c = text[i]
        if state is None:
            if c == "\\":
                if i + 1 < n and text[i + 1] == "\n":
                    i += 2; continue
                buf.append(text[i:i + 2]); prev = text[i + 1] if i + 1 < n else c; i += 2; continue
            if c == "#" and (prev in " \t\n" or prev in _META) and depth == 0 and bt % 2 == 0:
                j = text.find("\n", i); i = n if j < 0 else j; continue
            if c in "'\"":
                state = c; buf.append(c); prev = c; i += 1; continue
            if c == "$" and i + 1 < n and text[i + 1] == "'":
                state = "$'"; buf.append("$'"); prev = "'"; i += 2; continue
            if c == "\n":
                line = "".join(buf)
                docs = _HEREDOC.findall(line)
                i += 1
                body_parts = []
                for dash, d1, d2, d3 in docs:
                    delim = d1 or d2 or d3
                    body = []
                    while True:
                        if i > n:
                            raise ParseError(f"unterminated here-doc {delim!r}")
                        j = text.find("\n", i); j2 = n if j < 0 else j
                        ln = text[i:j2]
                        at_eof = j < 0
                        i = j2 + 1
                        if (ln.lstrip("\t") if dash else ln) == delim:
                            break
                        body.append(ln)
                        if at_eof:
                            raise ParseError(f"unterminated here-doc {delim!r}")
                    body_parts.append("\n".join(body))
                finish("\n--\n".join(body_parts) if docs else "")
                prev = "\n"; continue
            if c in " \t":
                if buf and buf[-1] != " ":
                    buf.append(" ")
                prev = c; i += 1; continue
            if c == "`":
                bt += 1
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            buf.append(c); prev = c; i += 1; continue
        # inside quotes
        if state == "'":
            buf.append(c)
            if c == "'":
                state = None; prev = "'"
            i += 1; continue
        if state == '"':
            if c == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    i += 2; continue
                buf.append(text[i:i + 2]); i += 2; continue
            buf.append(c)
            if c == '"':
                state = None; prev = '"'
            i += 1; continue
        if state == "$'":
            if c == "\\" and i + 1 < n:
                buf.append(text[i:i + 2]); i += 2; continue
            buf.append(c)
            if c == "'":
                state = None; prev = "'"
            i += 1; continue
    if state is not None:
        raise ParseError("unterminated quote in shell script")
    finish()
    return recs


# ---------------------------------------------------------------- python
DANGEROUS_EXACT = {"eval", "exec", "compile", "__import__", "os.system", "os.popen", "pty.spawn",
                   "socket.socket", "socket.create_connection", "ctypes.CDLL", "ctypes.cdll.LoadLibrary",
                   "base64.b64decode", "marshal.loads", "pickle.loads", "urllib.request.urlopen",
                   "os.setuid", "os.setgid", "os.dup2"}
DANGEROUS_PREFIX = ("subprocess.", "os.exec", "os.spawn")


def _dotted(node, alias):
    if isinstance(node, ast.Name):
        return alias.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value, alias)
        return f"{base}.{node.attr}" if base else None
    return None


def _dangerous(tree) -> Counter:
    alias = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                alias[a.asname or a.name] = f"{n.module}.{a.name}"
    c = Counter()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            name = _dotted(n.func, alias)
            if name and (name in DANGEROUS_EXACT or name.startswith(DANGEROUS_PREFIX)):
                c[name] += 1
            elif isinstance(n.func, ast.Name) and n.func.id == "getattr":
                c["getattr(dynamic)"] += 1
    return c


class _StripDocs(ast.NodeTransformer):
    def _strip(self, node):
        self.generic_visit(node)
        b = node.body
        if b and isinstance(b[0], ast.Expr) and isinstance(b[0].value, ast.Constant) \
                and isinstance(b[0].value.value, str):
            node.body = b[1:] or [ast.Pass()]
        return node
    visit_Module = visit_ClassDef = visit_FunctionDef = visit_AsyncFunctionDef = _strip


@dataclass
class PyCanon:
    full: str
    nodoc: str
    toplevel: list
    dangerous: Counter
    records: list          # shebang / coding cookie records (these look like comments but are interpreted)


_CODING = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")


def parse_python(data: bytes) -> PyCanon:
    try:
        tree = ast.parse(data)
        tree2 = ast.parse(data)
    except (SyntaxError, ValueError, UnicodeDecodeError, MemoryError, RecursionError) as e:
        raise ParseError(f"python parse failed: {type(e).__name__}: {e}") from e
    full = ast.dump(tree)
    nodoc = ast.dump(_StripDocs().visit(tree2))
    top = []
    for i, node in enumerate(tree.body):
        name = getattr(node, "name", None)
        if not name and isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
        top.append((name or f"{type(node).__name__}@{i}", ast.dump(node)))
    recs = []
    lines = data.split(b"\n")[:2]
    if lines and lines[0].startswith(b"#!"):
        recs.append(Rec("shebang", lines[0].decode("latin-1").strip(" \t\r")))
    for ln in lines:
        m = _CODING.match(ln)
        if m:
            recs.append(Rec("coding", m.group(1).decode("latin-1").lower()))
    return PyCanon(full, nodoc, top, _dangerous(tree), recs)


# ---------------------------------------------------------------- dispatch
def parse_text(ftype: str, path: str, text: str) -> list[Rec]:
    if ftype == "sshd":    return parse_sshd(text)
    if ftype == "sysctl":  return parse_sysctl(text)
    if ftype == "sudoers": return parse_sudoers(text)
    if ftype in _SCHEMAS:  return parse_colon(text, ftype)
    if ftype == "crontab": return parse_crontab(text, path)
    if ftype == "authkeys": return parse_authkeys(text)
    if ftype == "pam":     return parse_pam(text)
    if ftype == "lines":   return parse_lines(text)
    if ftype == "raw":     return parse_raw(text)
    if ftype == "shell":   return parse_shell(text)
    raise ParseError(f"no parser for {ftype}")


def parse_any(ftype: str, path: str, data: bytes):
    if len(data) > MAX_BYTES:
        raise ParseError("file too large for semantic analysis")
    if ftype == "python":
        return parse_python(data)
    return parse_text(ftype, path, _decode(data))


# ---------------------------------------------------------------- suspicious characters
def suspicious_chars(data: bytes, config_class: bool) -> Counter:
    """Count control/format/non-ASCII characters. These can never be suppressed as 'cosmetic'."""
    c: Counter = Counter()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        c["invalid_utf8"] += 1
        return c
    text = text.replace("\r\n", "\n")
    for ch in text:
        if ch in "\n\t":
            continue
        o = ord(ch)
        cat = unicodedata.category(ch)
        if o < 32 or o == 127:
            c["control"] += 1
        elif cat in ("Cf", "Co", "Cs", "Cn"):
            c["format"] += 1                      # zero-width, bidi overrides (Trojan Source), private use
        elif o > 127 and config_class:
            c["non_ascii"] += 1
    return c
