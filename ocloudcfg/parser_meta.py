from __future__ import annotations

import re
import textwrap
from bisect import bisect_right
from typing import Any, Dict, List, Optional

from .finding_model import RULES

_PACK_PREFIX = (("OCC-AWS", "cis-aws"), ("OCC-GCP", "cis-gcp"), ("OCC-AZ", "cis-azure"),
                ("OCC-K8S", "cis-k8s"), ("OCC-SEC", "secrets"), ("OCC-DKR", "docker"))


def rule_pack(rule_id: str) -> str:
    return next((pk for pre, pk in _PACK_PREFIX if rule_id.startswith(pre)), "general")


def finding(rule_id: str, file: str, resource: str, line: int = 0,
            detail: str = "", evidence: str = "", source: str = "",
            severity: Optional[str] = None) -> Dict[str, Any]:
    sev, title, cis, fix = RULES.get(rule_id, ("info", rule_id, "-", ""))
    return {
        "rule": rule_id, "severity": severity or sev, "title": title, "cis": cis,
        "pack": rule_pack(rule_id), "file": file, "line": int(line or 0),
        "resource": resource, "detail": detail, "evidence": evidence[:200],
        "fix": fix, "source": source,
    }


class LineIndex:
    """Fast offset → line-number lookups."""

    def __init__(self, text: str) -> None:
        self.starts = [0]
        for m in re.finditer(r"\n", text):
            self.starts.append(m.end())

    def line(self, offset: int) -> int:
        return bisect_right(self.starts, max(0, offset))


class HCLBlock:
    __slots__ = ("type", "labels", "body", "line")

    def __init__(self, btype: str, labels: List[str], body: Dict[str, Any], line: int) -> None:
        self.type = btype
        self.labels = labels
        self.body = body
        self.line = line


class HCLParser:
    """Recursive-descent parser for the subset of HCL2 used by Terraform.

    Never raises: unknown syntax is recorded in ``errors`` and skipped to
    the next line.  Expressions it cannot model are kept as raw strings.
    Nested blocks are folded into the body dict as lists of dicts so that
    ``.tf`` and ``.tf.json`` share one representation.
    """

    _IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_\-\.]*")
    _NUM   = re.compile(r"-?\d+(\.\d+)?([eE][+-]?\d+)?")

    def __init__(self, text: str) -> None:
        self.s = text.replace("\r\n", "\n")
        self.n = len(self.s)
        self.i = 0
        self.errors: List[str] = []
        self.lines = LineIndex(self.s)
        self.blocks: List[HCLBlock] = []

    # ── low-level helpers ─────────────────────────────────────
    def peek(self, k: int = 0) -> str:
        j = self.i + k
        return self.s[j] if j < self.n else ""

    def skip_ws(self, newlines: bool = True) -> None:
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.i += 1
            elif c == "#" or (c == "/" and self.peek(1) == "/"):
                while self.i < self.n and self.s[self.i] != "\n":
                    self.i += 1
            elif c == "/" and self.peek(1) == "*":
                end = self.s.find("*/", self.i + 2)
                self.i = self.n if end < 0 else end + 2
            else:
                break

    def skip_line(self) -> None:
        end = self.s.find("\n", self.i)
        self.i = self.n if end < 0 else end + 1

    def err(self, msg: str) -> None:
        if len(self.errors) < 50:
            self.errors.append(f"line {self.lines.line(self.i)}: {msg}")

    # ── grammar ───────────────────────────────────────────────
    def parse(self) -> Dict[str, Any]:
        try:
            return self.parse_body(None)
        except RecursionError:
            self.err("nesting too deep")
            return {}
        except Exception as e:  # pragma: no cover — defensive
            self.err(f"parser failure: {e}")
            return {}

    def parse_body(self, end: Optional[str], depth: int = 0) -> Dict[str, Any]:
        body: Dict[str, Any] = {}
        while True:
            self.skip_ws()
            if self.i >= self.n:
                break
            c = self.s[self.i]
            if end and c == end:
                break
            start = self.i
            m = self._IDENT.match(self.s, self.i)
            if not m:
                if c == '"':
                    key = self.parse_string()
                else:
                    self.err(f"unexpected character {c!r}")
                    self.skip_line()
                    continue
            else:
                key = m.group(0)
                self.i = m.end()
            self.skip_ws(newlines=False)
            c = self.peek()
            if c == "=" and self.peek(1) != "=":
                self.i += 1
                body[key] = self.parse_expr()
            elif c == ":" and end == "}":
                self.i += 1
                body[key] = self.parse_expr()
            else:
                labels: List[str] = []
                guard = 0
                while self.i < self.n and self.peek() not in "{\n" and guard < 10:
                    guard += 1
                    if self.peek() == '"':
                        labels.append(self.parse_string())
                    else:
                        lm = self._IDENT.match(self.s, self.i)
                        if not lm:
                            break
                        labels.append(lm.group(0))
                        self.i = lm.end()
                    self.skip_ws(newlines=False)
                if self.peek() == "{":
                    line = self.lines.line(start)
                    self.i += 1
                    inner = self.parse_body("}", depth + 1)
                    if self.peek() == "}":
                        self.i += 1
                    else:
                        self.err(f"unterminated block '{key}'")
                    inner.setdefault("__line__", line)
                    if depth == 0:
                        self.blocks.append(HCLBlock(key, labels, inner, line))
                    body.setdefault(key, [])
                    if isinstance(body[key], list):
                        body[key].append(inner if not labels else {"__labels__": labels, **inner})
                else:
                    self.err(f"cannot understand statement '{key}'")
                    self.skip_line()
            if self.i == start:
                self.i += 1
        return body

    def parse_expr(self) -> Any:
        self.skip_ws(newlines=False)
        start = self.i
        val = self.parse_value()
        # operators / conditionals / for-expressions → keep as raw text
        save = self.i
        self.skip_ws(newlines=False)
        c = self.peek()
        if c and c not in "\n,]})#" and not (c == "/" and self.peek(1) in "/*"):
            self.i = start
            return self.read_raw()
        self.i = save
        return val

    def parse_value(self) -> Any:
        c = self.peek()
        if c == '"':
            return self.parse_string()
        if c == "<" and self.s.startswith("<<", self.i):
            return self.parse_heredoc()
        if c == "[":
            return self.parse_list()
        if c == "{":
            return self.parse_object()
        m = self._NUM.match(self.s, self.i)
        if m and m.group(0) and not self._IDENT.match(self.s, m.end()):
            self.i = m.end()
            t = m.group(0)
            try:
                return float(t) if any(x in t for x in ".eE") else int(t)
            except ValueError:
                return t
        m = self._IDENT.match(self.s, self.i)
        if m:
            word = m.group(0)
            if word in ("true", "false"):
                self.i = m.end()
                return word == "true"
            if word == "null":
                self.i = m.end()
                return None
            if self.s.startswith("(", m.end()):
                self.i = m.end() + 1
                args = self.parse_seq(")")
                return {"__fn__": word, "args": args}
        return self.read_raw()

    def read_raw(self) -> str:
        """Read an opaque expression up to end of line / closing bracket."""
        start = self.i
        depth = 0
        while self.i < self.n:
            c = self.s[self.i]
            if c == '"':
                self.parse_string()
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c in ",\n" and depth == 0:
                break
            elif c == "#" and depth == 0:
                break
            self.i += 1
        return self.s[start:self.i].strip()

    def parse_string(self) -> str:
        self.i += 1
        out: List[str] = []
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\" and self.i + 1 < self.n:
                nxt = self.s[self.i + 1]
                out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, "\\" + nxt))
                self.i += 2
                continue
            if c == "$" and self.peek(1) == "{":
                end = self._match_brace(self.i + 1)
                out.append(self.s[self.i:end + 1])
                self.i = end + 1
                continue
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\n":
                self.err("unterminated string")
                return "".join(out)
            out.append(c)
            self.i += 1
        return "".join(out)

    def _match_brace(self, j: int) -> int:
        depth = 0
        while j < self.n:
            if self.s[j] == "{":
                depth += 1
            elif self.s[j] == "}":
                depth -= 1
                if depth == 0:
                    return j
            j += 1
        return self.n - 1

    def parse_heredoc(self) -> str:
        m = re.compile(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\n").match(self.s, self.i)
        if not m:
            return self.read_raw()
        tag = m.group(1)
        self.i = m.end()
        end = re.compile(r"^[ \t]*" + re.escape(tag) + r"[ \t]*$", re.M).search(self.s, self.i)
        if not end:
            self.err(f"unterminated heredoc {tag}")
            txt = self.s[self.i:]
            self.i = self.n
            return txt
        txt = self.s[self.i:end.start()]
        self.i = end.end()
        return textwrap.dedent(txt)

    def parse_seq(self, close: str) -> List[Any]:
        items: List[Any] = []
        while self.i < self.n:
            self.skip_ws()
            if self.peek() == close:
                self.i += 1
                break
            if self.peek() == ",":
                self.i += 1
                continue
            before = self.i
            items.append(self.parse_expr())
            if self.i == before:
                self.i += 1
        return items

    def parse_list(self) -> List[Any]:
        self.i += 1
        return self.parse_seq("]")

    def parse_object(self) -> Dict[str, Any]:
        self.i += 1
        obj: Dict[str, Any] = {}
        while self.i < self.n:
            self.skip_ws()
            c = self.peek()
            if c == "}":
                self.i += 1
                break
            if c == ",":
                self.i += 1
                continue
            before = self.i
            if c == '"':
                key = self.parse_string()
            else:
                m = self._IDENT.match(self.s, self.i)
                if m:
                    key = m.group(0)
                    self.i = m.end()
                else:
                    key = self.read_raw()
            self.skip_ws(newlines=False)
            if self.peek() in "=:":
                self.i += 1
                obj[str(key)] = self.parse_expr()
            elif self.peek() == "{":          # nested block style inside object
                self.i += 1
                obj[str(key)] = self.parse_body("}", 1)
                if self.peek() == "}":
                    self.i += 1
            if self.i == before:
                self.i += 1
        return obj
