from __future__ import annotations

import json
import re
import textwrap
from typing import Any, Dict, List, Optional, Tuple

def dig(obj: Any, path: str, default: Any = None) -> Any:
    """Walk dotted path through dicts; lists of blocks pick the first item."""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, list):
            cur = cur[0] if cur else None
        if not isinstance(cur, dict):
            return default
        cur = cur.get(part)
        if cur is None:
            return default
    return cur


def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def blocks_of(obj: Any, key: str) -> List[Dict[str, Any]]:
    v = obj.get(key) if isinstance(obj, dict) else None
    return [b for b in as_list(v) if isinstance(b, dict)]


def is_true(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "yes", "on", "1")


def is_false(v: Any) -> bool:
    if isinstance(v, bool):
        return not v
    return str(v).strip().lower() in ("false", "no", "off", "0")


def is_literal(v: Any) -> bool:
    """True when the value is a concrete literal (not a reference / call)."""
    if isinstance(v, (int, float, bool)):
        return True
    if not isinstance(v, str) or not v:
        return False
    if "${" in v or "{{resolve:" in v:
        return False
    if re.match(r"^(var|local|module|data|aws_|google_|azurerm_)[\w\.\[\]\"]*$", v):
        return False
    return True


def flat_text(v: Any) -> str:
    try:
        return json.dumps(v, default=str)
    except (TypeError, ValueError):
        return str(v)


class YMap(dict):
    """dict that also remembers the source line of each key."""

    def __init__(self, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.lines: Dict[str, int] = {}
        self.line: int = 0


_CFN_TAGS = {
    "Ref": "Ref", "Condition": "Condition",
    "GetAtt": "Fn::GetAtt", "Sub": "Fn::Sub", "Join": "Fn::Join", "If": "Fn::If",
    "Select": "Fn::Select", "Split": "Fn::Split", "FindInMap": "Fn::FindInMap",
    "Base64": "Fn::Base64", "GetAZs": "Fn::GetAZs", "ImportValue": "Fn::ImportValue",
    "Equals": "Fn::Equals", "And": "Fn::And", "Or": "Fn::Or", "Not": "Fn::Not",
    "Cidr": "Fn::Cidr", "Transform": "Fn::Transform", "ToJsonString": "Fn::ToJsonString",
    "Length": "Fn::Length",
}


class YAMLParser:
    """Indentation-driven YAML subset parser.

    Supports block mappings & sequences, ``- key: v`` compact items, flow
    collections, quoted / plain scalars, ``|`` and ``>`` block scalars,
    multi-document streams and CloudFormation ``!Tag`` short forms.
    Anchors/aliases are tolerated (anchor names dropped, aliases kept as
    strings).  Unsupported input is skipped, never raised.
    """

    _KEY = re.compile(r"""^(?:"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|([^\s#'"\[\]{},][^#]*?))\s*:(?:\s+|$)(.*)$""")

    def __init__(self, text: str) -> None:
        self.raw = text.replace("\r\n", "\n").replace("\t", "  ").split("\n")
        self.errors: List[str] = []
        self.rows: List[List[Any]] = []   # [indent, text, lineno, raw_index]

    # ── preprocessing ────────────────────────────────────────
    @staticmethod
    def strip_comment(s: str) -> str:
        q: Optional[str] = None
        for idx, ch in enumerate(s):
            if q:
                if ch == q:
                    q = None
            elif ch in "\"'" and (idx == 0 or s[idx - 1] in " :[{,-"):
                q = ch
            elif ch == "#" and (idx == 0 or s[idx - 1] in " \t"):
                return s[:idx].rstrip()
        return s.rstrip()

    def documents(self) -> List[Any]:
        docs: List[Any] = []
        chunk: List[Tuple[int, str]] = []
        for idx, ln in enumerate(self.raw):
            if re.match(r"^---(\s|$)", ln) or re.match(r"^\.\.\.\s*$", ln):
                if chunk:
                    docs.append(self._parse_chunk(chunk))
                chunk = []
                rest = ln[3:].strip()
                if rest and not rest.startswith("#") and ln.startswith("---"):
                    chunk.append((idx, rest))
                continue
            if ln.startswith("%"):
                continue
            chunk.append((idx, ln))
        if chunk:
            docs.append(self._parse_chunk(chunk))
        return [d for d in docs if d is not None]

    def _parse_chunk(self, chunk: List[Tuple[int, str]]) -> Any:
        self.rows = []
        self.chunk = chunk
        for pos, (idx, ln) in enumerate(chunk):
            body = self.strip_comment(ln)
            if not body.strip():
                continue
            ind = len(body) - len(body.lstrip(" "))
            self.rows.append([ind, body.strip(), idx + 1, pos])
        if not self.rows:
            return None
        try:
            val, _ = self.parse_block(0, self.rows[0][0])
            return val
        except RecursionError:
            self.errors.append("nesting too deep")
        except Exception as e:  # defensive — never crash
            self.errors.append(f"parser failure: {e}")
        return None

    # ── block structures ─────────────────────────────────────
    def parse_block(self, i: int, ind: int) -> Tuple[Any, int]:
        if i >= len(self.rows):
            return None, i
        text = self.rows[i][1]
        if text == "-" or text.startswith("- "):
            return self.parse_seq(i, ind)
        if self._KEY.match(text) and not text.startswith(("[", "{")):
            return self.parse_map(i, ind)
        # bare scalar / flow document
        return self.scalar(text, self.rows[i][2]), i + 1

    def parse_seq(self, i: int, ind: int) -> Tuple[List[Any], int]:
        items: List[Any] = []
        while i < len(self.rows):
            row = self.rows[i]
            if row[0] != ind or not (row[1] == "-" or row[1].startswith("- ")):
                break
            rest = row[1][1:].strip()
            if not rest:
                if i + 1 < len(self.rows) and self.rows[i + 1][0] > ind:
                    v, i = self.parse_block(i + 1, self.rows[i + 1][0])
                    items.append(v)
                else:
                    items.append(None); i += 1
                continue
            m = self._KEY.match(rest)
            if m and not rest.startswith(("[", "{", "!")):
                newind = ind + (len(row[1]) - len(rest))
                self.rows[i] = [newind, rest, row[2], row[3]]
                v, i = self.parse_map(i, newind)
                items.append(v)
                continue
            if rest.startswith(("|", ">")):
                v, i = self.block_scalar(i, ind, rest)
                items.append(v); continue
            if rest == "-" or rest.startswith("- "):
                newind = ind + (len(row[1]) - len(rest))
                self.rows[i] = [newind, rest, row[2], row[3]]
                v, i = self.parse_seq(i, newind)
                items.append(v); continue
            v, i = self.value_with_children(i, ind, rest, row[2])
            items.append(v)
        return items, i

    def parse_map(self, i: int, ind: int) -> Tuple[YMap, int]:
        d = YMap()
        d.line = self.rows[i][2] if i < len(self.rows) else 0
        while i < len(self.rows):
            row = self.rows[i]
            if row[0] != ind:
                if row[0] > ind:
                    self.errors.append(f"line {row[2]}: unexpected indentation")
                    i += 1
                    continue
                break
            if row[1] == "-" or row[1].startswith("- "):
                break
            m = self._KEY.match(row[1])
            if not m:
                self.errors.append(f"line {row[2]}: cannot parse '{row[1][:40]}'")
                i += 1
                continue
            key = m.group(1) if m.group(1) is not None else (
                m.group(2).replace("''", "'") if m.group(2) is not None else m.group(3).strip())
            rest = m.group(4).strip()
            d.lines[key] = row[2]
            if key == "<<":
                i += 1
                continue
            if rest.startswith("&"):
                rest = rest.split(None, 1)[1] if " " in rest else ""
            if not rest:
                nxt = self.rows[i + 1] if i + 1 < len(self.rows) else None
                if nxt and (nxt[0] > ind or (nxt[0] == ind and (nxt[1] == "-" or nxt[1].startswith("- ")))):
                    v, i = self.parse_block(i + 1, nxt[0])
                    d[key] = v
                else:
                    d[key] = None
                    i += 1
                continue
            if rest.startswith(("|", ">")):
                d[key], i = self.block_scalar(i, ind, rest)
                continue
            d[key], i = self.value_with_children(i, ind, rest, row[2])
        return d, i

    def value_with_children(self, i: int, ind: int, rest: str, lineno: int) -> Tuple[Any, int]:
        """Scalar (possibly tagged) that may own an indented child block."""
        tag = None
        if rest.startswith("!"):
            parts = rest.split(None, 1)
            tag = parts[0][1:]
            rest = parts[1] if len(parts) > 1 else ""
        if rest.startswith(("|", ">")) and tag:
            v, i = self.block_scalar(i, ind, rest)
            return self.apply_tag(tag, v), i
        if not rest:
            nxt = self.rows[i + 1] if i + 1 < len(self.rows) else None
            if nxt and nxt[0] > ind:
                v, j = self.parse_block(i + 1, nxt[0])
                return self.apply_tag(tag, v), j
            return self.apply_tag(tag, None), i + 1
        # flow collections spanning lines
        if rest[0] in "[{" and not self._balanced(rest):
            j = i + 1
            buf = rest
            while j < len(self.rows) and not self._balanced(buf):
                buf += " " + self.rows[j][1]
                j += 1
            return self.apply_tag(tag, self.scalar(buf, lineno)), j
        # plain multi-line continuation (folded)
        j = i + 1
        if rest[0] not in "\"'[{":
            while j < len(self.rows) and self.rows[j][0] > ind and not self._KEY.match(self.rows[j][1]) \
                    and not self.rows[j][1].startswith("- "):
                rest += " " + self.rows[j][1]
                j += 1
        return self.apply_tag(tag, self.scalar(rest, lineno)), j

    def block_scalar(self, i: int, ind: int, header: str) -> Tuple[str, int]:
        folded = header.startswith(">")
        row = self.rows[i]
        raw_pos = row[3] + 1
        lines: List[str] = []
        while raw_pos < len(self.chunk):
            ln = self.chunk[raw_pos][1].replace("\t", "  ")
            if ln.strip() and (len(ln) - len(ln.lstrip(" "))) <= ind:
                break
            lines.append(ln)
            raw_pos += 1
        j = i + 1
        while j < len(self.rows) and self.rows[j][3] < raw_pos:
            j += 1
        txt = textwrap.dedent("\n".join(lines)).strip("\n")
        if folded:
            txt = re.sub(r"(?<!\n)\n(?!\n)", " ", txt)
        return txt + ("\n" if "-" not in header[:2] else ""), j

    @staticmethod
    def _balanced(s: str) -> bool:
        depth, q = 0, None
        for ch in s:
            if q:
                if ch == q:
                    q = None
            elif ch in "\"'":
                q = ch
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
        return depth <= 0

    def apply_tag(self, tag: Optional[str], v: Any) -> Any:
        if not tag:
            return v
        name = tag.lstrip("!")
        if name == "GetAtt" and isinstance(v, str):
            return {"Fn::GetAtt": v.split(".", 1)}
        if name in _CFN_TAGS:
            return {_CFN_TAGS[name]: v}
        return v   # !!str, !!int, custom tags → keep value

    # ── scalars & flow ───────────────────────────────────────
    def scalar(self, s: str, lineno: int = 0) -> Any:
        s = s.strip()
        if not s:
            return None
        if s.startswith("!"):
            parts = s.split(None, 1)
            return self.apply_tag(parts[0][1:], self.scalar(parts[1]) if len(parts) > 1 else None)
        if s[0] in "[{":
            try:
                v, _ = self._flow(s, 0)
                return v
            except (IndexError, ValueError):
                self.errors.append(f"line {lineno}: bad flow collection")
                return s
        if s[0] == '"':
            body = s[1:s.rfind('"')] if s.rfind('"') > 0 else s[1:]
            try:
                return json.loads('"' + body + '"')
            except ValueError:
                return body
        if s[0] == "'":
            body = s[1:s.rfind("'")] if s.rfind("'") > 0 else s[1:]
            return body.replace("''", "'")
        if s.startswith("*"):
            return s
        low = s.lower()
        if low in ("true", "yes", "on"):
            return True
        if low in ("false", "no", "off"):
            return False
        if low in ("null", "~"):
            return None
        if re.fullmatch(r"[-+]?\d+", s):
            try:
                return int(s)
            except ValueError:
                return s
        if re.fullmatch(r"[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?", s):
            try:
                return float(s)
            except ValueError:
                return s
        return s

    def _flow(self, s: str, i: int) -> Tuple[Any, int]:
        while i < len(s) and s[i] == " ":
            i += 1
        if i >= len(s):
            return None, i
        if s[i] == "[":
            out: List[Any] = []
            i += 1
            while i < len(s):
                while i < len(s) and s[i] in " ,":
                    i += 1
                if i < len(s) and s[i] == "]":
                    return out, i + 1
                v, i = self._flow(s, i)
                out.append(v)
            return out, i
        if s[i] == "{":
            d = YMap()
            i += 1
            while i < len(s):
                while i < len(s) and s[i] in " ,":
                    i += 1
                if i < len(s) and s[i] == "}":
                    return d, i + 1
                k, i = self._flow_token(s, i, ":,}")
                if i < len(s) and s[i] == ":":
                    v, i = self._flow(s, i + 1)
                else:
                    v = None
                d[str(self.scalar(k))] = v
            return d, i
        tok, i = self._flow_token(s, i, ",]}")
        return self.scalar(tok), i

    @staticmethod
    def _flow_token(s: str, i: int, stops: str) -> Tuple[str, int]:
        start = i
        if i < len(s) and s[i] in "\"'":
            q = s[i]
            i += 1
            while i < len(s) and s[i] != q:
                i += 2 if s[i] == "\\" and q == '"' else 1
            return s[start:i + 1], i + 1
        while i < len(s) and s[i] not in stops:
            if s[i] == ":" and ":" in stops and (i + 1 < len(s) and s[i + 1] not in " ,}"):
                i += 1
                continue
            i += 1
        return s[start:i].strip(), i
