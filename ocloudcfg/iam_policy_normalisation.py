from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .generic_value_helpers import as_list, flat_text
from .parser_meta import finding

def _unwrap_fn(v: Any) -> Any:
    if isinstance(v, dict) and "__fn__" in v:
        args = v.get("args") or []
        return _unwrap_fn(args[0]) if args else None
    if isinstance(v, str) and v.strip()[:1] in "{[":
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def _ci(d: Dict[str, Any], *keys: str) -> Any:
    low = {str(k).lower(): v for k, v in d.items()}
    for k in keys:
        if k.lower() in low:
            return low[k.lower()]
    return None


def normalize_statements(doc: Any) -> List[Dict[str, Any]]:
    """Accept JSON string, jsonencode() call, dict, or HCL statement blocks."""
    doc = _unwrap_fn(doc)
    if isinstance(doc, list):
        stmts_raw = doc
    elif isinstance(doc, dict):
        st = _ci(doc, "Statement", "statement")
        stmts_raw = as_list(st) if st is not None else [doc]
    else:
        return []
    out: List[Dict[str, Any]] = []
    for s in stmts_raw:
        s = _unwrap_fn(s)
        if not isinstance(s, dict):
            continue
        effect = str(_ci(s, "Effect", "effect") or "Allow")
        actions = as_list(_ci(s, "Action", "actions"))
        not_actions = as_list(_ci(s, "NotAction", "not_actions"))
        resources = as_list(_ci(s, "Resource", "resources"))
        principals: List[str] = []
        pr = _ci(s, "Principal", "principals")
        for p in as_list(pr):
            if isinstance(p, dict):
                if "identifiers" in p:
                    principals += [str(x) for x in as_list(p.get("identifiers"))]
                else:
                    for vv in p.values():
                        principals += [str(x) for x in as_list(vv)]
            elif p is not None:
                principals.append(str(p))
        cond = _ci(s, "Condition", "condition")
        out.append({"effect": effect, "actions": [str(a) for a in actions],
                    "not_actions": [str(a) for a in not_actions],
                    "resources": [str(r) for r in resources], "principals": principals,
                    "has_condition": bool(cond)})
    return out


def policy_findings(stmts: List[Dict[str, Any]], kind: str = "identity") -> List[Tuple[str, str, str]]:
    """Return [(rule, detail, evidence)] for a normalised policy."""
    res: List[Tuple[str, str, str]] = []
    for s in stmts:
        if s["effect"].lower() != "allow":
            continue
        acts = s["actions"]
        rsrc = s["resources"]
        star_act = any(a.strip() == "*" for a in acts) or bool(s["not_actions"])
        star_res = any(r.strip() == "*" for r in rsrc) or (kind != "identity" and not rsrc)
        if kind == "identity":
            if star_act and star_res:
                res.append(("OCC-AWS-IAM-001", "Statement allows every action on every resource",
                            f"Action={acts or s['not_actions']} Resource={rsrc}"))
                continue
            svc = [a for a in acts if re.match(r"^[\w-]+:\*$", a.strip())]
            if svc:
                res.append(("OCC-AWS-IAM-002", f"Service-wide wildcard action(s): {', '.join(svc[:5])}",
                            f"Action={svc[:5]}"))
            if star_res and not star_act and acts and not svc and not s["has_condition"]:
                res.append(("OCC-AWS-IAM-003", "Actions granted on Resource \"*\"",
                            f"Action={acts[:5]}"))
        elif kind == "trust":
            if any(p.strip() in ("*", "AWS:*") for p in s["principals"]) and not s["has_condition"]:
                res.append(("OCC-AWS-IAM-004", "Any AWS principal may assume this role",
                            f"Principal={s['principals']}"))
        elif kind == "resource":
            if any(p.strip() in ("*", "AWS:*") for p in s["principals"]) and not s["has_condition"]:
                res.append(("OCC-AWS-S3-007", "Resource policy grants access to everyone",
                            f"Principal=* Action={acts[:4]}"))
    return res


def denies_insecure_transport(stmts: List[Dict[str, Any]], raw: str) -> bool:
    return "aws:securetransport" in raw.lower() and any(s["effect"].lower() == "deny" for s in stmts)


class TFContext:
    """Cross-resource view of a Terraform configuration directory."""

    def __init__(self) -> None:
        self.resources: List[Dict[str, Any]] = []
        self.by_type: Dict[str, List[Dict[str, Any]]] = {}
        self.text_by_type: Dict[str, str] = {}
        self.findings: List[Dict[str, Any]] = []

    def add(self, r: Dict[str, Any]) -> None:
        self.resources.append(r)
        self.by_type.setdefault(r["type"], []).append(r)

    def finalize(self) -> None:
        for t, rs in self.by_type.items():
            self.text_by_type[t] = " ".join(flat_text(r["body"]) for r in rs)

    def referenced(self, rtype: str, target_type: str, name: str) -> bool:
        """Is `target_type.name` referenced from any resource of rtype?"""
        txt = self.text_by_type.get(rtype, "")
        return bool(txt) and (f"{target_type}.{name}." in txt or f"{target_type}.{name}\"" in txt
                              or f"{target_type}.{name}}}" in txt)

    def emit(self, rule: str, r: Dict[str, Any], detail: str = "", evidence: str = "",
             severity: Optional[str] = None, line: Optional[int] = None) -> None:
        self.findings.append(finding(rule, r["file"], f"{r['type']}.{r['name']}",
                                     line if line is not None else r["line"],
                                     detail, evidence, "terraform", severity))


def _line_for(text: str, *needles: str) -> int:
    for nd in needles:
        idx = text.find(nd)
        if idx >= 0:
            return text.count("\n", 0, idx) + 1
    return 0
