from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .configuration import CONFIG
from .generic_value_helpers import YAMLParser, is_literal

def parse_yaml(text: str) -> Tuple[List[Any], List[str]]:
    p = YAMLParser(text)
    docs = p.documents()
    return docs, p.errors


def parse_structured(text: str, name: str = "") -> Tuple[List[Any], List[str]]:
    """JSON first (fast, exact), YAML subset as fallback."""
    st = text.lstrip()
    if st[:1] in "{[" and (name.endswith(".json") or st[:1] == "{"):
        try:
            return [json.loads(text)], []
        except ValueError:
            pass
    return parse_yaml(text)


WORLD_CIDRS = {"0.0.0.0/0", "::/0", "*", "internet", "any", "0.0.0.0", "0.0.0.0/0,::/0"}


WEB_PORTS   = {80, 443, 8443}


SENSITIVE_PORTS: Dict[int, str] = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 135: "MS-RPC", 139: "NetBIOS", 445: "SMB",
    1433: "MSSQL", 1521: "Oracle", 2375: "Docker API", 2376: "Docker TLS", 2379: "etcd",
    3306: "MySQL", 5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 5984: "CouchDB",
    6379: "Redis", 9042: "Cassandra", 9200: "Elasticsearch", 10250: "Kubelet",
    11211: "Memcached", 27017: "MongoDB",
}


SECRET_NAME_RE = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|credential|auth[_-]?key|connection[_-]?string|master[_-]?password)", re.I)


_SECRET_NAME_EXCL = re.compile(r"(_arn|_id$|_name$|_length|_policy|_version|_path|_file|enabled|"
                               r"rotation|reset|required|length|expir|ttl|_type|kms)", re.I)


_PLACEHOLDER = re.compile(r"^(<.*>|\*+|x+|null|none|todo|tbd|example|placeholder|\$\{.*\}|"
                          r"\{\{.*\}\}|arn:.*|\s*)$", re.I)


def is_world(cidr: Any) -> bool:
    return str(cidr).strip().lower() in WORLD_CIDRS


def secretish_name(name: str) -> bool:
    return bool(SECRET_NAME_RE.search(name or "")) and not _SECRET_NAME_EXCL.search(name or "")


def plausible_secret_value(v: Any) -> bool:
    if not isinstance(v, str) or not is_literal(v):
        return False
    v = v.strip()
    return len(v) >= 4 and not _PLACEHOLDER.match(v)


def mask(v: Any) -> str:
    s = str(v)
    if not CONFIG.get("mask_secrets", True):
        return s
    if len(s) <= 6:
        return "*" * len(s)
    return s[:3] + "*" * min(12, len(s) - 5) + s[-2:]


def port_range(v_from: Any, v_to: Any = None) -> Tuple[int, int]:
    """Normalise port specs: 22, "22", "22-25", "*", -1, None → (lo, hi)."""
    def one(v: Any) -> Tuple[int, int]:
        if v is None or v == "":
            return (0, 65535)
        s = str(v).strip()
        if s in ("*", "-1", "all", "any"):
            return (0, 65535)
        m = re.match(r"^(\d+)\s*-\s*(\d+)$", s)
        if m:
            return (int(m.group(1)), int(m.group(2)))
        try:
            p = int(float(s))
            return (p, p) if p >= 0 else (0, 65535)
        except ValueError:
            return (0, 65535)
    lo, hi = one(v_from)
    if v_to is not None and v_to != "":
        _, hi2 = one(v_to)
        hi = hi2 if str(v_to).strip() not in ("-1",) else 65535
    if lo > hi:
        lo, hi = hi, lo
    return lo, hi


def exposure_kinds(lo: int, hi: int, proto: Any = "tcp") -> List[Tuple[str, str]]:
    """Classify an internet-open port range → [(kind, label)]."""
    p = str(proto if proto is not None else "tcp").strip().lower()
    if p in ("-1", "all", "*", "any") or (lo <= 0 and hi >= 65535):
        return [("all", "all ports/protocols")]
    if p in ("icmp", "icmpv6", "1", "58"):
        return []
    out: List[Tuple[str, str]] = []
    if lo <= 22 <= hi:
        out.append(("ssh", "22/SSH"))
    if lo <= 3389 <= hi:
        out.append(("rdp", "3389/RDP"))
    sens = [f"{pt}/{nm}" for pt, nm in SENSITIVE_PORTS.items() if lo <= pt <= hi]
    if sens:
        out.append(("db", ", ".join(sens[:4])))
    if not out:
        if (lo == hi and lo in WEB_PORTS) or (lo, hi) == (80, 443):
            return []
        out.append(("other", f"{lo}-{hi}" if lo != hi else str(lo)))
    return out


_AWS_EXPOSURE = {"all": "OCC-AWS-SG-003", "ssh": "OCC-AWS-SG-001", "rdp": "OCC-AWS-SG-002",
                 "db": "OCC-AWS-SG-005", "other": "OCC-AWS-SG-004"}


def exposure_rule(cloud: str, kind: str) -> Tuple[str, Optional[str]]:
    """Map exposure kind to (rule id, severity override)."""
    if cloud == "aws":
        return _AWS_EXPOSURE[kind], None
    pre = "OCC-GCP-FW" if cloud == "gcp" else "OCC-AZ-NSG"
    if kind in ("ssh", "rdp"):
        return f"{pre}-001", None
    if kind == "all":
        return f"{pre}-002", None
    return f"{pre}-002", ("high" if kind == "db" else "medium")
