from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .parser_meta import HCLBlock, HCLParser

def parse_hcl(text: str) -> Tuple[Dict[str, Any], List[HCLBlock], List[str]]:
    p = HCLParser(text)
    body = p.parse()
    return body, p.blocks, p.errors


def tfjson_blocks(data: Any) -> List[HCLBlock]:
    """Convert Terraform JSON syntax into HCLBlock objects."""
    out: List[HCLBlock] = []
    if not isinstance(data, dict):
        return out

    def norm(v: Any) -> Dict[str, Any]:
        if isinstance(v, list):
            v = v[0] if v and isinstance(v[0], dict) else {}
        return v if isinstance(v, dict) else {}

    for btype, content in data.items():
        if btype in ("resource", "data") and isinstance(content, (dict, list)):
            groups = content if isinstance(content, list) else [content]
            for g in groups:
                if not isinstance(g, dict):
                    continue
                for rtype, named in g.items():
                    if isinstance(named, dict):
                        for rname, body in named.items():
                            out.append(HCLBlock(btype, [rtype, rname], norm(body), 0))
        elif btype in ("variable", "output", "module", "provider") and isinstance(content, dict):
            for name, body in content.items():
                out.append(HCLBlock(btype, [name], norm(body), 0))
        elif btype in ("locals", "terraform"):
            for item in (content if isinstance(content, list) else [content]):
                out.append(HCLBlock(btype, [], norm(item), 0))
    return out
