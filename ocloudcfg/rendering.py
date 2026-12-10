from __future__ import annotations

import csv
import hashlib
import io
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Tuple

from . import __version__, __website__
from .ansi_colour_system import C, color
from .azure import grade_color
from .configuration import CONFIG
from .finding_model import RULES, SEVERITIES, _SARIF_LEVEL, _SEV_COLOR, sev_label
from .parser_meta import rule_pack
from .ui_primitives import hint, ok, section, stamp, table, warn, wrap_print

def score_bar(score: float, width: int = 24) -> str:
    filled = int(width * score / 100)
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def render_summary(rep: Dict[str, Any]) -> None:
    section("Scan Summary")
    fl = rep.get("files", {})
    print(f"  │ Target    : {color(rep['target'], C.CYAN)}")
    print(f"  │ Files     : TF {fl.get('tf', 0)}  CFN {fl.get('cfn', 0)}  K8s {fl.get('k8s', 0)}  "
          f"Docker {fl.get('docker', 0)}  secrets-scanned {fl.get('secrets', 0)}")
    print(f"  │ Units     : {rep.get('units', 0)} resources / workloads   "
          f"│ suppressed {rep.get('suppressed', 0)}   │ {rep.get('elapsed', 0)}s")
    c = rep.get("counts", {})
    print("  │ Findings  : " + "  ".join(color(f"{s.upper()} {c.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES))
    g = rep.get("grade", "-")
    print(f"  │ Score     : {score_bar(rep.get('score', 0))} {color(str(rep.get('score')), C.BOLD)}/100   "
          f"Grade {color(f' {g} ', grade_color(g) + C.BOLD)}")
    for e in rep.get("errors", [])[:5]:
        warn(e)


def render_findings(rep: Dict[str, Any], verbose: bool = True) -> None:
    fs = rep.get("findings", [])
    limit = int(CONFIG.get("max_findings_ui", 400))
    section(f"Findings ({len(fs)})")
    if not fs:
        ok("No misconfigurations found for the selected rule packs.")
        return
    for f in fs[:limit]:
        loc = f"{f.get('relpath', f['file'])}:{f['line']}" if f["line"] else f.get("relpath", f["file"])
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.MAGENTA)}  {color(f['title'], C.WHITE + C.BOLD)}")
        print(f"      {color('resource', C.DIM)} {color(f['resource'], C.CYAN)}   {color(loc, C.DIM)}")
        if verbose:
            if f["detail"]:
                wrap_print(f["detail"], 6, C.WHITE)
            if f["evidence"]:
                wrap_print(f"evidence: {f['evidence']}", 6, C.DIM)
            wrap_print(f"fix: {f['fix']}", 6, C.GREEN)
            print(f"      {color(f['cis'], C.BLUE)}")
    if len(fs) > limit:
        hint(f"{len(fs) - limit} more findings — export the report to see all.")


def render_table(rep: Dict[str, Any]) -> None:
    rows = []
    for f in rep.get("findings", []):
        rows.append([color(f["severity"].upper(), _SEV_COLOR.get(f["severity"], C.WHITE)), f["rule"],
                     f["resource"], f"{Path(f['file']).name}:{f['line']}", f["title"]])
    if rows:
        table(["SEV", "RULE", "RESOURCE", "LOCATION", "TITLE"], rows, max_col=40)


def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    render_summary(rep)
    render_findings(rep, verbose)
    top = top_actions(rep)
    if top:
        section("Top Remediation Actions")
        for i, f in enumerate(top, 1):
            print(f"  │ {color(str(i) + '.', C.GREEN)} [{f['rule']}] {f['resource']}")
            wrap_print(f["fix"], 8, C.GREEN)


def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    out, seen = [], set()
    for f in rep.get("findings", []):
        if f["rule"] in seen or f["severity"] not in ("critical", "high"):
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out


def report_to_txt(rep: Dict[str, Any]) -> str:
    o = io.StringIO()
    o.write("=" * 72 + "\n")
    o.write(f" OCloudCfg v{__version__}   ({__website__})\n")
    o.write(f" Cloud IaC & Config Security Report   generated {stamp()}\n")
    o.write("=" * 72 + "\n")
    o.write(f"Target   : {rep['target']}\n")
    o.write(f"Scanners : {', '.join(rep.get('scanners', []))}\n")
    o.write(f"Units    : {rep.get('units', 0)}   Suppressed: {rep.get('suppressed', 0)}\n")
    o.write(f"Score    : {rep.get('score')}/100   Grade: {rep.get('grade')}\n")
    c = rep.get("counts", {})
    o.write("Counts   : " + "  ".join(f"{s}={c.get(s, 0)}" for s in SEVERITIES) + "\n\n")
    for f in rep.get("findings", []):
        o.write(f"[{f['severity'].upper():<8}] {f['rule']}  {f['title']}\n")
        o.write(f"    resource : {f['resource']}\n")
        o.write(f"    location : {f.get('relpath', f['file'])}:{f['line']}\n")
        if f["detail"]:
            o.write(f"    detail   : {f['detail']}\n")
        if f["evidence"]:
            o.write(f"    evidence : {f['evidence']}\n")
        o.write(f"    fix      : {f['fix']}\n")
        o.write(f"    ref      : {f['cis']}\n\n")
    for e in rep.get("errors", []):
        o.write(f"ERROR: {e}\n")
    return o.getvalue()


def report_to_md(rep: Dict[str, Any]) -> str:
    def esc(s: Any) -> str:
        return str(s).replace("|", "\\|").replace("\n", " ")
    o = io.StringIO()
    o.write(f"# OCloudCfg Report — {esc(Path(rep['target']).name)}\n\n")
    o.write(f"*OCloudCfg v{__version__} · {__website__} · {stamp()}*\n\n")
    o.write(f"| Score | Grade | Critical | High | Medium | Low | Units |\n|---|---|---|---|---|---|---|\n")
    c = rep.get("counts", {})
    o.write(f"| {rep.get('score')} | **{rep.get('grade')}** | {c.get('critical', 0)} | {c.get('high', 0)} | "
            f"{c.get('medium', 0)} | {c.get('low', 0)} | {rep.get('units', 0)} |\n\n")
    o.write("## Findings\n\n| Severity | Rule | Resource | Location | Title | CIS |\n|---|---|---|---|---|---|\n")
    for f in rep.get("findings", []):
        o.write(f"| {f['severity'].upper()} | `{f['rule']}` | `{esc(f['resource'])}` | "
                f"{esc(f.get('relpath', f['file']))}:{f['line']} | {esc(f['title'])} | {esc(f['cis'])} |\n")
    o.write("\n## Remediation\n\n")
    done = set()
    for f in rep.get("findings", []):
        if f["rule"] in done:
            continue
        done.add(f["rule"])
        o.write(f"- **{f['rule']}** — {esc(f['title'])}: {esc(f['fix'])}\n")
    return o.getvalue()


def report_to_json(rep: Dict[str, Any]) -> str:
    return json.dumps(rep, indent=2, default=str)


def report_to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["severity", "rule", "title", "cis", "pack", "resource", "file", "line", "detail", "evidence", "fix"]
    w.writerow(cols)
    for f in rep.get("findings", []):
        w.writerow([f.get(c, "") for c in cols])
    return buf.getvalue()


def report_to_sarif(rep: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in rep.get("findings", [])})
    rules = [{"id": rid, "name": rid.replace("-", ""),
              "shortDescription": {"text": RULES[rid][1]},
              "help": {"text": RULES[rid][3]},
              "properties": {"cis": RULES[rid][2], "severity": RULES[rid][0], "pack": rule_pack(rid)}}
             for rid in used if rid in RULES]
    results = []
    for f in rep.get("findings", []):
        loc: Dict[str, Any] = {"artifactLocation": {"uri": f.get("relpath", f["file"]).replace(os.sep, "/")}}
        if f["line"]:
            loc["region"] = {"startLine": f["line"]}
        results.append({"ruleId": f["rule"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
                        "message": {"text": f"{f['title']} — {f['resource']}: {f['detail']}"},
                        "locations": [{"physicalLocation": loc}],
                        "partialFingerprints": {"ocloudcfg/v1": hashlib.sha1(
                            f"{f['rule']}|{f['file']}|{f['resource']}".encode()).hexdigest()}})
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "runs": [{"tool": {"driver": {"name": "OCloudCfg", "version": __version__,
                                           "informationUri": f"https://{__website__}", "rules": rules}},
                       "results": results}]}
    return json.dumps(sarif, indent=2)


FORMATS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"), "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"),
}
