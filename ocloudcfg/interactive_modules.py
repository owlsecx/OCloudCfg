from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __author__, __version__, __website__
from .ansi_colour_system import C, color
from .azure import scan
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _SAMPLE_DIR, save_config
from .finding_model import RULES, SEVERITIES, _SEV_COLOR, _SEV_PENALTY
from .parser_meta import rule_pack
from .rendering import render_report, render_summary, render_table
from .save_export_clipboard import offer_export, write_samples
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, table, warn

_LAST: Dict[str, Any] = {}


def _ask_path(prompt: str = "Path to IaC directory or file") -> Optional[str]:
    p = ask(prompt, str(Path.cwd())).strip().strip("'\"")
    if not p:
        return None
    if not Path(p).expanduser().exists():
        err(f"Path not found: {p}")
        return None
    return p


def _run_scan(title: str, scanners: Optional[List[str]] = None, path: Optional[str] = None) -> None:
    print_header(title)
    path = path or _ask_path()
    if not path:
        return
    info("Static analysis only — nothing leaves this machine.")
    rep = scan(path, scanners, progress=True)
    _LAST.clear()
    _LAST.update(rep)
    render_report(rep, verbose=True)
    offer_export(rep)


_SCAN_MODULES: Dict[str, Tuple[str, Optional[List[str]]]] = {
    "1": ("Full IaC Security Scan", None), "3": ("Terraform Auditor", ["tf"]),
    "4": ("CloudFormation Auditor", ["cfn"]), "5": ("Kubernetes Manifest Auditor", ["k8s"]),
    "6": ("IaC Secrets Scanner", ["secrets"]), "7": ("Dockerfile Quick Check", ["docker"]),
}


def module_quick_grade() -> None:
    print_header("Quick Grade")
    path = _ask_path()
    if not path:
        return
    rep = scan(path, None, progress=True)
    _LAST.clear(); _LAST.update(rep)
    render_summary(rep)
    section("Findings by pack")
    for pack, n in sorted(rep.get("by_pack", {}).items(), key=lambda x: -x[1]):
        print(f"  │ {pack:<12} {color('■' * min(n, 40), C.CYAN)} {n}")
    if rep.get("findings"):
        print()
        render_table(rep)


def module_rules() -> None:
    print_header("Rule Catalog (CIS-mapped)")
    flt = ask("Filter (pack / id / keyword, blank = all)", "").lower()
    rows = []
    for rid, (sev, title, cis, _fix) in RULES.items():
        pack = rule_pack(rid)
        if flt and flt not in rid.lower() and flt not in title.lower() and flt not in pack and flt not in cis.lower():
            continue
        rows.append([rid, color(sev.upper(), _SEV_COLOR.get(sev, C.WHITE)), pack, cis, title])
    table(["ID", "SEV", "PACK", "REFERENCE", "TITLE"], rows, max_col=46)
    info(f"{len(rows)} rule(s). Enabled packs: {', '.join(CONFIG.get('packs', []))}")


def module_last() -> None:
    print_header("Last Report")
    if not _LAST:
        warn("No scan has been run in this session yet.")
        return
    render_report(_LAST, verbose=False)
    offer_export(_LAST)


def module_ignore() -> None:
    print_header("Ignore / Allowlist Manager")
    hint("Patterns: OCC-AWS-S3-004 │ OCC-K8S-*:Pod/debug │ aws_s3_bucket.logs │ file:*/test/*")
    hint("Inline: add '# ocloudcfg:ignore=RULE_ID' on or above the offending line.")
    while True:
        lst = CONFIG.get("ignore", [])
        section("Current ignore list")
        if not lst:
            print(f"  │ {color('(empty)', C.DIM)}")
        for i, p in enumerate(lst, 1):
            print(f"  │ {color(str(i), C.GREEN)}. {p}")
        print()
        ch = menu_choice({"1": "Add pattern", "2": "Remove pattern", "3": "Clear all", "B": "Back"})
        if ch == "1":
            p = ask("Pattern")
            if p:
                lst.append(p); CONFIG["ignore"] = lst; save_config(CONFIG); ok("Added.")
        elif ch == "2":
            n = ask("Number to remove")
            try:
                removed = lst.pop(int(n) - 1); CONFIG["ignore"] = lst; save_config(CONFIG)
                ok(f"Removed {removed}")
            except (ValueError, IndexError):
                err("Invalid number.")
        elif ch == "3":
            if confirm("Clear the entire ignore list?"):
                CONFIG["ignore"] = []; save_config(CONFIG); ok("Cleared.")
        elif ch == "B":
            return


def module_samples() -> None:
    print_header("Demo Samples & Self-Test")
    dest = Path(ask("Write insecure demo files to", str(_SAMPLE_DIR))).expanduser()
    try:
        files = write_samples(dest)
    except OSError as e:
        err(f"Cannot write samples: {e}")
        return
    for f in files:
        ok(f"wrote {f}")
    if confirm("Scan them now?", True):
        _run_scan("Self-Test Scan", None, str(dest))


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = ["min_severity", "packs", "save_dir", "clipboard", "mask_secrets",
                "max_file_kb", "max_findings_ui", "follow_symlinks", "skip_dirs"]
        for i, k in enumerate(keys, 1):
            v = CONFIG.get(k)
            vs = ", ".join(v) if isinstance(v, list) else str(v)
            print(f"  {color('['+str(i)+']', C.GREEN)}  {k:<18} {color(vs, C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        print()
        ch = input(color("  [»] Setting to change: ", C.CYAN)).strip().upper()
        if ch == "B" or not ch:
            return
        if ch == "R":
            if confirm("Reset all settings to defaults?"):
                CONFIG.clear(); CONFIG.update(dict(_DEFAULT_CONFIG)); save_config(CONFIG); ok("Defaults restored.")
            continue
        try:
            k = keys[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice."); continue
        cur = CONFIG.get(k)
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        elif isinstance(cur, int):
            try:
                CONFIG[k] = max(1, int(ask(k, str(cur))))
            except ValueError:
                err("Number required."); continue
        elif isinstance(cur, list):
            hint("comma separated" + (f" — available: {', '.join(sorted(set(rule_pack(r) for r in RULES)))}"
                                     if k == "packs" else ""))
            CONFIG[k] = [x.strip() for x in ask(k, ",".join(cur)).split(",") if x.strip()]
        elif k == "min_severity":
            v = ask("critical/high/medium/low/info", str(cur)).lower()
            if v not in SEVERITIES:
                err("Unknown severity."); continue
            CONFIG[k] = v
        else:
            CONFIG[k] = ask(k, str(cur))
        if save_config(CONFIG):
            ok(f"{k} updated → {_CONFIG_FILE}")


def module_about() -> None:
    print_header("About OCloudCfg")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)} across {len(set(rule_pack(r) for r in RULES))} packs")
    print()
    section("Scoring model")
    for s in SEVERITIES:
        print(f"  │ {s:<9} {color('■' * _SEV_PENALTY[s], _SEV_COLOR[s])} {_SEV_PENALTY[s]}")
    print()
    hint("Repeated hits of one rule are damped; penalties scale with the number of resources.")
    hint("Any critical caps the grade at D; ≥3 high caps it at C.")
    hint("Pure static analysis: no cloud APIs, no network, no credentials needed.")
