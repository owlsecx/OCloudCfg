from __future__ import annotations

import sys
import time

from . import app as ui
from . import __website__
from .ansi_colour_system import C, clear, color, pause, terminal_width
from .interactive_modules import _SCAN_MODULES, _run_scan, module_about, module_ignore, module_last, module_quick_grade, module_rules, module_samples, module_settings
from .ui_primitives import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Scan",           "all scanners on a directory / file"),
    ("2",  C.GREEN,   "Quick Grade",         "score, grade & findings table"),
    ("3",  C.CYAN,    "Terraform",           "AWS / GCP / Azure .tf & .tf.json"),
    ("4",  C.CYAN,    "CloudFormation",      "YAML / JSON templates"),
    ("5",  C.CYAN,    "Kubernetes",          "pods, workloads, RBAC, secrets"),
    ("6",  C.CYAN,    "Secrets Scan",        "keys, tokens, passwords in IaC"),
    ("7",  C.CYAN,    "Dockerfile",          "quick base-image / USER / ENV check"),
    ("8",  C.MAGENTA, "Rule Catalog",        "CIS-mapped rule packs"),
    ("9",  C.MAGENTA, "Last Report",         "re-view / export TXT MD JSON CSV SARIF"),
    ("10", C.MAGENTA, "Ignore Manager",      "allowlist by rule id / resource / file"),
    ("11", C.BLUE,    "Demo Samples",        "write insecure samples & self-test"),
    ("S",  C.YELLOW,  "Settings",            "severity floor, packs, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]


_DISPATCH = {
    **{k: (lambda t=t, sc=sc: _run_scan(t, sc)) for k, (t, sc) in _SCAN_MODULES.items()},
    "2": module_quick_grade, "8": module_rules,
    "9": module_last, "10": module_ignore, "11": module_samples,
    "S": module_settings, "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "X"
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:
                err(f"Unexpected error: {e}")
            try:
                pause()
            except EOFError:
                pass
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
