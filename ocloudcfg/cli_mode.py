from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path
from typing import List, Optional

from . import __author__, __version__, __website__
from .ansi_colour_system import C, color
from .app import set_no_color
from .azure import SCANNERS, scan
from .configuration import CONFIG
from .finding_model import RULES, SEVERITIES, sev_at_least
from .menu import main_menu
from .parser_meta import rule_pack
from .rendering import FORMATS, render_report, render_summary, render_table, report_to_txt
from .save_export_clipboard import write_samples

_EPILOG = """examples:
  OCloudCfg --path ./infra                    full scan (all scanners)
  OCloudCfg --path ./infra --tf --secrets     Terraform + secrets only
  OCloudCfg --path k8s/ --k8s --fail-on high  CI gate (exit 2 on >= high)
  OCloudCfg --path stack.yaml --cfn --json    JSON to stdout
  OCloudCfg --path . --format sarif -o oc.sarif
  OCloudCfg --path . --ignore OCC-AWS-S3-004,aws_s3_bucket.logs
  OCloudCfg --list-rules --pack cis-k8s
  OCloudCfg --demo /tmp/ocloud-demo           write insecure samples
inline suppression:
  # ocloudcfg:ignore=OCC-AWS-SG-001          (on or above the line)
  # ocloudcfg:ignore-file
exit codes: 0 ok · 1 error · 2 --fail-on threshold reached
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OCloudCfg",
        description=f"OCloudCfg v{__version__} — offline Cloud IaC & config security auditor "
                    f"(Terraform / CloudFormation / Kubernetes / Dockerfile / secrets). {__website__}",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", help="directory or file (same as --path)")
    ap.add_argument("--path", "-p", help="directory or file to scan")
    g = ap.add_argument_group("scanners (default: all)")
    g.add_argument("--tf", action="store_true", help="Terraform (.tf / .tf.json)")
    g.add_argument("--cfn", action="store_true", help="CloudFormation templates")
    g.add_argument("--k8s", action="store_true", help="Kubernetes manifests")
    g.add_argument("--docker", action="store_true", help="Dockerfiles (quick check)")
    g.add_argument("--secrets", action="store_true", help="secrets scan")
    o = ap.add_argument_group("output")
    o.add_argument("--json", action="store_true", help="JSON output (same as --format json)")
    o.add_argument("--format", "-f", choices=sorted(FORMATS.keys()), help="txt | md | json | csv | sarif")
    o.add_argument("-o", "--output", help="write report to file")
    o.add_argument("--brief", action="store_true", help="summary + table only (console)")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    pol = ap.add_argument_group("policy")
    pol.add_argument("--fail-on", choices=SEVERITIES, help="exit 2 when a finding >= severity exists")
    pol.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below severity")
    pol.add_argument("--ignore", action="append", default=[],
                     help="comma list of rule ids / RULE:resource / resource / file:glob")
    pol.add_argument("--pack", action="append", default=[], help="restrict to rule pack(s)")
    pol.add_argument("--list-rules", action="store_true", help="print rule catalog and exit")
    ap.add_argument("--demo", metavar="DIR", help="write deliberately insecure samples to DIR")
    ap.add_argument("--version", "-V", action="version",
                    version=f"OCloudCfg {__version__} ({__author__}, {__website__})")
    return ap


def cli_main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        set_no_color(True)
    if args.pack:
        CONFIG["packs"] = [p.strip() for x in args.pack for p in x.split(",") if p.strip()]
    if args.list_rules:
        packs = set(CONFIG.get("packs", [])) if args.pack else None
        for rid, (sev, title, cis, _f) in RULES.items():
            if packs and rule_pack(rid) not in packs:
                continue
            print(f"{rid:<18} {sev:<9} {rule_pack(rid):<10} {cis:<22} {title}")
        return 0
    if args.demo:
        try:
            for p in write_samples(Path(args.demo).expanduser()):
                print(f"[+] wrote {p}")
        except OSError as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return 0
    target = args.path or args.target
    if not target:
        print("[ERROR] no target — use --path DIR (see --help)", file=sys.stderr)
        return 1
    if not Path(target).expanduser().exists():
        print(f"[ERROR] path not found: {target}", file=sys.stderr)
        return 1
    chosen = [s for s in SCANNERS if getattr(args, s, False)]
    ignores = [p.strip() for x in args.ignore for p in x.split(",") if p.strip()]
    rep = scan(target, chosen or None, ignores, args.min_severity)
    fmt = "json" if args.json else args.format
    rc = 0
    if fmt:
        rc = _emit(FORMATS[fmt][0](rep), args.output)
    else:
        if args.output:
            rc = _emit(report_to_txt(rep), args.output)
        render_report(rep, verbose=not args.brief) if not args.brief else (render_summary(rep), render_table(rep))
    if rc:
        return rc
    if rep.get("errors") and not rep.get("findings") and rep.get("grade") == "-":
        return 1
    if args.fail_on and any(sev_at_least(f["severity"], args.fail_on)
                            for f in rep["findings"] if f["rule"] != "OCC-META-001"):
        print(f"[!] fail-on {args.fail_on}: threshold reached", file=sys.stderr)
        return 2
    return 0


def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
        except SystemExit:
            raise
        except Exception as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            sys.exit(1)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
