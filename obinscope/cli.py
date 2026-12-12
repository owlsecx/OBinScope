from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .analysis_engine import iter_targets, scan_many
from .app import __edition__
from .configuration import CONFIG
from .demo_sample_synthesis_minimal_but_structurally_valid_images import run_demo
from .finding_model_rule_catalog import RULES, SEVERITIES, rule_meta
from .format_detection_embedded_executables import detect_format
from .rendering import EXPORTERS, render_batch_summary, render_findings, render_iocs, render_overview, render_report, render_sections, render_strings, render_verdict
from .ui_primitives import set_no_color

_EPILOG = """examples:
  OBinScope --path ./malware.exe                 full triage of one file
  OBinScope --path ./samples --format pe         only PE files in a folder
  OBinScope --path ./dropper --strings --iocs    strings + IOC mining
  OBinScope --path ./bin --entropy               entropy / packing focus
  OBinScope --path ./a.out --min-severity high   suppress low/info findings
  OBinScope --path ./x --fail-on suspicious      CI gate on verdict
  OBinScope --path ./x -o report.sarif --format-out sarif
  OBinScope --list-rules                         dump the rule catalog
  OBinScope --demo                               synthesize & self-test samples
  OBinScope --version
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print("[+] written " + str(p) + " (" + str(p.stat().st_size) + " bytes)", file=sys.stderr)
        except OSError as e:
            print("[ERROR] cannot write " + str(out) + ": " + str(e), file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OBinScope", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OBinScope — static executable triage analyzer (PE / ELF / Mach-O)")
    parser.add_argument("--path", "-p", metavar="FILE|DIR", help="file or directory to analyze")
    parser.add_argument("--format", choices=["auto", "pe", "elf", "macho", "fat"], default="auto",
                        help="restrict to a format (default: autodetect)")
    parser.add_argument("--strings", action="store_true", help="print a strings sample")
    parser.add_argument("--iocs", action="store_true", help="emphasize IOC extraction")
    parser.add_argument("--entropy", action="store_true", help="emphasize entropy / packing")
    parser.add_argument("--min-severity", metavar="SEV",
                        choices=SEVERITIES, help="suppress findings below this severity")
    parser.add_argument("--fail-on", metavar="LEVEL",
                        choices=["clean", "low-risk", "suspicious", "malicious"],
                        help="exit 2 if verdict reaches this level or worse")
    parser.add_argument("--format-out", dest="outfmt", choices=list(EXPORTERS), default="txt",
                        help="export format for -o (txt/md/json/csv/sarif)")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--list-rules", action="store_true", help="list detection rules and exit")
    parser.add_argument("--demo", action="store_true", help="synthesize samples and self-test")
    parser.add_argument("--keep-demo", action="store_true", help="with --demo, keep sample files")
    parser.add_argument("--max-mb", type=float, help="per-file size limit in MiB")
    parser.add_argument("--no-recursive", action="store_true", help="do not recurse into directories")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("-q", "--quiet", action="store_true", help="summary / grade only")
    parser.add_argument("--json", action="store_true", help="shorthand for --format-out json")
    parser.add_argument("--version", action="version",
                        version="OBinScope " + __version__)
    args = parser.parse_args(argv)
    if args.no_color:
        set_no_color(True)
    if args.max_mb is not None:
        CONFIG["max_file_mb"] = max(1.0, args.max_mb)
    if args.no_recursive:
        CONFIG["recursive"] = False
    if args.min_severity:
        CONFIG["min_severity"] = args.min_severity
    min_sev = CONFIG.get("min_severity", "info")
    outfmt = "json" if args.json else args.outfmt
    if args.list_rules:
        rows = []
        for rid in sorted(RULES):
            m = rule_meta(rid)
            rows.append({"id": rid, "format": m["format"], "severity": m["severity"],
                         "title": m["title"], "mitre": m["mitre"], "capec": m["capec"],
                         "remediation": m["remediation"]})
        if outfmt == "json":
            return _emit(json.dumps(rows, indent=2), args.output)
        lines = ["ID".ljust(12) + "FMT".ljust(8) + "SEV".ljust(10) + "TITLE"]
        for r_ in rows:
            lines.append(r_["id"].ljust(12) + r_["format"].ljust(8) + r_["severity"].ljust(10) + r_["title"])
        return _emit("\n".join(lines) + "\n", args.output)
    if args.demo:
        return run_demo(interactive=False, keep=args.keep_demo)
    if not args.path:
        parser.print_help()
        return 0
    targets = iter_targets(args.path, CONFIG.get("recursive", True), only_exec=(args.format != "auto"))
    if args.format != "auto":
        # Re-filter by magic after a full listing
        filtered = []
        for t in iter_targets(args.path, CONFIG.get("recursive", True), only_exec=False):
            try:
                with open(t, "rb") as fh:
                    head = fh.read(4096)
            except OSError:
                continue
            if detect_format(head) == args.format or (args.format == "macho" and detect_format(head) == "fat"):
                filtered.append(t)
        targets = filtered
    if not targets:
        # Still try the path as a single file even if magic is unknown
        p = Path(args.path).expanduser()
        if p.is_file():
            targets = [str(p)]
        else:
            print("[ERROR] no analyzable files found", file=sys.stderr)
            return 1
    live = sys.stderr.isatty() and not args.quiet and outfmt == "txt" and not args.output
    reps = scan_many(targets, live=live)
    # CI gate
    rc = 0
    order = ["clean", "low-risk", "suspicious", "malicious"]
    vmap = {"CLEAN (no notable indicators)": "clean",
            "LOW RISK — review hardening": "low-risk",
            "SUSPICIOUS": "suspicious",
            "LIKELY MALICIOUS": "malicious"}
    if args.fail_on:
        want = order.index(args.fail_on)
        for r_ in reps:
            got = order.index(vmap.get(r_.get("verdict", {}).get("verdict", ""), "clean"))
            if got >= want:
                print("[FAIL] " + r_["file"] + " verdict=" + r_["verdict"]["verdict"], file=sys.stderr)
                rc = 2
    if args.output or outfmt != "txt":
        fn, _ext = EXPORTERS[outfmt]
        return _emit(fn(reps, min_sev), args.output) or rc
    if len(reps) == 1:
        r_ = reps[0]
        if args.quiet:
            render_overview(r_)
            render_verdict(r_)
        elif args.entropy:
            render_overview(r_)
            render_sections(r_)
            render_verdict(r_)
        elif args.iocs or args.strings:
            render_overview(r_)
            render_iocs(r_, limit=25)
            if args.strings:
                render_strings(r_, CONFIG.get("show_strings", 25))
            render_findings(r_, min_sev)
            render_verdict(r_)
        else:
            render_report(r_, min_sev, verbose=True,
                          show_strings=CONFIG.get("show_strings", 0) if args.strings else 0)
    else:
        render_batch_summary(reps)
        if not args.quiet:
            for r_ in reps:
                render_verdict(r_)
                render_findings(r_, min_sev, verbose=False)
    return rc
