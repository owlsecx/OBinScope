from __future__ import annotations

from .rendering import write_private
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .identity import __version__
from .analysis_engine import file_format, is_wanted, iter_targets, scan_many
from .app import set_no_color
from .byte_level_helpers_bounds_checked_never_raise_on_bad_input import plain
from .configuration import CONFIG, CONFIG_PROBLEMS
from .demo_sample_synthesis_minimal_but_structurally_valid_images import run_demo
from .finding_model_rule_catalog import RULES, SEVERITIES, rule_meta
from .rendering import EXPORTERS, render_batch_summary, render_findings, render_iocs, render_overview, render_report, render_sections, render_strings, render_verdict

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
  OBinScope --path ./bin -o report.html          page with every program
  OBinScope --version

exit codes: 0 fine · 1 error, or a file that could not be read · 2 --fail-on reached or wrong option · 3 self-test failed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            write_private(p, text)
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
    parser.add_argument("--format-out", dest="outfmt", choices=list(EXPORTERS), default=None,
                        help="export format (default: from the name of -o, else txt)")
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
        if not args.max_mb > 0:
            parser.error("--max-mb must be more than 0")
        CONFIG["max_file_mb"] = args.max_mb
    if args.keep_demo and not args.demo:
        parser.error("--keep-demo belongs to --demo")
    for problem in CONFIG_PROBLEMS:
        print("[!] " + problem, file=sys.stderr)
    if args.no_recursive:
        CONFIG["recursive"] = False
    if args.min_severity:
        CONFIG["min_severity"] = args.min_severity
    min_sev = CONFIG.get("min_severity", "info")
    outfmt = "json" if args.json else args.outfmt or {e: k for k, (_, e) in EXPORTERS.items()}.get(Path(args.output or "").suffix.lower(), "txt")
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
        parser.error("--path FILE|DIR is required (or --demo, --list-rules)")
    p = Path(args.path).expanduser()
    if not p.exists():
        print("[ERROR] no such file or folder: " + plain(args.path), file=sys.stderr)
        return 1
    targets, other, unread = iter_targets(args.path, CONFIG.get("recursive", True), args.format)
    for u in unread:
        print("[!] not read: " + u, file=sys.stderr)
    if other:
        print(f"[!] {other} file(s) are no {'program' if args.format == 'auto' else args.format + ' file'} and were left out", file=sys.stderr)
    if p.is_file():
        try:
            kind = file_format(str(p))
        except OSError as e:
            print(f"[ERROR] {plain(str(p))}: {e.strerror}", file=sys.stderr)
            return 1
        if not is_wanted(kind, args.format):
            print(f"[ERROR] {plain(str(p))} is {kind}, not {args.format}", file=sys.stderr)
            return 1
    if not targets:
        print("[ERROR] no program found in " + plain(args.path), file=sys.stderr)
        return 1
    live = sys.stderr.isatty() and not args.quiet and outfmt == "txt" and not args.output
    reps = scan_many(targets, live=live)
    for r_ in reps:
        r_["want_strings"] = args.strings and not r_.get("error")
    # CI gate
    rc = 1 if unread or any(r_.get("error") for r_ in reps) else 0
    order = ["clean", "low-risk", "suspicious", "malicious"]
    for r_ in reps if args.fail_on else []:
        got = r_["verdict"]["level"]
        if got in order and order.index(got) >= order.index(args.fail_on):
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
                render_strings(r_, CONFIG["show_strings"])
            render_findings(r_, min_sev)
            render_verdict(r_)
        else:
            render_report(r_, min_sev, verbose=True)
    else:
        render_batch_summary(reps)
        if not args.quiet:
            for r_ in reps:
                print("\n  " + r_["file"])
                render_verdict(r_)
                render_findings(r_, min_sev, verbose=False)
    return rc
