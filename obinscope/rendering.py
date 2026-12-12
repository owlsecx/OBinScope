from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from . import __version__, __website__
from .analysis_engine import grade_color
from .ansi_colour_system import C, _strip_ansi, color
from .byte_level_helpers_bounds_checked_never_raise_on_bad_input import entropy_colored, entropy_label, human_size, sparkline
from .configuration import CONFIG, _APP_DIR
from .elf_parser import _ELF_SUSP_CAT
from .finding_model_rule_catalog import SEVERITIES, _SEV_COLOR, filter_findings, sev_label
from .pe_portable_executable_parser import PACKER_SECTIONS, _API_CATEGORY
from .ui_primitives import err, info, ok, print_header, section, stamp, table, warn, wrap_print

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0, min(100, score)) / 100))
    clr = C.GREEN if score >= 75 else C.YELLOW if score >= 50 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def render_overview(rep: Dict[str, Any]) -> None:
    section("File")
    print("  │ " + color("Path      ", C.DIM) + color(rep["file"], C.WHITE))
    print("  │ " + color("Size      ", C.DIM) + human_size(rep.get("size", 0)) +
          (color("  (truncated scan)", C.ORANGE) if rep.get("truncated") else ""))
    print("  │ " + color("Format    ", C.DIM) + color(rep.get("format", "?").upper(), C.CYAN + C.BOLD))
    for k in ("md5", "sha1", "sha256"):
        if rep.get("hashes", {}).get(k):
            print("  │ " + color(k.upper().ljust(10), C.DIM) + rep["hashes"][k])
    fz = rep.get("fuzzy", {})
    if fz:
        print("  │ " + color("Entropy   ", C.DIM) + entropy_colored(fz.get("overall_entropy", 0)) +
              color("  " + entropy_label(fz.get("overall_entropy", 0)), C.DIM))
        print("  │ " + color("Profile   ", C.DIM) + color(sparkline(rep.get("entropy_profile", [])), C.CYAN))
        print("  │ " + color("Fuzzy     ", C.DIM) + fz.get("size_bucket", "") + " · " +
              fz.get("profile_hash", "") + " · printable " + str(fz.get("printable_ratio", 0)) +
              " · zero " + str(fz.get("zero_ratio", 0)))
    if rep.get("summary"):
        section("Header Summary")
        for k, v in rep["summary"].items():
            print("  │ " + color(k.ljust(16), C.DIM) + color(str(v)[:100], C.WHITE))


def render_sections(rep: Dict[str, Any]) -> None:
    p = rep.get("parsed", {})
    fmt = rep.get("format")
    if fmt == "pe" and p.get("sections"):
        section("PE Sections")
        rows = []
        for s in p["sections"]:
            flags = s["flags"]
            fl = color(flags, C.RED + C.BOLD) if "W" in flags and "X" in flags else flags
            nm = color(s["name"], C.RED) if s["name"] in PACKER_SECTIONS else s["name"]
            rows.append([nm, hex(s["virtual_address"]), hex(s["virtual_size"]), hex(s["raw_size"]),
                         fl, entropy_colored(s["entropy"]), entropy_label(s["entropy"])])
        table(["Name", "VA", "VSize", "RawSize", "Flags", "Entropy", "Class"], rows)
    elif fmt == "elf":
        if p.get("segments"):
            section("ELF Program Headers")
            rows = []
            for s in p["segments"]:
                fl = color(s["flags"], C.RED + C.BOLD) if "W" in s["flags"] and "X" in s["flags"] \
                    and s["type"] == "LOAD" else s["flags"]
                rows.append([s["type"], hex(s["offset"]), hex(s["vaddr"]), hex(s["filesz"]),
                             hex(s["memsz"]), fl, entropy_colored(s["entropy"]) if s["entropy"] else "-"])
            table(["Type", "Offset", "VAddr", "FileSz", "MemSz", "Flags", "Entropy"], rows)
        if p.get("sections"):
            section("ELF Sections")
            rows = [[s["name"] or "-", s["type"], hex(s["offset"]), hex(s["size"]), s["flags"],
                     entropy_colored(s["entropy"]) if s["entropy"] else "-"]
                    for s in p["sections"] if s["type_raw"] != 0][:60]
            table(["Name", "Type", "Offset", "Size", "Flags", "Entropy"], rows)
    elif fmt in ("macho", "fat"):
        for sl in (p.get("slices", []) if fmt == "fat" else [p]):
            section("Mach-O Segments" + ((" — " + sl.get("arch", "")) if fmt == "fat" else ""))
            rows = []
            for s in sl.get("segments", []):
                ip = s["initprot"]
                ipc = color(ip, C.RED + C.BOLD) if "w" in ip and "x" in ip else ip
                rows.append([s["name"] or "-", hex(s["vmaddr"]), hex(s["filesize"]), ipc, s["maxprot"],
                             str(len(s["sections"])), entropy_colored(s["entropy"]) if s["filesize"] else "-"])
            table(["Segment", "VMAddr", "FileSize", "Init", "Max", "#Sect", "Entropy"], rows)


def render_imports(rep: Dict[str, Any], limit: int = 12) -> None:
    p = rep.get("parsed", {})
    fmt = rep.get("format")
    susp = p.get("suspicious_imports", {})
    if fmt == "fat":
        susp = {}
        for sl in p.get("slices", []):
            for k, v in sl.get("suspicious_imports", {}).items():
                susp.setdefault(k, [])
                susp[k] = sorted(set(susp[k]) | set(v))
    if fmt == "pe":
        imps = p.get("imports", {})
        if imps:
            section("Imports (" + str(len(imps)) + " DLLs)")
            for dll, funcs in list(imps.items())[:limit]:
                print("  │ " + color(dll, C.CYAN) + color("  (" + str(len(funcs)) + ")", C.DIM))
                shown = []
                for fn in funcs[:14]:
                    shown.append(color(fn, C.RED) if fn in _API_CATEGORY else fn)
                print("  │   " + ", ".join(shown) + (color(" …", C.DIM) if len(funcs) > 14 else ""))
            if len(imps) > limit:
                print("  │ " + color("… " + str(len(imps) - limit) + " more DLLs", C.DIM))
        if p.get("delay_imports"):
            print("  │ " + color("Delay-load: ", C.DIM) + ", ".join(list(p["delay_imports"])[:10]))
        ex = p.get("exports", {})
        if ex.get("names"):
            section("Exports (" + str(ex.get("count", 0)) + ") — " + (ex.get("dll_name") or "?"))
            print("  │ " + ", ".join(ex["names"][:30]) + (" …" if len(ex["names"]) > 30 else ""))
            if ex.get("forwarders"):
                print("  │ " + color("forwarders: ", C.DIM) + ", ".join(ex["forwarders"][:8]))
        if p.get("resources"):
            section("Resources (" + str(len(p["resources"])) + ")")
            rows = [[r_["path"][:40], human_size(r_["size"]), entropy_colored(r_["entropy"]),
                     color(r_["embedded"], C.RED) if r_["embedded"] else "-"] for r_ in p["resources"][:20]]
            table(["Path", "Size", "Entropy", "Embedded"], rows)
    elif fmt == "elf":
        if p.get("needed"):
            section("Needed Libraries")
            for lib in p["needed"]:
                print("  │ " + color(lib, C.CYAN))
        if p.get("imports"):
            section("Dynamic Imports (" + str(len(p["imports"])) + ")")
            shown = [color(fn, C.RED) if fn in _ELF_SUSP_CAT else fn for fn in p["imports"][:60]]
            wrap_print(", ".join(_strip_ansi(x) for x in shown), 6, C.WHITE)
    elif fmt in ("macho", "fat"):
        for sl in (p.get("slices", []) if fmt == "fat" else [p]):
            if sl.get("dylibs"):
                section("Linked Dylibs" + ((" — " + sl.get("arch", "")) if fmt == "fat" else ""))
                for d in sl["dylibs"][:30]:
                    weak = color("  (weak)", C.ORANGE) if d in sl.get("weak_dylibs", []) else ""
                    print("  │ " + color(d, C.CYAN) + weak)
            if sl.get("rpaths"):
                print("  │ " + color("rpaths: ", C.DIM) + ", ".join(sl["rpaths"]))
    if susp:
        section("Suspicious Capabilities")
        for cat, fns in sorted(susp.items()):
            print("  │ " + color(cat.ljust(12), C.ORANGE + C.BOLD) + " " + ", ".join(fns[:12]))


def render_iocs(rep: Dict[str, Any], limit: int = 10) -> None:
    iocs = rep.get("iocs", {})
    any_ = False
    labels = [("urls", "URLs"), ("ips", "IPv4"), ("domains", "Domains"), ("emails", "E-mails"),
              ("onion", "Onion"), ("registry", "Registry"), ("persistence_keys", "Autorun keys"),
              ("suspicious_paths", "Susp. paths"), ("commands", "Commands"), ("wallets", "Wallets"),
              ("anti_analysis", "Anti-analysis"), ("base64", "Base64 blobs")]
    section("IOCs from " + str(rep.get("strings_total", 0)) + " extracted strings")
    for key, lab in labels:
        vals = iocs.get(key, [])
        if not vals:
            continue
        any_ = True
        print("  │ " + color(lab.ljust(14), C.YELLOW) + color("(" + str(len(vals)) + ")", C.DIM))
        for v in vals[:limit]:
            print("  │    " + color(v[:110], C.WHITE))
    if not any_:
        print("  │ " + color("no IOCs extracted", C.DIM))
    if rep.get("embedded"):
        section("Embedded Executables")
        for e in rep["embedded"][:12]:
            print("  │ " + color(e["type"].ljust(12), C.RED) + " @ " + hex(e["offset"]))


def render_strings(rep: Dict[str, Any], n: int = 25) -> None:
    section("Strings sample (" + str(min(n, len(rep.get("strings_sample", [])))) + " of " +
            str(rep.get("strings_total", 0)) + ")")
    for s in rep.get("strings_sample", [])[:n]:
        print("  │ " + color(s[:110], C.DIM))


def render_findings(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    ff = filter_findings(rep.get("findings", []), min_sev)
    section("Findings (" + str(len(ff)) + ")")
    if not ff:
        print("  │ " + color("no findings at or above " + min_sev, C.GREEN))
        return
    for f in ff:
        tags = " ".join(t for t in (f.get("mitre", ""), f.get("capec", "")) if t and t != "CAPEC-0")
        print("  │ " + sev_label(f["severity"]) + color(f["id"].ljust(10), C.DIM) + color(f["title"], C.WHITE))
        if f.get("detail"):
            print("  │" + " " * 21 + color(f["detail"][:120], C.CYAN))
        if verbose and f.get("evidence"):
            print("  │" + " " * 21 + color("evidence: " + f["evidence"][:150], C.DIM))
        if verbose and tags:
            print("  │" + " " * 21 + color(tags, C.MAGENTA))
        if verbose and f.get("remediation") and f["severity"] in ("critical", "high", "medium"):
            print("  │" + " " * 21 + color("→ " + f["remediation"][:150], C.BLUE))


def render_verdict(rep: Dict[str, Any]) -> None:
    v = rep.get("verdict", {})
    section("Verdict")
    g = v.get("grade", "?")
    vclr = C.RED + C.BOLD if "MALICIOUS" in v.get("verdict", "") else \
        C.ORANGE if "SUSPICIOUS" in v.get("verdict", "") else C.GREEN
    print("  │ Grade     " + grade_color(g).ljust(4) + "   " + score_bar(v.get("safety", 0)) +
          "  safety " + str(v.get("safety", 0)) + "/100")
    print("  │ Suspicion " + str(v.get("suspicion", 0)) + "/100")
    print("  │ Verdict   " + color(v.get("verdict", "?"), vclr))
    cnt = v.get("counts", {})
    print("  │ Counts    " + "  ".join(color(s[0].upper() + ":" + str(cnt.get(s, 0)), _SEV_COLOR[s])
                                       for s in SEVERITIES))
    for c_ in v.get("combos", []):
        print("  │ " + color("⚑ " + c_, C.RED))
    if rep.get("parsed", {}).get("warnings"):
        for wmsg in rep["parsed"]["warnings"][:6]:
            print("  │ " + color("parser: " + wmsg, C.ORANGE))


def render_report(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True,
                  show_strings: int = 0) -> None:
    print_header("OBinScope — " + Path(rep["file"]).name)
    if rep.get("error"):
        err(rep["file"] + ": " + rep["error"])
        return
    render_overview(rep)
    render_sections(rep)
    render_imports(rep)
    render_iocs(rep)
    if show_strings:
        render_strings(rep, show_strings)
    render_findings(rep, min_sev, verbose)
    render_verdict(rep)
    print()


def render_batch_summary(reps: List[Dict[str, Any]]) -> None:
    print_header("Batch Summary — " + str(len(reps)) + " file(s)")
    rows = []
    for r_ in sorted(reps, key=lambda x: x.get("verdict", {}).get("safety", 100)):
        v = r_.get("verdict", {})
        cnt = v.get("counts", {})
        rows.append([Path(r_["file"]).name[:34], (r_.get("format") or "?").upper(),
                     grade_color(v.get("grade", "?")), str(v.get("suspicion", 0)),
                     str(cnt.get("critical", 0)) + "/" + str(cnt.get("high", 0)) + "/" + str(cnt.get("medium", 0)),
                     r_.get("error") or v.get("verdict", "")[:28]])
    table(["File", "Fmt", "Grade", "Susp", "C/H/M", "Verdict"], rows)


def _plain_findings(rep: Dict[str, Any], min_sev: str) -> List[Dict[str, str]]:
    return filter_findings(rep.get("findings", []), min_sev)


def report_to_txt(reps: List[Dict[str, Any]], min_sev: str = "info") -> str:
    out = io.StringIO()
    out.write("OBinScope " + __version__ + " — Static Executable Triage Report\n")
    out.write("Generated: " + stamp() + "   (" + __website__ + ")\n")
    out.write("=" * 72 + "\n")
    for r_ in reps:
        v = r_.get("verdict", {})
        out.write("\nFILE     : " + r_["file"] + "\n")
        if r_.get("error"):
            out.write("ERROR    : " + r_["error"] + "\n")
            continue
        out.write("FORMAT   : " + str(r_.get("format", "")).upper() + "\n")
        out.write("SIZE     : " + str(r_.get("size", 0)) + " bytes\n")
        for k, h in r_.get("hashes", {}).items():
            out.write(k.upper().ljust(9) + ": " + h + "\n")
        out.write("ENTROPY  : " + str(r_.get("fuzzy", {}).get("overall_entropy", "")) + "\n")
        out.write("GRADE    : " + v.get("grade", "?") + "  (safety " + str(v.get("safety", 0)) +
                  "/100, suspicion " + str(v.get("suspicion", 0)) + "/100)\n")
        out.write("VERDICT  : " + v.get("verdict", "") + "\n")
        for c_ in v.get("combos", []):
            out.write("  ! " + c_ + "\n")
        if r_.get("summary"):
            out.write("-" * 72 + "\n")
            for k, val in r_["summary"].items():
                out.write("  " + k.ljust(18) + str(val) + "\n")
        out.write("-" * 72 + "\nFINDINGS\n")
        for f in _plain_findings(r_, min_sev):
            out.write("  [" + f["severity"].upper() + "] " + f["id"] + " " + f["title"] + "\n")
            if f["detail"]:
                out.write("      detail     : " + f["detail"] + "\n")
            if f["evidence"]:
                out.write("      evidence   : " + f["evidence"] + "\n")
            if f["mitre"] or f["capec"]:
                out.write("      tags       : " + " ".join(x for x in (f["mitre"], f["capec"]) if x) + "\n")
            if f["remediation"]:
                out.write("      remediation: " + f["remediation"] + "\n")
        iocs = r_.get("iocs", {})
        flat = [(k, x) for k in ("urls", "ips", "domains", "onion", "registry", "commands") for x in iocs.get(k, [])]
        if flat:
            out.write("-" * 72 + "\nIOCS\n")
            for k, x in flat[:100]:
                out.write("  " + k.ljust(10) + x + "\n")
    return out.getvalue()


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def report_to_md(reps: List[Dict[str, Any]], min_sev: str = "info") -> str:
    lines = ["# OBinScope Static Triage Report", "",
             "_Generated " + stamp() + " by OBinScope " + __version__ + " — " + __website__ + "_", ""]
    lines += ["| File | Format | Grade | Suspicion | Verdict |", "|---|---|---|---|---|"]
    for r_ in reps:
        v = r_.get("verdict", {})
        lines.append("| " + _md_escape(Path(r_["file"]).name) + " | " + str(r_.get("format", "")).upper() +
                     " | **" + v.get("grade", "?") + "** | " + str(v.get("suspicion", 0)) + " | " +
                     _md_escape(r_.get("error") or v.get("verdict", "")) + " |")
    for r_ in reps:
        if r_.get("error"):
            continue
        lines += ["", "## " + _md_escape(Path(r_["file"]).name), ""]
        lines.append("- **SHA-256:** `" + r_.get("hashes", {}).get("sha256", "") + "`")
        lines.append("- **Entropy:** " + str(r_.get("fuzzy", {}).get("overall_entropy", "")))
        for k, val in r_.get("summary", {}).items():
            lines.append("- **" + _md_escape(k) + ":** " + _md_escape(str(val)))
        ff = _plain_findings(r_, min_sev)
        if ff:
            lines += ["", "| Sev | ID | Finding | Detail | ATT&CK | Remediation |", "|---|---|---|---|---|---|"]
            for f in ff:
                lines.append("| " + f["severity"] + " | " + f["id"] + " | " + _md_escape(f["title"]) + " | " +
                             _md_escape(f["detail"][:120]) + " | " + f["mitre"] + " | " +
                             _md_escape(f["remediation"][:140]) + " |")
    return "\n".join(lines) + "\n"


def _jsonable(rep: Dict[str, Any]) -> Dict[str, Any]:
    r_ = dict(rep)
    r_.pop("strings_sample", None)
    return r_


def report_to_json(reps: List[Dict[str, Any]], min_sev: str = "info") -> str:
    out = []
    for r_ in reps:
        j = _jsonable(r_)
        j["findings"] = _plain_findings(r_, min_sev)
        out.append(j)
    return json.dumps({"tool": "OBinScope", "version": __version__, "generated": stamp(),
                       "reports": out}, indent=2, default=str)


def report_to_csv(reps: List[Dict[str, Any]], min_sev: str = "info") -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["file", "format", "sha256", "grade", "suspicion", "verdict", "severity", "id",
                 "title", "detail", "evidence", "mitre", "capec", "remediation"])
    for r_ in reps:
        v = r_.get("verdict", {})
        ff = _plain_findings(r_, min_sev) or [{"severity": "", "id": "", "title": "", "detail": r_.get("error", ""),
                                              "evidence": "", "mitre": "", "capec": "", "remediation": ""}]
        for f in ff:
            wr.writerow([r_["file"], r_.get("format", ""), r_.get("hashes", {}).get("sha256", ""),
                         v.get("grade", ""), v.get("suspicion", ""), v.get("verdict", ""),
                         f["severity"], f["id"], f["title"], f["detail"], f["evidence"],
                         f["mitre"], f["capec"], f["remediation"]])
    return buf.getvalue()


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def report_to_sarif(reps: List[Dict[str, Any]], min_sev: str = "info") -> str:
    used: Dict[str, Dict[str, Any]] = {}
    results = []
    for r_ in reps:
        for f in _plain_findings(r_, min_sev):
            if f["id"] not in used:
                tags = [t for t in (f["mitre"], f["capec"]) if t and t != "CAPEC-0"]
                used[f["id"]] = {
                    "id": f["id"], "name": re.sub(r"[^A-Za-z0-9]+", "", f["title"].title())[:60],
                    "shortDescription": {"text": f["title"]},
                    "help": {"text": f["remediation"] or f["title"]},
                    "defaultConfiguration": {"level": _SARIF_LEVEL.get(f["severity"], "note")},
                    "properties": {"tags": tags + ["security"],
                                   "security-severity": str({"critical": 9.5, "high": 8.0, "medium": 5.5,
                                                             "low": 3.0, "info": 0.0}[f["severity"]])},
                }
            uri = Path(r_["file"]).as_posix()
            results.append({
                "ruleId": f["id"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["title"] + (": " + f["detail"] if f["detail"] else "")},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}},
                               "logicalLocations": [{"name": f.get("where") or "file"}]}],
                "partialFingerprints": {"sha256/v1": r_.get("hashes", {}).get("sha256", "")},
            })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OBinScope", "version": __version__,
                                      "informationUri": "https://" + __website__,
                                      "rules": list(used.values())}},
                  "results": results}],
    }
    return json.dumps(sarif, indent=2)


EXPORTERS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
             "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
             "sarif": (report_to_sarif, ".sarif")}


def _safe_name(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(path).name or "report")[:60]


def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)


def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False


def offer_export(reports: List[Dict[str, Any]], label: str = "") -> None:
    if not reports:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  SARIF 2.1.0")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    key = {"1": "txt", "2": "md", "3": "json", "4": "csv", "5": "sarif"}.get(fmt, "txt")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "obinscope-" + (label or _safe_name(reports[0]["file"])) + "-" + ts
    fn, ext = EXPORTERS[key]
    offer_save(fn(reports, CONFIG.get("min_severity", "info")), base + ext, ask_first=False)


def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
