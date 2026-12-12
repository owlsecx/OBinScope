from __future__ import annotations

import math
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import app as ui
from . import __version__
from .ansi_colour_system import C, color
from .byte_level_helpers_bounds_checked_never_raise_on_bad_input import entropy_profile, file_hashes, fuzzy_summary, human_size
from .configuration import CONFIG
from .elf_parser import elf_findings, parse_elf
from .finding_model_rule_catalog import SEVERITIES, _SEV_WEIGHT, finding, sort_findings
from .format_detection_embedded_executables import detect_format, find_embedded
from .mach_o_parser_thin_fat_universal import MH_PIE, macho_findings, parse_fat, parse_macho_thin
from .pe_portable_executable_parser import parse_pe, pe_findings
from .strings_extraction_ioc_mining import extract_strings, ioc_findings, mine_iocs
from .ui_primitives import progress_bar, stamp

def _letter(score: float) -> str:
    if score >= 97: return "A+"
    if score >= 88: return "A"
    if score >= 75: return "B"
    if score >= 60: return "C"
    if score >= 45: return "D"
    if score >= 30: return "E"
    return "F"


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}


def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))


_MALICIOUS_COMBOS = [
    ({"PE-004"}, 30, "process-injection capability"),
    ({"PE-003", "PE-001"}, 10, "packed with a known packer"),
    ({"PE-008", "PE-009"}, 15, "keylogger with network exfil capability"),
    ({"PE-005", "PE-011"}, 10, "manual import resolution"),
    ({"PE-007", "GEN-014"}, 20, "crypto + ransom indicators"),
    ({"GEN-012", "PE-009"}, 10, "download-and-execute pattern"),
    ({"ELF-008", "ELF-013"}, 10, "network + command execution (reverse shell pattern)"),
    ({"ELF-009", "ELF-015"}, 12, "packed + anti-debug"),
    ({"GEN-007", "PE-027"}, 12, "persistence installation"),
    ({"GEN-004", "GEN-003"}, 10, "encrypted container with embedded payload"),
    ({"MACHO-008", "MACHO-002"}, 10, "unsigned with suspicious symbols"),
]


def compute_verdict(ff: List[Dict[str, str]]) -> Dict[str, Any]:
    ids = {f["id"] for f in ff}
    raw = 0
    for f in ff:
        raw += _SEV_WEIGHT.get(f["severity"], 0)
    reasons: List[str] = []
    for combo, bonus, why in _MALICIOUS_COMBOS:
        if combo <= ids:
            raw += bonus
            reasons.append(why)
    # diminishing returns so huge findings lists stay in range
    suspicion = min(100, int(round(100 * (1 - math.exp(-raw / 70.0)))))
    safety = 100 - suspicion
    grade = _letter(safety)
    crit = sum(1 for f in ff if f["severity"] == "critical")
    high = sum(1 for f in ff if f["severity"] == "high")
    if crit and grade in ("A+", "A", "B", "C"):
        grade = "D"
    if high >= 3 and grade in ("A+", "A", "B"):
        grade = "C"
    if suspicion >= 70 or crit >= 2 or (crit and high >= 2):
        verdict = "LIKELY MALICIOUS"
    elif suspicion >= 40 or crit or high >= 2:
        verdict = "SUSPICIOUS"
    elif suspicion >= 15:
        verdict = "LOW RISK — review hardening"
    else:
        verdict = "CLEAN (no notable indicators)"
    return {"suspicion": suspicion, "safety": safety, "grade": grade, "verdict": verdict,
            "raw_points": raw, "combos": reasons,
            "counts": {s: sum(1 for f in ff if f["severity"] == s) for s in SEVERITIES}}


def _format_summary(fmt: str, parsed: Dict[str, Any]) -> Dict[str, str]:
    s: Dict[str, str] = {}
    if fmt == "pe":
        c = parsed.get("coff", {})
        o = parsed.get("optional", {})
        s["Type"] = (o.get("magic", "PE") + (" DLL" if parsed.get("is_dll") else " EXE") +
                     (" (.NET)" if parsed.get("is_dotnet") else ""))
        s["Machine"] = str(c.get("machine", "?"))
        s["Subsystem"] = str(o.get("subsystem", "?"))
        s["Timestamp"] = str(c.get("timestamp_str", "?"))
        s["Entry point"] = hex(o.get("entry_point", 0)) + " (" + (parsed.get("entry_section") or "?") + ")"
        s["Image base"] = str(o.get("image_base", "?"))
        s["Sections"] = str(len(parsed.get("sections", [])))
        s["Imports"] = str(sum(len(v) for v in parsed.get("imports", {}).values())) + " funcs / " + \
            str(len(parsed.get("imports", {}))) + " DLLs"
        s["Exports"] = str(parsed.get("exports", {}).get("count", 0))
        s["Imphash"] = parsed.get("imphash", "") or "-"
        s["Signed"] = "yes (Authenticode blob)" if parsed.get("signature") else "no"
        s["Rich header"] = ("yes, " + str(len(parsed["rich"]["entries"])) + " entries" +
                            ("" if parsed["rich"]["checksum_valid"] else " (BAD checksum)")) \
            if parsed.get("rich") else "no"
        s["Compiler"] = ", ".join(parsed.get("compiler", [])) or "unknown"
        s["Mitigations"] = ", ".join(x for x in o.get("dll_characteristics", [])
                                     if x in ("DYNAMIC_BASE", "NX_COMPAT", "GUARD_CF",
                                              "HIGH_ENTROPY_VA")) or "none"
        ov = parsed.get("overlay")
        s["Overlay"] = (human_size(ov["size"]) + " @ " + hex(ov["offset"])) if ov else "none"
    elif fmt == "elf":
        h = parsed.get("header", {})
        sec = parsed.get("security", {})
        s["Type"] = parsed.get("class", "ELF") + " " + str(h.get("type", "?"))
        s["Machine"] = str(h.get("machine", "?"))
        s["Endian / ABI"] = parsed.get("endian", "?") + " / " + parsed.get("osabi", "?")
        s["Entry point"] = hex(h.get("entry", 0))
        s["Interpreter"] = parsed.get("interpreter") or "-"
        s["Needed libs"] = ", ".join(parsed.get("needed", [])[:6]) or "-"
        s["PIE"] = str(sec.get("pie", "?"))
        s["NX"] = "yes" if sec.get("nx") else "NO"
        s["RELRO"] = str(sec.get("relro", "?"))
        s["Canary"] = "yes" if sec.get("canary") else "no"
        s["FORTIFY"] = (str(len(sec.get("fortify", []))) + " _chk funcs") if sec.get("fortify") else "no"
        s["RPATH/RUNPATH"] = ":".join(sec.get("rpath", []) + sec.get("runpath", [])) or "-"
        s["Stripped"] = "yes" if sec.get("stripped") else "no"
        s["Linking"] = "static" if sec.get("static") else "dynamic"
        s["Dyn. imports"] = str(len(parsed.get("imports", [])))
    elif fmt in ("macho", "fat"):
        slices = parsed.get("slices", [parsed]) if fmt == "fat" else [parsed]
        if fmt == "fat":
            s["Type"] = "Universal (FAT" + ("64" if parsed.get("fat64") else "") + ") — " + \
                str(len(parsed.get("arches", []))) + " arch(es)"
            s["Architectures"] = ", ".join(a["cpu"] for a in parsed.get("arches", []))
        for sl in slices:
            pre = (sl.get("arch", "") + " ") if fmt == "fat" else ""
            s[pre + "Kind"] = str(sl.get("magic", "?")) + " " + str(sl.get("filetype", "?")) + " " + str(sl.get("cpu", ""))
            s[pre + "PIE"] = "yes" if sl.get("flags_raw", 0) & MH_PIE else "no"
            cs = sl.get("code_signature")
            s[pre + "Code signature"] = ("adhoc" if cs and cs.get("adhoc") else "CMS-signed") if cs else "none"
            s[pre + "Dylibs"] = str(len(sl.get("dylibs", [])))
            s[pre + "Load cmds"] = str(len(sl.get("load_commands", [])))
            if sl.get("encryption"):
                s[pre + "Encrypted"] = "cryptid=" + str(sl["encryption"]["cryptid"])
    return s


def analyze_bytes(data: bytes, name: str = "<memory>", truncated: bool = False,
                  orig_size: Optional[int] = None,
                  opts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    o = dict(CONFIG)
    if opts:
        o.update(opts)
    thresh = float(o.get("entropy_threshold", 7.2))
    t0 = time.time()
    fmt = detect_format(data)
    rep: Dict[str, Any] = {"file": name, "size": orig_size if orig_size is not None else len(data),
                           "scanned_bytes": len(data), "format": fmt, "analyzed_at": stamp(),
                           "tool": "OBinScope " + __version__, "truncated": truncated}
    rep["hashes"] = file_hashes(data)
    rep["fuzzy"] = fuzzy_summary(data)
    ff: List[Dict[str, str]] = []
    parsed: Dict[str, Any] = {}
    try:
        if fmt == "pe":
            parsed = parse_pe(data)
            ff += pe_findings(parsed, thresh)
        elif fmt == "elf":
            parsed = parse_elf(data)
            ff += elf_findings(parsed, thresh)
        elif fmt == "macho":
            parsed = parse_macho_thin(data)
            ff += macho_findings(parsed, thresh)
        elif fmt == "fat":
            parsed = parse_fat(data)
            if len(parsed.get("slices", [])) > 1:
                ff.append(finding("MACHO-009", ", ".join(a["cpu"] for a in parsed["arches"])))
            for sl in parsed.get("slices", []):
                ff += macho_findings(sl, thresh)
            if parsed.get("fatal"):
                ff.append(finding("GEN-002", "FAT header: " + parsed["fatal"]))
        elif fmt == "mz":
            parsed = {"format": "DOS MZ", "warnings": ["MZ header without valid PE signature"]}
            ff.append(finding("GEN-002", "MZ executable with missing/invalid PE header"))
        else:
            parsed = {"format": "unknown", "warnings": []}
            ff.append(finding("GEN-001", "magic " + data[:8].hex()))
    except Exception as e:  # last-resort tolerance — a sample must never crash the tool
        parsed.setdefault("warnings", []).append("internal parser error: " + type(e).__name__ + ": " + str(e))
        ff.append(finding("GEN-002", "Parser exception " + type(e).__name__ + ": " + str(e)))
    rep["parsed"] = parsed
    rep["summary"] = _format_summary(fmt, parsed) if fmt in ("pe", "elf", "macho", "fat") else {}
    if truncated:
        ff.append(finding("GEN-009", "Only first " + human_size(len(data)) + " of " +
                          human_size(rep["size"]) + " scanned"))
    ent = rep["fuzzy"]["overall_entropy"]
    sect_pack = any(f["id"] in ("PE-001", "ELF-018") for f in ff)
    if ent >= max(7.0, thresh - 0.2) and len(data) >= 2048 and not sect_pack:
        ff.append(finding("GEN-003", "overall entropy " + str(ent) + " bits/byte"))
    # embedded executables
    emb = find_embedded(data)
    if fmt == "fat":
        offs = {a["offset"] for a in parsed.get("arches", [])}
        emb = [e for e in emb if e["offset"] not in offs]
    rep["embedded"] = emb
    if emb:
        ev = ", ".join(e["type"] + "@" + hex(e["offset"]) for e in emb[:6])
        ff.append(finding("GEN-004", str(len(emb)) + " embedded image(s)", ev))
    # strings + IOCs
    strings = extract_strings(data, int(o.get("min_string_len", 5)),
                              int(o.get("max_strings", 20000)), bool(o.get("utf16_strings", True)))
    rep["strings_total"] = len(strings)
    rep["strings_sample"] = [s["text"] for s in strings if len(s["text"]) >= 8][:200]
    iocs = mine_iocs(strings)
    rep["iocs"] = iocs
    ff += ioc_findings(iocs)
    # Mach-O / ELF / PE string-level anti-debug cross-check
    if fmt == "elf" and any("LD_PRELOAD" in s["text"] for s in strings[:20000]):
        if not any(f["id"] == "ELF-016" for f in ff):
            ff.append(finding("ELF-016", "LD_PRELOAD referenced in strings"))
    rep["findings"] = sort_findings(ff)
    rep["verdict"] = compute_verdict(rep["findings"])
    rep["entropy_profile"] = entropy_profile(data, 4096, 48)
    rep["elapsed_ms"] = int((time.time() - t0) * 1000)
    return rep


def analyze_file(path: str, opts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    o = dict(CONFIG)
    if opts:
        o.update(opts)
    p = Path(path).expanduser()
    limit = int(float(o.get("max_file_mb", 200)) * 1024 * 1024)
    base = {"file": str(p), "format": "error", "findings": [], "verdict": compute_verdict([]),
            "hashes": {}, "summary": {}, "size": 0}
    try:
        if p.is_symlink() and not o.get("follow_symlinks", False):
            base["error"] = "symlink skipped (follow_symlinks=false)"
            return base
        if not p.is_file():
            base["error"] = "not a regular file"
            return base
        size = p.stat().st_size
        with open(p, "rb") as f:          # read-only, never executed or mapped executable
            data = f.read(limit)
    except PermissionError:
        base["error"] = "permission denied"
        return base
    except OSError as e:
        base["error"] = "cannot read: " + str(e)
        return base
    return analyze_bytes(data, str(p), truncated=size > len(data), orig_size=size, opts=o)


def iter_targets(path: str, recursive: bool = True, only_exec: bool = True,
                 limit: int = 5000) -> List[str]:
    p = Path(path).expanduser()
    if p.is_file():
        return [str(p)]
    out: List[str] = []
    if not p.is_dir():
        return out
    walker = p.rglob("*") if recursive else p.glob("*")
    try:
        for f in walker:
            if len(out) >= limit:
                break
            try:
                if f.is_symlink() and not CONFIG.get("follow_symlinks", False):
                    continue
                if not f.is_file():
                    continue
                if only_exec:
                    with open(f, "rb") as fh:
                        head = fh.read(4096)
                    if detect_format(head) in ("unknown",):
                        continue
                out.append(str(f))
            except (OSError, PermissionError):
                continue
    except (OSError, PermissionError):
        pass
    return sorted(out)


def scan_many(paths: List[str], live: bool = True, opts: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    reps: List[Dict[str, Any]] = []
    total = len(paths)
    for i, pth in enumerate(paths, 1):
        if live and not ui._NO_COLOR and sys.stdout.isatty():
            sys.stdout.write("\r" + progress_bar(i, total, 30, Path(pth).name[:30].ljust(30)))
            sys.stdout.flush()
        reps.append(analyze_file(pth, opts))
    if live and not ui._NO_COLOR and sys.stdout.isatty() and total:
        sys.stdout.write("\r" + " " * 80 + "\r")
    return reps
