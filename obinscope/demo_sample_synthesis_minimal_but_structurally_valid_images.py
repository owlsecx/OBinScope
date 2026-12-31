from __future__ import annotations

from .configuration import usable
import shutil
import struct
import tempfile
from pathlib import Path
from typing import Any, List

from . import app as ui
from .analysis_engine import analyze_file, grade_color
from .ansi_colour_system import C, color
from .byte_level_helpers_bounds_checked_never_raise_on_bad_input import human_size
from .elf_parser import DF_1_NOW, DF_1_PIE, DF_BIND_NOW, DT_FLAGS, DT_FLAGS_1, DT_NEEDED, DT_NULL, DT_STRSZ, DT_STRTAB, DT_SYMTAB, PF_R, PF_W, PF_X
from .finding_model_rule_catalog import sev_label
from .format_detection_embedded_executables import MAGIC_ELF
from .mach_o_parser_thin_fat_universal import LC_REQ_DYLD, MH_PIE, VM_PROT_EXEC, VM_PROT_READ
from .pe_portable_executable_parser import SCN_CODE, SCN_EXEC, SCN_IDATA, SCN_READ, SCN_UDATA, SCN_WRITE
from .rendering import render_batch_summary
from .ui_primitives import Spinner, hint, info, ok, section, warn

def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def build_demo_pe(packed: bool = False) -> bytes:
    """
    Minimal PE32 executable with:
      · DOS stub, rich-like padding, COFF + optional header
      · .text / .rdata / .data sections (or UPX0/UPX1 for packed)
      · Import directory referencing kernel32 (LoadLibraryA + GetProcAddress
        or VirtualAllocEx/WriteProcessMemory/CreateRemoteThread for the
        'malicious' sample) so API heuristics fire
      · High-entropy .data when packed=True
    """
    # ---- section layout ----
    file_align, sect_align = 0x200, 0x1000
    soh = 0x200
    text = bytearray(b"\x33\xC0\xC3")                       # xor eax,eax ; ret
    text += b"\x90" * (0x100 - len(text))
    # Build a tiny IAT: IMAGE_IMPORT_DESCRIPTOR + name + thunks
    dll_name = b"KERNEL32.dll\x00"
    apis = (["VirtualAllocEx\x00", "WriteProcessMemory\x00", "CreateRemoteThread\x00",
             "LoadLibraryA\x00", "GetProcAddress\x00"] if not packed else
            ["LoadLibraryA\x00", "GetProcAddress\x00"])
    # Layout inside .rdata (VA base 0x2000)
    rdata_base_rva = 0x2000
    # Hint/Name entries first
    hn_blob = b""
    hn_offsets = []
    for a in apis:
        hn_offsets.append(len(hn_blob))
        hn_blob += struct.pack("<H", 0) + a.encode()
        hn_blob += b"\x00" * ((2 - len(hn_blob) % 2) % 2)
    dll_off = len(hn_blob)
    hn_blob += dll_name
    # INT (OriginalFirstThunk)
    int_off = _align(len(hn_blob), 4)
    hn_blob += b"\x00" * (int_off - len(hn_blob))
    int_start = int_off
    for off in hn_offsets:
        hn_blob += struct.pack("<I", rdata_base_rva + off)
    hn_blob += struct.pack("<I", 0)
    # IAT
    iat_off = len(hn_blob)
    for off in hn_offsets:
        hn_blob += struct.pack("<I", rdata_base_rva + off)
    hn_blob += struct.pack("<I", 0)
    # Import descriptor
    idt_off = len(hn_blob)
    hn_blob += struct.pack("<IIIII",
                           rdata_base_rva + int_start, 0, 0,
                           rdata_base_rva + dll_off,
                           rdata_base_rva + iat_off)
    hn_blob += b"\x00" * 20                                  # null terminator
    rdata = bytearray(hn_blob)
    rdata += b"\x00" * (0x200 - len(rdata) % 0x200)
    # .data — high-entropy when packed
    if packed:
        data = bytearray()
        x = 0xC0FFEE42
        for _ in range(0x800):
            x = (1103515245 * x + 12345) & 0x7FFFFFFF
            data.append((x >> 16) & 0xFF)
    else:
        data = bytearray(b"http://evil.example/c2\x00"
                         b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
                         b"powershell -enc AQAAA\x00"
                         b"IsDebuggerPresent\x00")
        data += b"\x00" * (0x200 - len(data) % 0x200)
    # ---- assemble PE ----
    text_va, rdata_va, data_va = 0x1000, 0x2000, 0x3000
    text_raw = soh
    rdata_raw = text_raw + _align(len(text), file_align)
    data_raw = rdata_raw + _align(len(rdata), file_align)
    size_image = data_va + _align(len(data), sect_align)
    # DOS header
    dos = bytearray(64)
    struct.pack_into("<H", dos, 0, 0x5A4D)
    struct.pack_into("<I", dos, 0x3C, 0x80)
    dos += b"This program cannot be run in DOS mode.\r\r\n$"
    dos += b"\x00" * (0x80 - len(dos))
    # PE + COFF
    pe = bytearray()
    pe += b"PE\x00\x00"
    pe += struct.pack("<HHIIIHH", 0x014C, 3, 0x5F5E100, 0, 0, 0xE0, 0x0102)  # EXECUTABLE|32BIT
    # Optional PE32
    pe += struct.pack("<HBB", 0x10B, 14, 0)                 # magic, linker
    pe += struct.pack("<IIIII", _align(len(text), file_align),
                      _align(len(rdata), file_align), 0, 0x1000, 0x1000)
    pe += struct.pack("<II", 0x400000, sect_align)          # ImageBase, SectAlign
    pe += struct.pack("<I", file_align)
    pe += struct.pack("<HHHHHH", 6, 0, 0, 0, 6, 0)          # OS / image / subsystem versions
    pe += struct.pack("<I", 0)                             # Win32Version
    pe += struct.pack("<II", size_image, soh)
    pe += struct.pack("<IHHI", 0, 3, 0, 0)                  # checksum, Console, DllChar=0 (no ASLR/DEP)
    pe += struct.pack("<IIIIII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    # Data directories (16 × 8)
    ddirs = [(0, 0)] * 16
    ddirs[1] = (rdata_base_rva + idt_off, 40)               # IMPORT
    ddirs[12] = (rdata_base_rva + iat_off, (len(apis) + 1) * 4)  # IAT
    for va, sz in ddirs:
        pe += struct.pack("<II", va, sz)
    # Section headers
    def sec_hdr(name: bytes, vsize: int, va: int, rsize: int, rptr: int, ch: int) -> bytes:
        return name.ljust(8, b"\x00")[:8] + struct.pack("<IIIIIIHHI",
                                                        vsize, va, rsize, rptr, 0, 0, 0, 0, ch)
    if packed:
        pe += sec_hdr(b"UPX0", 0x2000, text_va, 0, 0, SCN_EXEC | SCN_WRITE | SCN_READ | SCN_UDATA)
        pe += sec_hdr(b"UPX1", len(text), text_va + 0x2000, _align(len(text), file_align),
                      text_raw, SCN_EXEC | SCN_READ | SCN_CODE)
        pe += sec_hdr(b".rsrc", len(data), data_va, _align(len(data), file_align),
                      data_raw, SCN_READ | SCN_IDATA)
    else:
        pe += sec_hdr(b".text", len(text), text_va, _align(len(text), file_align),
                      text_raw, SCN_EXEC | SCN_READ | SCN_CODE)
        pe += sec_hdr(b".rdata", len(rdata), rdata_va, _align(len(rdata), file_align),
                      rdata_raw, SCN_READ | SCN_IDATA)
        pe += sec_hdr(b".data", len(data), data_va, _align(len(data), file_align),
                      data_raw, SCN_READ | SCN_WRITE | SCN_IDATA)
    # Pad to SizeOfHeaders
    hdr = dos + pe
    hdr += b"\x00" * (soh - len(hdr))
    # Section bodies (file-aligned)
    body = bytearray()
    body += text.ljust(_align(len(text), file_align), b"\x00")
    body += rdata.ljust(_align(len(rdata), file_align), b"\x00")
    body += data.ljust(_align(len(data), file_align), b"\x00")
    return bytes(hdr + body)


def build_demo_elf(pie: bool = True, fortified: bool = True) -> bytes:
    """Minimal little-endian ELF64 DYN/EXEC with PT_INTERP, PT_GNU_STACK, PT_DYNAMIC."""
    e_type = 3 if pie else 2
    # Layout
    ehsize, phentsize, phnum = 64, 56, 5
    # Load segments: one RX text, one RW data
    text = bytearray(b"\x48\x31\xC0\xC3")                   # xor rax,rax ; ret
    text += b"\x90" * (0x100 - len(text))
    # Dynamic strings + symbols for a couple of "suspicious" imports
    dynstr = b"\x00libc.so.6\x00system\x00ptrace\x00__stack_chk_fail\x00"
    if fortified:
        dynstr += b"__memcpy_chk\x00"
    needed_off = 1
    system_off = dynstr.index(b"system\x00")
    ptrace_off = dynstr.index(b"ptrace\x00")
    canary_off = dynstr.index(b"__stack_chk_fail\x00")
    # .dynsym: null + system + ptrace + canary (+ fortify)
    # Elf64_Sym: name(4) info(1) other(1) shndx(2) value(8) size(8)
    dynsym = bytearray(24)                                  # STN_UNDEF
    for off in (system_off, ptrace_off, canary_off):
        dynsym += struct.pack("<IBBHQQ", off, 0x12, 0, 0, 0, 0)   # GLOBAL FUNC UND
    if fortified:
        dynsym += struct.pack("<IBBHQQ", dynstr.index(b"__memcpy_chk\x00"), 0x12, 0, 0, 0, 0)
    # Dynamic entries
    # We place .dynstr / .dynsym at known RVAs inside the text load
    # Base VA for the executable image
    base = 0x400000 if not pie else 0
    text_va = base + 0x1000
    # Offsets inside the file: header + phdrs first
    phoff = ehsize
    hdr_end = ehsize + phentsize * phnum
    text_off = _align(hdr_end, 16)
    dynsym_off = text_off
    dynstr_off = dynsym_off + len(dynsym)
    text_body_off = dynstr_off + len(dynstr)
    # Build the RX load content = dynsym + dynstr + text
    load_payload = bytearray(dynsym) + bytearray(dynstr) + bytearray(text)
    load_end = text_off + len(load_payload)
    # Dynamic table lives in its own RW segment after the load
    data_off = _align(load_end, 8)
    dyn_va = base + 0x2000
    # DT entries
    dyn = bytearray()
    def d(tag: int, val: int) -> None:
        nonlocal dyn
        dyn += struct.pack("<qQ", tag, val)
    d(DT_NEEDED, needed_off)
    d(DT_STRTAB, text_va + (dynstr_off - text_off))
    d(DT_SYMTAB, text_va + (dynsym_off - text_off))
    d(DT_STRSZ, len(dynstr))
    d(DT_FLAGS, DF_BIND_NOW if pie else 0)
    d(DT_FLAGS_1, (DF_1_NOW | DF_1_PIE) if pie else 0)
    d(DT_NULL, 0)
    # Interpreter
    interp = b"/lib64/ld-linux-x86-64.so.2\x00"
    interp_off = data_off + len(dyn)
    phdrs = bytearray()
    phdrs += struct.pack("<IIQQQQQQ", 6, PF_R, phoff, base + phoff, base + phoff,
                         phentsize * phnum, phentsize * phnum, 8)
    phdrs += struct.pack("<IIQQQQQQ", 3, PF_R, interp_off, base + 0x3000, base + 0x3000,
                         len(interp), len(interp), 1)
    phdrs += struct.pack("<IIQQQQQQ", 1, PF_R | PF_X, text_off, text_va, text_va,
                         len(load_payload), len(load_payload), 0x1000)
    phdrs += struct.pack("<IIQQQQQQ", 2, PF_R | PF_W, data_off, dyn_va, dyn_va,
                         len(dyn), len(dyn), 8)
    phdrs += struct.pack("<IIQQQQQQ", 0x6474E551, PF_R | PF_W, 0, 0, 0, 0, 0, 16)
    # ELF header
    eh = bytearray(16)
    eh[0:4] = MAGIC_ELF
    eh[4], eh[5], eh[6], eh[7] = 2, 1, 1, 3               # ELF64, LE, ver, Linux
    eh += struct.pack("<HHIQQQIHHHHHH", e_type, 62, 1, text_va + (text_body_off - text_off),
                      phoff, 0, 0, ehsize, phentsize, phnum, 0, 0, 0)
    out = bytearray(eh)
    out += phdrs
    out += b"\x00" * (text_off - len(out))
    out += load_payload
    out += b"\x00" * (data_off - len(out))
    out += dyn
    out += interp
    # Tag UPX so the packer rule fires on the packed variant
    if not pie:
        out[text_off:text_off + 4] = b"UPX!"
    return bytes(out)


def build_demo_macho(signed: bool = True, pie: bool = True) -> bytes:
    magic = 0xFEEDFACF
    cputype = 0x01000007
    flags = (MH_PIE if pie else 0) | 0x1 | 0x4 | 0x80
    text_body = bytearray(b"\x48\x31\xC0\xC3") + b"\x90" * 0xFC
    if signed:
        dylib_path = b"/usr/lib/libSystem.B.dylib\x00"
    else:
        dylib_path = b"/tmp/evil.dylib\x00"
    strtab = b"\x00_ptrace\x00_system\x00"
    syms = (struct.pack("<IBBHQ", 1, 0x01, 0, 0, 0) +
            struct.pack("<IBBHQ", 9, 0x01, 0, 0, 0))
    cs_blob = b""
    if signed:
        cs_blob = struct.pack(">IIIII", 0xFADE0CC0, 20, 1, 0, 12) + b"\x00" * 8
    def mkseg(name: bytes, vmaddr: int, vmsize: int, fileoff: int, filesize: int,
              maxp: int, initp: int) -> bytes:
        return (struct.pack("<II", 0x19, 72) + name.ljust(16, b"\x00") +
                struct.pack("<QQQQiiII", vmaddr, vmsize, fileoff, filesize, maxp, initp, 0, 0))
    dylib_cmd_size = 24 + _align(len(dylib_path), 8)
    sizeofcmds = 72 + 72 + 72 + dylib_cmd_size + 24 + 24 + (16 if signed else 0)
    hdr_size = 32  # MH_MAGIC_64 includes reserved
    text_fileoff = _align(hdr_size + sizeofcmds, 16)
    link_off = text_fileoff + len(text_body)
    symoff = link_off
    stroff = link_off + len(syms)
    cs_off = stroff + len(strtab)
    link_payload_len = len(syms) + len(strtab) + len(cs_blob)
    dylib_cmd = struct.pack("<IIIIII", 0xC, dylib_cmd_size, 24, 0x10000, 0x10000, 0x10000)
    dylib_cmd += dylib_path + b"\x00" * (dylib_cmd_size - 24 - len(dylib_path))
    cmds: List[bytes] = [
        mkseg(b"__PAGEZERO", 0, 0x100000000, 0, 0, 0, 0),
        mkseg(b"__TEXT", 0x100000000, 0x1000, 0, text_fileoff + len(text_body),
              VM_PROT_READ | VM_PROT_EXEC, VM_PROT_READ | VM_PROT_EXEC),
        mkseg(b"__LINKEDIT", 0x100001000, _align(link_payload_len, 0x1000),
              link_off, link_payload_len, VM_PROT_READ, VM_PROT_READ),
        dylib_cmd,
        struct.pack("<IIQQ", 0x28 | LC_REQ_DYLD, 24, 0, 0),
        struct.pack("<IIIIII", 0x2, 24, symoff, 2, stroff, len(strtab)),
    ]
    if signed:
        cmds.append(struct.pack("<IIII", 0x1D, 16, cs_off, len(cs_blob)))
    sizeofcmds = sum(len(c) for c in cmds)
    if text_fileoff < hdr_size + sizeofcmds:
        text_fileoff = hdr_size + sizeofcmds
        link_off = text_fileoff + len(text_body)
        symoff = link_off
        stroff = link_off + len(syms)
        cs_off = stroff + len(strtab)
        cmds = [
            mkseg(b"__PAGEZERO", 0, 0x100000000, 0, 0, 0, 0),
            mkseg(b"__TEXT", 0x100000000, 0x1000, 0, text_fileoff + len(text_body),
                  VM_PROT_READ | VM_PROT_EXEC, VM_PROT_READ | VM_PROT_EXEC),
            mkseg(b"__LINKEDIT", 0x100001000, _align(link_payload_len, 0x1000),
                  link_off, link_payload_len, VM_PROT_READ, VM_PROT_READ),
            dylib_cmd,
            struct.pack("<IIQQ", 0x28 | LC_REQ_DYLD, 24, 0, 0),
            struct.pack("<IIIIII", 0x2, 24, symoff, 2, stroff, len(strtab)),
        ]
        if signed:
            cmds.append(struct.pack("<IIII", 0x1D, 16, cs_off, len(cs_blob)))
        sizeofcmds = sum(len(c) for c in cmds)
    out = bytearray()
    out += struct.pack("<IIIIIIII", magic, cputype & 0xFFFFFFFF, 0x80000003 & 0xFFFFFFFF,
                       2, len(cmds), sizeofcmds, flags, 0)
    for c in cmds:
        out += c
    if len(out) < text_fileoff:
        out += b"\x00" * (text_fileoff - len(out))
    out += text_body
    out += syms
    out += strtab
    out += cs_blob
    return bytes(out)


def build_demo_packed() -> bytes:
    """High-entropy PE with UPX section names — triggers packing rules."""
    return build_demo_pe(packed=True)


def run_demo(interactive: bool = False, keep: bool = False) -> int:
    samples = [
        ("demo_clean.pe", build_demo_pe(False)),
        ("demo_packed.pe", build_demo_packed()),
        ("demo_pie.elf", build_demo_elf(True, True)),
        ("demo_staticish.elf", build_demo_elf(False, False)),
        ("demo_signed.macho", build_demo_macho(True, True)),
        ("demo_unsigned.macho", build_demo_macho(False, False)),
    ]
    td = Path(tempfile.mkdtemp(prefix="obinscope-demo-"))
    try:
        reps = []
        for name, blob in samples:
            p = td / name
            p.write_bytes(blob)
            info("wrote " + str(p) + " (" + human_size(len(blob)) + ")")
            with Spinner("analyzing " + name) if interactive and not ui._NO_COLOR else _NullCtx():
                rep = analyze_file(str(p))
            reps.append(rep)
            v = rep["verdict"]
            print("  │ " + color(name.ljust(22), C.CYAN) + " " + grade_color(v["grade"]) +
                  "  " + color(v["verdict"], C.WHITE) +
                  "  findings=" + str(len(rep["findings"])) +
                  "  fmt=" + str(rep["format"]).upper())
            # Show a few key detections so the self-test is obviously working
            interesting = [f for f in rep["findings"]
                           if f["severity"] in ("critical", "high", "medium")][:4]
            for f in interesting:
                print("  │   " + sev_label(f["severity"]) + f["id"] + " " + f["title"] +
                      ((" — " + f["detail"][:60]) if f["detail"] else ""))
        print()
        render_batch_summary(reps)
        _LAST["reports"] = reps
        # Sanity assertions — demo must surface the intended detections
        by_name = {Path(r_["file"]).name: r_ for r_ in reps}
        checks = [
            ("demo_packed.pe", ("PE-001", "PE-003", "PE-002")),
            ("demo_clean.pe", ("PE-004", "PE-005", "PE-017")),
            ("demo_pie.elf", ("ELF-008", "ELF-009")),
            ("demo_staticish.elf", ("ELF-001", "ELF-015")),
            ("demo_unsigned.macho", ("MACHO-002", "MACHO-004", "MACHO-008")),
            ("demo_signed.macho", ("MACHO-008",)),
        ]
        ok_n = fail_n = 0
        section("Self-test expectations")
        for nm, need in checks:
            got = {f["id"] for f in by_name[nm]["findings"]}
            missing = [x for x in need if x not in got]
            if missing:
                fail_n += 1
                warn(nm + " missing expected rules: " + ", ".join(missing))
            else:
                ok_n += 1
                ok(nm + " → " + ", ".join(need))
        info("Self-test: " + str(ok_n) + " passed, " + str(fail_n) + " missed (best-effort)")
        return 0 if fail_n == 0 else 3
    finally:
        if keep:
            info("Samples kept in " + str(td))
        else:
            shutil.rmtree(td, ignore_errors=True)
            hint("Temporary demo directory removed.")


class _NullCtx:
    def __enter__(self) -> "_NullCtx": return self
    def __exit__(self, *a: Any) -> None: return None


from typing import Any, Dict, List, Optional

from .identity import __author__, __version__, __website__
from .analysis_engine import analyze_file, iter_targets, scan_many
from .app import __edition__
from .byte_level_helpers_bounds_checked_never_raise_on_bad_input import sparkline
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .finding_model_rule_catalog import RULES, SEVERITIES, rule_meta, sev_label
from .rendering import offer_export, render_batch_summary, render_iocs, render_overview, render_report, render_sections, render_strings, render_verdict
from .ui_primitives import Spinner, ask, confirm, err, hint, info, ok, print_header, section, table, warn, wrap_print

_LAST: Dict[str, Any] = {"reports": []}


def _ask_path(prompt: str = "File or directory to analyze") -> Optional[str]:
    raw = ask(prompt)
    if not raw:
        err("No path given.")
        return None
    raw = raw.strip().strip("'\"")
    p = Path(raw).expanduser()
    if not p.exists():
        err("Path does not exist: " + str(p))
        return None
    return str(p)


def _analyze_with_spinner(path: str) -> List[Dict[str, Any]]:
    targets, other, unread = iter_targets(path, CONFIG.get("recursive", True))
    for u in unread:
        warn("Not read: " + u)
    if other:
        info(str(other) + " file(s) are no programs and were left out.")
    if not targets:
        warn("No analyzable files found at that path.")
        return []
    if len(targets) == 1:
        with Spinner("parsing " + Path(targets[0]).name[:28]):
            reps = [analyze_file(targets[0])]
    else:
        info("Found " + str(len(targets)) + " candidate file(s).")
        reps = scan_many(targets, live=True)
    return reps


def module_analyze() -> None:
    print_header("Analyze a File or Directory")
    path = _ask_path()
    if not path:
        return
    reps = _analyze_with_spinner(path)
    if not reps:
        return
    _LAST["reports"] = reps
    ms = CONFIG.get("min_severity", "info")
    if len(reps) == 1:
        render_report(reps[0], ms, verbose=True, show_strings=0)
        offer_export(reps)
    else:
        render_batch_summary(reps)
        if confirm("Show full report for each file?", False):
            for r_ in reps:
                render_report(r_, ms, verbose=True)
        offer_export(reps)


def module_verdict() -> None:
    print_header("Quick Verdict")
    path = _ask_path()
    if not path:
        return
    reps = _analyze_with_spinner(path)
    if not reps:
        return
    _LAST["reports"] = reps
    for r_ in reps:
        if r_.get("error"):
            err(Path(r_["file"]).name + ": " + r_["error"])
            continue
        print_header(Path(r_["file"]).name)
        render_overview(r_)
        render_verdict(r_)
        top = [f for f in r_.get("findings", []) if f["severity"] in ("critical", "high")][:6]
        if top:
            section("Top indicators")
            for f in top:
                print("  │ " + sev_label(f["severity"]) + f["title"] +
                      (" — " + f["detail"] if f["detail"] else ""))


def module_strings() -> None:
    print_header("Strings & IOC Extraction")
    path = _ask_path("File to extract strings from")
    if not path:
        return
    with Spinner("extracting"):
        rep = analyze_file(path)
    if rep.get("error"):
        err(rep["error"])
        return
    _LAST["reports"] = [rep]
    render_iocs(rep, limit=20)
    n = ask("How many raw strings to show", str(CONFIG.get("show_strings", 25)))
    try:
        render_strings(rep, int(n))
    except ValueError:
        warn("Not a number, 25 are shown.")
        render_strings(rep, 25)
    offer_export([rep])


def module_entropy() -> None:
    print_header("Entropy & Packing Analysis")
    path = _ask_path("File to profile")
    if not path:
        return
    with Spinner("computing entropy"):
        rep = analyze_file(path)
    if rep.get("error"):
        err(rep["error"])
        return
    _LAST["reports"] = [rep]
    render_overview(rep)
    section("Entropy profile (per 4 KiB window)")
    print("  │ " + color(sparkline(rep.get("entropy_profile", []), 8.0), C.CYAN))
    render_sections(rep)
    if rep["verdict"]["level"] == "unknown":
        warn("No executable format known here — high entropy only says that it is compressed or encrypted.")
        return
    pk = [f for f in rep.get("findings", []) if f["id"] in ("PE-001", "ELF-018", "GEN-003",
                                                            "PE-029", "PE-003", "ELF-015")]
    if pk:
        section("Packing indicators")
        for f in pk:
            print("  │ " + sev_label(f["severity"]) + f["title"] + " — " + f["detail"])
    else:
        ok("No packed/encrypted-section indicators found.")


def module_rules() -> None:
    print_header("Detection Rules (" + str(len(RULES)) + ")")
    rows = []
    for rid in sorted(RULES):
        m = rule_meta(rid)
        rows.append([rid, m["format"].upper(), m["severity"], m["title"][:52],
                     " ".join(x for x in (m["mitre"], m["capec"]) if x and x != "CAPEC-0")])
    table(["ID", "Fmt", "Severity", "Title", "ATT&CK/CAPEC"], rows)


def module_demo() -> None:
    print_header("Self-Test — Synthetic Samples")
    info("Building minimal valid PE, ELF, Mach-O and a packed-looking sample in memory …")
    print("  (No file is executed; samples are analyzed then discarded.)")
    run_demo(interactive=True)


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print("  " + color("[" + str(i) + "]", C.GREEN) + "  " + k.ljust(18) +
                  color(str(CONFIG[k])[:60], C.CYAN))
        print("  " + color("[R]", C.YELLOW) + "  Reset defaults")
        print("  " + color("[B]", C.RED) + "  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            if not confirm("Reset all settings?"):
                continue
            CONFIG.clear()
            CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG)
            ok("Defaults restored.")
            continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice.")
            continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        elif k == "min_severity":
            v = ask("Minimum severity (critical/high/medium/low/info)", str(cur)).lower()
            if v in SEVERITIES:
                CONFIG[k] = v
            else:
                err("Unknown severity.")
                continue
        else:
            v = ask("New value for " + k, str(cur))
            try:
                new = float(v) if isinstance(cur, float) else int(v) if isinstance(cur, int) else v
            except ValueError:
                new = None
            if new is None or not usable(k, new):
                err("Invalid value, " + str(cur) + " stays.")
                continue
            CONFIG[k] = new
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                except OSError as e:
                    err("Cannot create directory: " + str(e))
        if save_config(CONFIG):
            ok(k + " = " + str(CONFIG[k]))


def module_about() -> None:
    print_header("About OBinScope")
    print()
    info("Version : " + __version__)
    info("Author  : " + __author__)
    info("Website : " + __website__)
    info("Config  : " + str(_CONFIG_FILE))
    info("Rules   : " + str(len(RULES)) + " detections across PE / ELF / Mach-O")
    print()
    section("What OBinScope does")
    wrap_print("OBinScope is a static executable triage analyzer. It parses PE, ELF and "
               "Mach-O headers by hand with the Python struct module to surface packers, "
               "injection and persistence capabilities, missing exploit mitigations, "
               "high-entropy/packed sections, embedded payloads and string-based IOCs, then "
               "assigns a verdict (how suspicious) and an A+…F grade (that and how well protected) with MITRE ATT&CK / CAPEC tags.", 6, C.WHITE)
    print()
    section("Ethics & safety")
    hint("STRICTLY read-only: OBinScope never executes, loads, maps or debugs a binary.")
    hint("No network traffic is ever generated — all analysis is local and offline.")
    hint("Treat every sample as live malware; analyze only files you are authorized to handle.")
