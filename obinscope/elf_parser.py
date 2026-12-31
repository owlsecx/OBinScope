from __future__ import annotations

import re
import struct
from typing import Any, Dict, List, Optional, Tuple

from .byte_level_helpers_bounds_checked_never_raise_on_bad_input import Blob, ParseError, shannon_entropy
from .finding_model_rule_catalog import finding

ELF_TYPES = {
    0: "NONE", 1: "REL (object)", 2: "EXEC", 3: "DYN (shared/PIE)", 4: "CORE",
}


ELF_MACHINES: Dict[int, str] = {
    0: "None", 2: "SPARC", 3: "x86 (i386)", 8: "MIPS",
    0x14: "PowerPC", 0x15: "PowerPC64", 0x16: "S390", 0x28: "ARM",
    0x2a: "SuperH", 0x2b: "SPARCv9", 0x32: "IA-64", 0x3e: "x86-64",
    0xb7: "AArch64", 0xf3: "RISC-V", 0xf7: "BPF", 0x102: "LoongArch",
}


ELF_OSABI = {
    0: "System V", 3: "Linux", 6: "Solaris", 9: "FreeBSD", 0xc: "OpenBSD", 0x61: "ARM",
    0xff: "Standalone",
}


PT_NAMES = {
    0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP",
    4: "NOTE", 5: "SHLIB", 6: "PHDR", 7: "TLS",
    0x6474e550: "GNU_EH_FRAME", 0x6474e551: "GNU_STACK", 0x6474e552: "GNU_RELRO", 0x6474e553: "GNU_PROPERTY",
}


SHT_NAMES = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB",
    4: "RELA", 5: "HASH", 6: "DYNAMIC", 7: "NOTE",
    8: "NOBITS", 9: "REL", 0xb: "DYNSYM", 0xe: "INIT_ARRAY",
    0xf: "FINI_ARRAY", 0x6ffffff6: "GNU_HASH", 0x6ffffffe: "VERNEED", 0x6fffffff: "VERSYM",
    0x6ffffffd: "VERDEF",
}


PF_X, PF_W, PF_R = 1, 2, 4


SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4


DT_NULL, DT_NEEDED, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_RPATH, DT_RUNPATH = 0, 1, 5, 6, 10, 15, 29


DT_FLAGS, DT_FLAGS_1, DT_BIND_NOW, DT_SONAME, DT_DEBUG = 30, 0x6FFFFFFB, 24, 14, 21


DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000


STD_INTERPRETERS = {
    "/lib64/ld-linux-loongarch-lp64d.so.1", "/lib/ld-linux-riscv32-ilp32d.so.1", "/lib/ld-linux-mipsn8.so.1", "/lib64/ld-linux-mipsn8.so.1", "/lib/ld-linux-aarch64_be.so.1",
    "/lib/ld-linux-aarch64.so.1", "/lib/ld-linux-armhf.so.3", "/lib/ld-linux-riscv64-lp64d.so.1", "/lib/ld-linux.so.2",
    "/lib/ld-linux.so.3", "/lib/ld-musl-aarch64.so.1", "/lib/ld-musl-armhf.so.1", "/lib/ld-musl-i386.so.1",
    "/lib/ld-musl-riscv64.so.1", "/lib/ld-musl-x86_64.so.1", "/lib/ld.so.1", "/lib/ld64.so.1",
    "/lib32/ld-linux.so.2", "/lib64/ld-linux-x86-64.so.2", "/lib64/ld64.so.1", "/lib64/ld64.so.2",
    "/libexec/ld-elf.so.1", "/system/bin/linker", "/system/bin/linker64", "/usr/lib/ld.so.1",
    "/usr/lib64/ld-linux-x86-64.so.2", "/usr/libexec/ld.so",
}


ELF_SUSPICIOUS: Dict[str, List[str]] = {
    "exec": ["system", "execve", "execv", "execvp", "execl", "execlp", "execle", "popen", "posix_spawn", "posix_spawnp", "fexecve", "execveat"],
    "antidebug": ["ptrace"],
    "dynamic": ["dlopen", "dlsym", "dlmopen", "dlvsym"],
    "network": ["socket", "connect", "bind", "listen", "accept", "accept4", "getaddrinfo", "gethostbyname", "inet_addr", "inet_pton", "sendto", "recvfrom"],
    "privilege": ["setuid", "setgid", "setreuid", "setresuid", "setregid", "setresgid", "seteuid", "setegid", "capset", "prctl"],
    "tamper": ["mprotect", "process_vm_writev", "process_vm_readv", "memfd_create", "init_module", "finit_module", "delete_module", "unlink", "kill", "chroot"],
}


_ELF_SUSP_CAT = {fn: cat for cat, fns in ELF_SUSPICIOUS.items() for fn in fns}


FORTIFY_RE = re.compile(r"^__\w+_chk$")


def _elf_hdr(b: Blob, is64: bool) -> Dict[str, Any]:
    if is64:
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize,
         e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = b.unpack("HHIQQQIHHHHHH", 16)
    else:
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize,
         e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = b.unpack("HHIIIIIHHHHHH", 16)
    return {"type_raw": e_type, "type": ELF_TYPES.get(e_type, hex(e_type)),
            "machine_raw": e_machine, "machine": ELF_MACHINES.get(e_machine, str(e_machine)),
            "version": e_version, "entry": e_entry, "phoff": e_phoff, "shoff": e_shoff,
            "flags": e_flags, "ehsize": e_ehsize, "phentsize": e_phentsize, "phnum": e_phnum,
            "shentsize": e_shentsize, "shnum": e_shnum, "shstrndx": e_shstrndx}


def _elf_vaddr_to_off(vaddr: int, segs: List[Dict[str, Any]]) -> Optional[int]:
    for s in segs:
        if s["type_raw"] == 1 and s["vaddr"] <= vaddr < s["vaddr"] + s["filesz"]:
            return s["offset"] + (vaddr - s["vaddr"])
    return None


def parse_elf(data: bytes) -> Dict[str, Any]:
    r: Dict[str, Any] = {"format": "ELF", "warnings": [], "segments": [], "sections": [],
                         "needed": [], "rpath": [], "runpath": [], "dynsyms": [],
                         "imports": [], "exports": [], "interpreter": "", "dynamic": {}}
    w = r["warnings"]
    try:
        if len(data) < 52:
            raise ParseError("file shorter than an ELF header")
        cls, enc, ver, osabi = data[4], data[5], data[6], data[7]
        if cls not in (1, 2):
            raise ParseError("invalid EI_CLASS " + str(cls))
        if enc not in (1, 2):
            raise ParseError("invalid EI_DATA " + str(enc))
        is64 = cls == 2
        b = Blob(data, enc == 1)
        r["class"] = "ELF64" if is64 else "ELF32"
        r["endian"] = "little" if enc == 1 else "big"
        r["osabi"] = ELF_OSABI.get(osabi, str(osabi))
        r["is64"] = is64
        h = _elf_hdr(b, is64)
        r["header"] = h
        phoff, phnum, phes = h["phoff"], h["phnum"], h["phentsize"]
        if phnum and phes < (56 if is64 else 32):
            w.append("phentsize too small: " + str(phes))
            phnum = 0
        for i in range(min(phnum, 256)):
            o = phoff + i * phes
            try:
                if is64:
                    p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                        b.unpack("IIQQQQQQ", o)
                else:
                    p_type, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
                        b.unpack("IIIIIIII", o)
            except ParseError:
                w.append("program header table truncated at " + str(i))
                break
            chunk = data[p_off:p_off + p_filesz] if p_type == 1 and p_filesz else b""
            r["segments"].append({
                "type_raw": p_type, "type": PT_NAMES.get(p_type, hex(p_type)),
                "flags_raw": p_flags,
                "flags": ("R" if p_flags & PF_R else "-") + ("W" if p_flags & PF_W else "-") +
                         ("X" if p_flags & PF_X else "-"),
                "offset": p_off, "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz,
                "align": p_align, "entropy": shannon_entropy(chunk[:16 << 20]) if chunk else 0.0})
            if p_type == 3:
                r["interpreter"] = b.cstr(p_off, 256)
        shoff, shnum, shes, shstrndx = h["shoff"], h["shnum"], h["shentsize"], h["shstrndx"]
        raw_secs: List[Tuple[int, ...]] = []
        if shoff and shnum and shes >= (64 if is64 else 40):
            for i in range(min(shnum, 1024)):
                o = shoff + i * shes
                try:
                    if is64:
                        raw_secs.append(b.unpack("IIQQQQIIQQ", o))
                    else:
                        raw_secs.append(b.unpack("IIIIIIIIII", o))
                except ParseError:
                    w.append("section header table truncated at " + str(i))
                    break
        elif shoff or shnum:
            w.append("section header table invalid")
        shstr_off = raw_secs[shstrndx][4] if 0 <= shstrndx < len(raw_secs) else None
        for rs in raw_secs:
            (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
             sh_link, sh_info, sh_addralign, sh_entsize) = rs
            name = b.cstr(shstr_off + sh_name, 128) if shstr_off is not None else ""
            chunk = data[sh_offset:sh_offset + sh_size] if sh_type != 8 and sh_size else b""
            r["sections"].append({
                "name": name, "type_raw": sh_type, "type": SHT_NAMES.get(sh_type, hex(sh_type)),
                "flags_raw": sh_flags,
                "flags": ("W" if sh_flags & SHF_WRITE else "-") + ("A" if sh_flags & SHF_ALLOC else "-") +
                         ("X" if sh_flags & SHF_EXECINSTR else "-"),
                "addr": sh_addr, "offset": sh_offset, "size": sh_size, "link": sh_link,
                "entsize": sh_entsize, "entropy": shannon_entropy(chunk[:16 << 20]) if chunk else 0.0})
        dyn_seg = next((s for s in r["segments"] if s["type_raw"] == 2), None)
        dyn_entries: List[Tuple[int, int]] = []
        if dyn_seg:
            esz = 16 if is64 else 8
            for i in range(min(dyn_seg["filesz"] // esz, 2048)):
                try:
                    tag, val = b.unpack("qQ" if is64 else "iI", dyn_seg["offset"] + i * esz)
                except ParseError:
                    w.append("dynamic segment truncated")
                    break
                if tag == DT_NULL:
                    break
                dyn_entries.append((tag, val))
        strtab_va = next((v for t, v in dyn_entries if t == DT_STRTAB), None)
        strtab_off = _elf_vaddr_to_off(strtab_va, r["segments"]) if strtab_va is not None else None
        if strtab_off is None:
            ds = next((s for s in r["sections"] if s["name"] == ".dynstr"), None)
            strtab_off = ds["offset"] if ds else None
        flags = flags1 = 0
        bind_now = False
        for tag, val in dyn_entries:
            if tag in (DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_SONAME) and strtab_off is not None:
                s = b.cstr(strtab_off + val, 512)
                if tag == DT_NEEDED:
                    r["needed"].append(s)
                elif tag == DT_RPATH:
                    r["rpath"].append(s)
                elif tag == DT_RUNPATH:
                    r["runpath"].append(s)
                else:
                    r["dynamic"]["soname"] = s
            elif tag == DT_FLAGS:
                flags = val
            elif tag == DT_FLAGS_1:
                flags1 = val
            elif tag == DT_BIND_NOW:
                bind_now = True
        r["dynamic"].update({"entries": len(dyn_entries), "flags": hex(flags), "flags_1": hex(flags1),
                             "bind_now": bind_now or bool(flags & DF_BIND_NOW) or bool(flags1 & DF_1_NOW),
                             "pie_flag": bool(flags1 & DF_1_PIE)})
        def read_syms(sec: Dict[str, Any], strsec: Optional[Dict[str, Any]], cap: int) -> List[Dict[str, Any]]:
            out: List[Dict[str, Any]] = []
            if not strsec:
                return out
            esz = 24 if is64 else 16
            n = min(sec["size"] // esz, cap)
            if n < sec["size"] // esz:
                w.append(f"only {n:,} of {sec['size'] // esz:,} symbols were read")
            for i in range(n):
                o = sec["offset"] + i * esz
                try:
                    if is64:
                        st_name, st_info, st_other, st_shndx, st_value, st_size = b.unpack("IBBHQQ", o)
                    else:
                        st_name, st_value, st_size, st_info, st_other, st_shndx = b.unpack("IIIBBH", o)
                except ParseError:
                    break
                if not st_name:
                    continue
                out.append({"name": b.cstr(strsec["offset"] + st_name, 256),
                            "bind": st_info >> 4, "type": st_info & 0xF,
                            "defined": st_shndx != 0, "value": st_value})
            return out
        secs = r["sections"]
        dsym = next((s for s in secs if s["type_raw"] == 11), None)
        if dsym and 0 <= dsym["link"] < len(secs):
            r["dynsyms"] = read_syms(dsym, secs[dsym["link"]], 200000)
        ssym = next((s for s in secs if s["type_raw"] == 2), None)
        r["has_symtab"] = ssym is not None
        st_names: set = set()
        r["symtab_count"] = 0
        if ssym and 0 <= ssym["link"] < len(secs):
            st = read_syms(ssym, secs[ssym["link"]], 200000)
            r["symtab_count"] = len(st)
            st_names = {s["name"] for s in st}
            r["symtab_names"] = [s["name"] for s in st if s["type"] == 2][:200]
        if not r["dynsyms"] and strtab_off is not None:
            sym_va = next((v for tg, v in dyn_entries if tg == DT_SYMTAB), None)
            sym_off = _elf_vaddr_to_off(sym_va, r["segments"]) if sym_va is not None else None
            if sym_off is not None:
                esz = 24 if is64 else 16
                for i in range(20000):
                    o = sym_off + i * esz
                    try:
                        if is64:
                            st_name, st_info, st_other, st_shndx, st_value, st_size = b.unpack("IBBHQQ", o)
                        else:
                            st_name, st_value, st_size, st_info, st_other, st_shndx = b.unpack("IIIBBH", o)
                    except ParseError:
                        break
                    if st_name == 0 and i > 0 and st_info == 0 and st_shndx == 0:
                        if i > 4:
                            break
                        continue
                    if not st_name:
                        continue
                    nm = b.cstr(strtab_off + st_name, 256)
                    if not nm:
                        break
                    r["dynsyms"].append({"name": nm, "bind": st_info >> 4, "type": st_info & 0xF,
                                         "defined": st_shndx != 0, "value": st_value})
        r["imports"] = sorted({s["name"].split("@")[0] for s in r["dynsyms"] if not s["defined"]})
        r["exports"] = sorted({s["name"].split("@")[0] for s in r["dynsyms"]
                               if s["defined"] and s["bind"] in (1, 2)})[:2000]
        stack = next((s for s in r["segments"] if s["type_raw"] == 0x6474E551), None)
        relro = any(s["type_raw"] == 0x6474E552 for s in r["segments"])
        allnames = set(r["imports"]) | st_names
        is_dyn = h["type_raw"] == 3
        has_interp = bool(r["interpreter"])
        r["security"] = {
            "pie": "PIE" if is_dyn and (has_interp or r["dynamic"]["pie_flag"]) else
                   ("DSO" if is_dyn else ("No PIE" if h["type_raw"] == 2 else "n/a")),
            "nx": (stack is not None and not stack["flags_raw"] & PF_X),
            "nx_note": "GNU_STACK missing" if stack is None else stack["flags"],
            "relro": "Full" if relro and r["dynamic"]["bind_now"] else ("Partial" if relro else "None"),
            "canary": "__stack_chk_fail" in allnames or "__stack_chk_guard" in allnames
                      or "__intel_security_cookie" in allnames,
            "fortify": sorted(n for n in allnames if FORTIFY_RE.match(n) and n != "__stack_chk_fail")[:20],
            "rpath": r["rpath"], "runpath": r["runpath"],
            "stripped": not r.get("has_symtab", False),
            "static": not has_interp and not r["needed"] and not (is_dyn and not r["dynamic"]["pie_flag"]),
        }
        r["packer"] = ""
        if b"UPX!" in data[:4096] or b"$Info: This file is packed with the UPX" in data:
            r["packer"] = "UPX"
        elif any(s["name"].upper().startswith("UPX") for s in secs):
            r["packer"] = "UPX"
    except ParseError as e:
        w.append("fatal: " + str(e))
        r["fatal"] = str(e)
    except (struct.error, ValueError, IndexError, OverflowError) as e:
        w.append("fatal: " + type(e).__name__ + ": " + str(e))
        r["fatal"] = str(e)
    return r


# nothing in the file, or a table of hashes or addresses: dense by nature
_DENSE = {5, 8, 19, 0x6FFFFFF6}

def elf_findings(r: Dict[str, Any], thresh: float) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    if r.get("fatal"):
        ff.append(finding("GEN-002", "ELF parsing stopped: " + r["fatal"]))
        if "header" not in r:
            return ff
    h = r.get("header", {})
    sec = r.get("security", {})
    is_exec = h.get("type_raw") in (2, 3)
    is_obj = h.get("type_raw") == 1
    is_lib = sec.get("pie") == "DSO"
    if is_exec and sec:
        if sec.get("pie") == "No PIE":
            ff.append(finding("ELF-001", "ET_EXEC executable — fixed load address"))
        if not sec.get("nx"):
            ff.append(finding("ELF-002", "PT_GNU_STACK: " + sec.get("nx_note", "")))
        if sec.get("relro") != "Full" and not sec.get("static"):
            ff.append(finding("ELF-003", "RELRO: " + sec.get("relro", "None")))
        if not sec.get("canary") and not is_lib and r.get("dynsyms"):
            ff.append(finding("ELF-004"))
        if not sec.get("fortify") and r.get("dynsyms") and not is_lib:
            ff.append(finding("ELF-005"))
        paths = sec.get("rpath", []) + sec.get("runpath", [])
        if paths:
            joined = ":".join(paths)
            bad = any(p == "" or p == "." or not p.startswith(("/", "$ORIGIN", "${ORIGIN}")) or p.startswith(("/tmp", "/var/tmp", "/dev/shm", "/home"))
                      for p in joined.split(":"))
            ff.append(finding("ELF-006", "RPATH=" + ":".join(sec.get("rpath", [])) + " RUNPATH=" +
                              ":".join(sec.get("runpath", [])), severity=None if bad else "low"))
        if sec.get("stripped") and not is_obj:
            ff.append(finding("ELF-007"))
        if sec.get("static"):
            ff.append(finding("ELF-012"))
    imps = set(r.get("imports", []))
    hits: Dict[str, List[str]] = {}
    for fn in imps:
        cat = _ELF_SUSP_CAT.get(fn)
        if cat:
            hits.setdefault(cat, []).append(fn)
    r["suspicious_imports"] = {k: sorted(v) for k, v in hits.items()}
    if hits.get("exec"):
        ff.append(finding("ELF-008", "", ", ".join(sorted(hits["exec"]))))
    if hits.get("antidebug"):
        ff.append(finding("ELF-009", "", "ptrace"))
    if hits.get("dynamic"):
        ff.append(finding("ELF-010", "", ", ".join(sorted(hits["dynamic"]))))
    if hits.get("network"):
        ff.append(finding("ELF-013", "", ", ".join(sorted(hits["network"]))))
    priv = set(hits.get("privilege", []))
    tam = set(hits.get("tamper", []))
    if priv & {"setuid", "setreuid", "setresuid", "setgid"} or tam & {"memfd_create", "init_module",
                                                                      "finit_module", "process_vm_writev"}:
        ff.append(finding("ELF-016", "", ", ".join(sorted(priv | (tam - {"unlink", "kill", "mprotect"}))),
                          severity="medium" if tam & {"init_module", "finit_module", "process_vm_writev"} else None))
    interp = r.get("interpreter", "")
    if interp and interp not in STD_INTERPRETERS:
        sev = "high" if interp.startswith(("/tmp", "/dev/shm", "/var/tmp", "/home", ".")) else "medium"
        ff.append(finding("ELF-014", interp, severity=sev))
    for s in r.get("segments", []):
        if s["type_raw"] == 1 and s["flags_raw"] & PF_W and s["flags_raw"] & PF_X:
            ff.append(finding("ELF-011", "LOAD @" + hex(s["vaddr"]) + " " + s["flags"],
                              where="segment @" + hex(s["vaddr"])))
    if r.get("packer"):
        ff.append(finding("ELF-015", r["packer"] + " signature found"))
    for s in r.get("sections", []):
        # debug data is stored compressed (0x800) and never loaded
        if s["entropy"] >= thresh and s["size"] >= 1024 and s["type_raw"] not in _DENSE and s["flags_raw"] & SHF_ALLOC and not s["flags_raw"] & 0x800:
            code = bool(s["flags_raw"] & SHF_EXECINSTR)
            ff.append(finding("ELF-018", s["name"] + " entropy " + str(s["entropy"]), where="section " + s["name"],
                              severity=None if code else "low" if s["name"] in (".rodata", ".data") else "medium"))        # tables look like that
    if not r.get("sections"):
        for s in r.get("segments", []):
            if s["type_raw"] == 1 and s["entropy"] >= thresh and s["filesz"] >= 1024:
                ff.append(finding("ELF-018", "LOAD @" + hex(s["vaddr"]) + " entropy " + str(s["entropy"])))
        if "header" in r and not is_obj:
            ff.append(finding("ELF-017", "e_shnum=" + str(h.get("shnum", 0))))
    return ff
