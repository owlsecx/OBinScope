from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional

from .byte_level_helpers_bounds_checked_never_raise_on_bad_input import Blob, ParseError, shannon_entropy
from .finding_model_rule_catalog import finding
from .format_detection_embedded_executables import FAT_MAGIC_64, MACHO_MAGICS
from .pe_portable_executable_parser import _decode_flags

CPU_TYPES: Dict[int, str] = {
    7: "x86", 0x1000007: "x86_64", 0xc: "ARM", 0x100000c: "ARM64",
    0x200000c: "ARM64_32", 0x12: "PowerPC", 0x1000012: "PowerPC64",
}


MH_FILETYPES = {
    1: "OBJECT", 2: "EXECUTE", 3: "FVMLIB", 4: "CORE", 5: "PRELOAD",
    6: "DYLIB", 7: "DYLINKER", 8: "BUNDLE", 9: "DYLIB_STUB", 0xa: "DSYM",
    0xb: "KEXT_BUNDLE", 0xc: "FILESET",
}


MH_FLAGS: Dict[int, str] = {
    1: "NOUNDEFS", 4: "DYLDLINK", 0x80: "TWOLEVEL",
    0x200000: "PIE", 0x20000: "ALLOW_STACK_EXECUTION", 0x1000000: "NO_HEAP_EXECUTION",
    0x10000: "ROOT_SAFE", 0x40000: "SETUID_SAFE", 0x800000: "HAS_TLV_DESCRIPTORS",
    0x2000000: "APP_EXTENSION_SAFE", 0x8000: "WEAK_DEFINES", 0x100000: "BINDS_TO_WEAK",
    0x400000: "DEAD_STRIPPABLE_DYLIB", 0x80000000: "DYLIB_IN_CACHE",
}


MH_PIE, MH_ALLOW_STACK_EXEC, MH_NO_HEAP_EXEC = 0x200000, 0x20000, 0x1000000


LC_REQ_DYLD = 0x80000000


LC_NAMES: Dict[int, str] = {
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0x5: "LC_UNIXTHREAD",
    0xB: "LC_DYSYMTAB", 0xC: "LC_LOAD_DYLIB", 0xD: "LC_ID_DYLIB",
    0xE: "LC_LOAD_DYLINKER", 0xF: "LC_ID_DYLINKER", 0x18 | LC_REQ_DYLD: "LC_LOAD_WEAK_DYLIB",
    0x19: "LC_SEGMENT_64", 0x1B: "LC_UUID", 0x1C | LC_REQ_DYLD: "LC_RPATH",
    0x1D: "LC_CODE_SIGNATURE", 0x1E: "LC_SEGMENT_SPLIT_INFO", 0x1F | LC_REQ_DYLD: "LC_REEXPORT_DYLIB",
    0x21: "LC_ENCRYPTION_INFO", 0x22: "LC_DYLD_INFO", 0x22 | LC_REQ_DYLD: "LC_DYLD_INFO_ONLY",
    0x23 | LC_REQ_DYLD: "LC_LOAD_UPWARD_DYLIB", 0x24: "LC_VERSION_MIN_MACOSX", 0x25: "LC_VERSION_MIN_IPHONEOS",
    0x26: "LC_FUNCTION_STARTS", 0x27: "LC_DYLD_ENVIRONMENT", 0x28 | LC_REQ_DYLD: "LC_MAIN",
    0x29: "LC_DATA_IN_CODE", 0x2A: "LC_SOURCE_VERSION", 0x2B: "LC_DYLIB_CODE_SIGN_DRS",
    0x2C: "LC_ENCRYPTION_INFO_64", 0x2D: "LC_LINKER_OPTION", 0x2E: "LC_LINKER_OPTIMIZATION_HINT",
    0x2F: "LC_VERSION_MIN_TVOS", 0x30: "LC_VERSION_MIN_WATCHOS", 0x31: "LC_NOTE",
    0x32: "LC_BUILD_VERSION", 0x33 | LC_REQ_DYLD: "LC_DYLD_EXPORTS_TRIE", 0x34 | LC_REQ_DYLD: "LC_DYLD_CHAINED_FIXUPS",
}


VM_PROT_READ, VM_PROT_WRITE, VM_PROT_EXEC = 1, 2, 4


MACHO_SUSP_SYMS = {
    "_ptrace": "antidebug", "_system": "exec", "_execve": "exec",
    "_execv": "exec", "_popen": "exec", "_posix_spawn": "exec",
    "_dlopen": "dynamic", "_dlsym": "dynamic", "_task_for_pid": "tamper",
    "_mach_vm_write": "tamper", "_vm_protect": "tamper", "_mach_vm_protect": "tamper",
    "_thread_create_running": "tamper", "_sysctl": "antidebug", "_NSCreateObjectFileImageFromMemory": "tamper",
    "_setuid": "privilege", "_AuthorizationExecuteWithPrivileges": "privilege", "_CGEventTapCreate": "keylog",
    "_IOHIDManagerCreate": "keylog", "_socket": "network", "_connect": "network",
}


def _prot(p: int) -> str:
    return ("r" if p & VM_PROT_READ else "-") + ("w" if p & VM_PROT_WRITE else "-") + \
           ("x" if p & VM_PROT_EXEC else "-")


def parse_macho_thin(data: bytes, base: int = 0, size: Optional[int] = None) -> Dict[str, Any]:
    view = data[base:base + size] if size else data[base:]
    r: Dict[str, Any] = {"format": "Mach-O", "warnings": [], "load_commands": [], "segments": [],
                         "dylibs": [], "weak_dylibs": [], "rpaths": [], "code_signature": None,
                         "encryption": None, "imports": [], "uuid": "", "slice_offset": base}
    w = r["warnings"]
    try:
        if len(view) < 28:
            raise ParseError("file shorter than a Mach-O header")
        magic_be = struct.unpack(">I", view[:4])[0]
        if magic_be not in MACHO_MAGICS:
            raise ParseError("bad Mach-O magic " + hex(magic_be))
        mname, is64, little = MACHO_MAGICS[magic_be]
        b = Blob(view, little)
        cputype, cpusub, ftype, ncmds, sizeofcmds, flags = b.unpack("iiIIII", 4)
        hdr = 32 if is64 else 28
        r.update({"magic": mname, "is64": is64, "endian": "little" if little else "big",
                  "cpu": CPU_TYPES.get(cputype & 0xFFFFFFFF, hex(cputype & 0xFFFFFFFF)),
                  "cpusubtype": cpusub & 0x00FFFFFF, "filetype_raw": ftype,
                  "filetype": MH_FILETYPES.get(ftype, str(ftype)), "ncmds": ncmds,
                  "sizeofcmds": sizeofcmds, "flags_raw": flags,
                  "flags": _decode_flags(flags, MH_FLAGS)})
        off = hdr
        if ncmds > 4096:
            w.append("abnormal ncmds " + str(ncmds) + " (capped)")
        for i in range(min(ncmds, 4096)):
            try:
                cmd, cmdsize = b.unpack("II", off)
            except ParseError:
                w.append("load command " + str(i) + " truncated")
                break
            if cmdsize < 8 or off + cmdsize > len(view):
                w.append("load command " + str(i) + " has invalid size " + str(cmdsize))
                break
            name = LC_NAMES.get(cmd, hex(cmd))
            r["load_commands"].append({"cmd": name, "size": cmdsize, "offset": off})
            if cmd in (0x1, 0x19):
                if cmd == 0x19:
                    segname = b.bytes_at(off + 8, 16).split(b"\x00")[0].decode("latin-1")
                    vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = \
                        b.unpack("QQQQiiII", off + 24)
                    sect_off, sect_sz = off + 72, 80
                else:
                    segname = b.bytes_at(off + 8, 16).split(b"\x00")[0].decode("latin-1")
                    vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = \
                        b.unpack("IIIIiiII", off + 24)
                    sect_off, sect_sz = off + 56, 68
                chunk = view[fileoff:fileoff + filesize] if filesize else b""
                seg = {"name": segname, "vmaddr": vmaddr, "vmsize": vmsize, "fileoff": fileoff,
                       "filesize": filesize, "maxprot": _prot(maxprot), "initprot": _prot(initprot),
                       "initprot_raw": initprot, "maxprot_raw": maxprot,
                       "entropy": shannon_entropy(chunk[:16 << 20]), "sections": []}
                for j in range(min(nsects, 256)):
                    so = sect_off + j * sect_sz
                    try:
                        sname = b.bytes_at(so, 16).split(b"\x00")[0].decode("latin-1")
                        if cmd == 0x19:
                            _a, ssz, soff = b.unpack("QQI", so + 32)
                        else:
                            _a, ssz, soff = b.unpack("III", so + 32)
                    except ParseError:
                        break
                    schunk = view[soff:soff + ssz] if soff and ssz else b""
                    seg["sections"].append({"name": sname, "size": ssz, "offset": soff,
                                            "entropy": shannon_entropy(schunk[:16 << 20])})
                r["segments"].append(seg)
            elif cmd in (0xC, 0x18 | LC_REQ_DYLD, 0x1F | LC_REQ_DYLD, 0x23 | LC_REQ_DYLD, 0xD):
                name_off = b.u32(off + 8)
                path = b.cstr(off + name_off, cmdsize)
                if cmd == 0xD:
                    r["id_dylib"] = path
                elif cmd == 0x18 | LC_REQ_DYLD:
                    r["weak_dylibs"].append(path)
                    r["dylibs"].append(path)
                else:
                    r["dylibs"].append(path)
            elif cmd == 0x1C | LC_REQ_DYLD:
                r["rpaths"].append(b.cstr(off + b.u32(off + 8), cmdsize))
            elif cmd == 0xE:
                r["dylinker"] = b.cstr(off + b.u32(off + 8), cmdsize)
            elif cmd == 0x1D:
                dataoff, datasize = b.unpack("II", off + 8)
                cs = {"offset": dataoff, "size": datasize, "in_bounds": dataoff + datasize <= len(view)}
                try:
                    sb = Blob(view, False)
                    cs_magic = sb.u32(dataoff)
                    cs["magic"] = hex(cs_magic)
                    cs["superblob"] = cs_magic == 0xFADE0CC0
                    if cs["superblob"]:
                        count = sb.u32(dataoff + 8)
                        slots = []
                        for k in range(min(count, 32)):
                            typ, boff = sb.unpack("II", dataoff + 12 + k * 8)
                            slots.append(typ)
                        cs["slots"] = slots
                        cs["has_cms"] = 0x10000 in slots
                        cs["has_entitlements"] = 5 in slots or 7 in slots
                        cs["adhoc"] = 0x10000 not in slots
                except ParseError:
                    cs["superblob"] = False
                r["code_signature"] = cs
            elif cmd in (0x21, 0x2C):
                cryptoff, cryptsize, cryptid = b.unpack("III", off + 8)
                r["encryption"] = {"cryptoff": cryptoff, "cryptsize": cryptsize, "cryptid": cryptid}
            elif cmd == 0x1B:
                r["uuid"] = b.bytes_at(off + 8, 16).hex()
            elif cmd == 0x28 | LC_REQ_DYLD:
                r["entry_offset"] = b.u64(off + 8)
            elif cmd == 0x2:
                symoff, nsyms, stroff, strsize = b.unpack("IIII", off + 8)
                r["symtab"] = {"symoff": symoff, "nsyms": nsyms, "stroff": stroff, "strsize": strsize}
                esz = 16 if is64 else 12
                names: List[str] = []
                undef: List[str] = []
                for k in range(min(nsyms, 50000)):
                    so = symoff + k * esz
                    try:
                        n_strx, n_type = b.unpack("IB", so)
                    except ParseError:
                        break
                    if n_type & 0xE0:   # STAB debug entries
                        continue
                    nm = b.cstr(stroff + n_strx, 256) if n_strx < strsize else ""
                    if not nm:
                        continue
                    if (n_type & 0x0E) == 0 and n_type & 0x01:
                        undef.append(nm)
                    else:
                        names.append(nm)
                r["imports"] = sorted(set(undef))
                r["defined_symbols"] = len(names)
            off += cmdsize
    except ParseError as e:
        w.append("fatal: " + str(e))
        r["fatal"] = str(e)
    except (struct.error, ValueError, IndexError, OverflowError) as e:
        w.append("fatal: " + type(e).__name__ + ": " + str(e))
        r["fatal"] = str(e)
    return r


def parse_fat(data: bytes) -> Dict[str, Any]:
    r: Dict[str, Any] = {"format": "Mach-O FAT", "warnings": [], "arches": [], "slices": []}
    try:
        b = Blob(data, False)
        magic, nfat = b.unpack("II", 0)
        is64 = magic == FAT_MAGIC_64
        r["fat64"] = is64
        r["nfat_arch"] = nfat
        esz = 32 if is64 else 20
        for i in range(min(nfat, 20)):
            o = 8 + i * esz
            try:
                if is64:
                    cpu, sub, off, size, align, _res = b.unpack("iiQQII", o)
                else:
                    cpu, sub, off, size, align = b.unpack("iiIII", o)
            except ParseError:
                r["warnings"].append("fat_arch table truncated")
                break
            arch = {"cpu": CPU_TYPES.get(cpu & 0xFFFFFFFF, hex(cpu & 0xFFFFFFFF)), "offset": off,
                    "size": size, "align": 2 ** align if align < 32 else align,
                    "in_bounds": off + size <= len(data)}
            r["arches"].append(arch)
            if off < len(data):
                sl = parse_macho_thin(data, off, size)
                sl["arch"] = arch["cpu"]
                r["slices"].append(sl)
            else:
                r["warnings"].append("slice " + arch["cpu"] + " offset beyond EOF")
    except ParseError as e:
        r["warnings"].append("fatal: " + str(e))
        r["fatal"] = str(e)
    return r


def macho_findings(r: Dict[str, Any], thresh: float) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    tag = " [" + r.get("arch", r.get("cpu", "")) + "]" if r.get("arch") or r.get("cpu") else ""
    if r.get("fatal"):
        ff.append(finding("GEN-002", "Mach-O parsing stopped" + tag + ": " + r["fatal"]))
        if "flags_raw" not in r:
            return ff
    flags = r.get("flags_raw", 0)
    ftype = r.get("filetype_raw", 0)
    if ftype == 2 and not flags & MH_PIE:
        ff.append(finding("MACHO-001", "MH_EXECUTE without PIE" + tag))
    if ftype in (2, 6, 8) and not r.get("code_signature"):
        ff.append(finding("MACHO-002", "no LC_CODE_SIGNATURE" + tag))
    elif r.get("code_signature") and r["code_signature"].get("adhoc"):
        ff.append(finding("MACHO-002", "ad-hoc signature only (no CMS blob)" + tag, severity="low"))
    for s in r.get("segments", []):
        if s["initprot_raw"] & VM_PROT_WRITE and s["initprot_raw"] & VM_PROT_EXEC:
            ff.append(finding("MACHO-003", s["name"] + " initprot " + s["initprot"] + tag,
                              where="segment " + s["name"]))
        elif s["maxprot_raw"] & VM_PROT_WRITE and s["maxprot_raw"] & VM_PROT_EXEC and \
                s["name"] not in ("__PAGEZERO",) and r.get("is64") and s["filesize"]:
            ff.append(finding("MACHO-003", s["name"] + " maxprot " + s["maxprot"] + tag,
                              severity="medium", where="segment " + s["name"]))
        for sec in s.get("sections", []):
            if sec["entropy"] >= thresh and sec["size"] >= 1024:
                ff.append(finding("GEN-003", s["name"] + "," + sec["name"] + " entropy " +
                                  str(sec["entropy"]) + tag, severity="high",
                                  where="section " + sec["name"]))
    if flags & MH_ALLOW_STACK_EXEC:
        ff.append(finding("MACHO-006", tag.strip()))
    if ftype == 2 and not flags & MH_NO_HEAP_EXEC and not r.get("is64"):
        ff.append(finding("MACHO-010", tag.strip()))
    enc = r.get("encryption")
    if enc and enc.get("cryptid"):
        ff.append(finding("MACHO-007", "cryptid=" + str(enc["cryptid"]) + " size " + str(enc["cryptsize"]) + tag))
    risky = [d for d in r.get("dylibs", []) if not d.startswith(("/usr/lib/", "/System/", "@rpath/",
                                                                  "@executable_path/", "@loader_path/",
                                                                  "/Library/Frameworks/"))]
    risky += [d for d in r.get("dylibs", []) if d.startswith(("/tmp", "/Users/", "/private/tmp"))]
    if risky:
        ff.append(finding("MACHO-004", ", ".join(sorted(set(risky))[:6]) + tag))
    if r.get("weak_dylibs"):
        ff.append(finding("MACHO-005", ", ".join(r["weak_dylibs"][:6]) + tag))
    bad_rp = [p for p in r.get("rpaths", []) if not p.startswith(("/", "@executable_path", "@loader_path"))
              or p.startswith(("/tmp", "/private/tmp", "/Users/Shared"))]
    if bad_rp:
        ff.append(finding("MACHO-011", ", ".join(bad_rp) + tag))
    hits: Dict[str, List[str]] = {}
    for sym in r.get("imports", []):
        cat = MACHO_SUSP_SYMS.get(sym)
        if cat:
            hits.setdefault(cat, []).append(sym)
    r["suspicious_imports"] = {k: sorted(v) for k, v in hits.items()}
    strong = [s for k, v in hits.items() if k in ("antidebug", "exec", "tamper", "keylog", "privilege")
              for s in v]
    if strong:
        sev = "high" if len(hits) >= 3 else None
        ff.append(finding("MACHO-008", tag.strip(), ", ".join(sorted(strong)), severity=sev))
    return ff
