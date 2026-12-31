from __future__ import annotations

import hashlib
import re
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

from .byte_level_helpers_bounds_checked_never_raise_on_bad_input import Blob, ParseError, human_size, shannon_entropy, ts_to_str
from .finding_model_rule_catalog import finding
from .format_detection_embedded_executables import MAGIC_ELF, _plausible_pe_at

PE_MACHINES: Dict[int, str] = {
    0: "UNKNOWN", 0x14c: "x86 (i386)", 0x166: "MIPS R4000",
    0x1a2: "Hitachi SH3", 0x1c0: "ARM", 0x1c4: "ARMv7 Thumb-2",
    0x1f0: "PowerPC", 0x200: "Intel Itanium", 0x5032: "RISC-V 32",
    0x5064: "RISC-V 64", 0x8664: "x86-64 (AMD64)", 0xaa64: "ARM64",
    0xa641: "ARM64EC", 0xebc: "EFI byte code",
}


PE_SUBSYSTEMS: Dict[int, str] = {
    0: "Unknown", 1: "Native (driver)", 2: "Windows GUI", 3: "Windows Console",
    5: "OS/2 Console", 7: "POSIX Console", 9: "Windows CE GUI", 0xa: "EFI Application",
    0xb: "EFI Boot Driver", 0xc: "EFI Runtime Driver", 0xd: "EFI ROM", 0xe: "Xbox",
    0x10: "Windows Boot Application",
}


PE_CHARACTERISTICS: Dict[int, str] = {
    1: "RELOCS_STRIPPED", 2: "EXECUTABLE_IMAGE", 4: "LINE_NUMS_STRIPPED",
    8: "LOCAL_SYMS_STRIPPED", 0x20: "LARGE_ADDRESS_AWARE", 0x100: "32BIT_MACHINE",
    0x200: "DEBUG_STRIPPED", 0x400: "REMOVABLE_RUN_FROM_SWAP", 0x800: "NET_RUN_FROM_SWAP",
    0x1000: "SYSTEM", 0x2000: "DLL", 0x4000: "UP_SYSTEM_ONLY",
}


PE_DLLCHAR: Dict[int, str] = {
    0x20: "HIGH_ENTROPY_VA", 0x40: "DYNAMIC_BASE", 0x80: "FORCE_INTEGRITY",
    0x100: "NX_COMPAT", 0x200: "NO_ISOLATION", 0x400: "NO_SEH",
    0x800: "NO_BIND", 0x1000: "APPCONTAINER", 0x2000: "WDM_DRIVER",
    0x4000: "GUARD_CF", 0x8000: "TERMINAL_SERVER_AWARE",
}


SCN_CODE, SCN_IDATA, SCN_UDATA = 0x20, 0x40, 0x80


SCN_EXEC, SCN_READ, SCN_WRITE = 0x20000000, 0x40000000, 0x80000000


DATA_DIR_NAMES = ["EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "CLR_RUNTIME", "RESERVED"]


RESOURCE_TYPES: Dict[int, str] = {
    1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING",
    7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR", 0xa: "RCDATA", 0xb: "MESSAGETABLE", 0xc: "GROUP_CURSOR",
    0xe: "GROUP_ICON", 0x10: "VERSION", 0x11: "DLGINCLUDE", 0x13: "PLUGPLAY", 0x14: "VXD", 0x15: "ANICURSOR",
    0x16: "ANIICON", 0x17: "HTML", 0x18: "MANIFEST",
}


STANDARD_SECTIONS = {
    ".00cfg", ".CRT", ".bss", ".buildid", ".cfguard", ".crt", ".data", ".debug",
    ".didat", ".edata", ".eh_fram", ".fini", ".fptable", ".gehcont", ".gfids", ".giats",
    ".idata", ".init", ".itext", ".mrdata", ".orpc", ".pdata", ".rdata", ".reloc",
    ".retplne", ".rodata", ".rsrc", ".sdata", ".srdata", ".symtab", ".text", ".textbss",
    ".tlS", ".tls", ".voltbl", ".wpp_sf", ".xdata", "/14", "/29", "/4",
    "/41", "/55", "/67", "/80", "/91", "BSS", "CODE", "DATA",
    "INIT", "PAGE", "_RDATA",
}


PACKER_SECTIONS: Dict[str, str] = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX", "UPX!": "UPX",
    ".UPX0": "UPX", ".themida": "Themida", ".Themida": "Themida", ".winlice": "WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect", ".aspack": "ASPack",
    ".adata": "ASPack", "ASPack": "ASPack", ".petite": "Petite", "pec1": "PECompact",
    "PEC2": "PECompact", "PEC2TO": "PECompact", "PECompact2": "PECompact", ".MPRESS1": "MPRESS",
    ".MPRESS2": "MPRESS", ".enigma1": "Enigma", ".enigma2": "Enigma", ".nsp0": "NsPack",
    ".nsp1": "NsPack", "nsp0": "NsPack", "nsp1": "NsPack", ".packed": "generic",
    ".perplex": "Perplex", "FSG!": "FSG", ".yP": "Y0da", ".y0da": "Y0da",
    ".spack": "Simple Pack", ".kkrunchy": "kkrunchy", ".mew": "MEW", "MEW": "MEW",
    ".ccg": "CCG", ".boom": "Boomerang", ".ndata": "NSIS", ".shrink1": "Shrinker",
    ".svkp": "SVKP", ".taz": "PESpin", ".packer": "generic", ".rlp": "RLPack",
    ".RLPack": "RLPack", ".sforce3": "StarForce", ".neolite": "Neolite", ".pelock": "PELock",
    ".ecode": "EXECryptor", ".edata2": "EXECryptor", "Themida": "Themida", ".obsidium": "Obsidium",
    ".dyamarc": "DYAMAR", ".arch": "Alpha-arch",
}


SUSPICIOUS_APIS: Dict[str, List[str]] = {
    "injection": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread",
              "SetThreadContext", "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "NtWriteVirtualMemory", "NtMapViewOfSection", "OpenProcess", "ResumeThread", "VirtualProtectEx"],
    "memory": ["VirtualAlloc", "VirtualProtect", "HeapCreate", "NtAllocateVirtualMemory"],
    "dynamic": ["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
              "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress", "GetModuleHandleA", "GetModuleHandleW"],
    "antidebug": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "OutputDebugStringW", "NtSetInformationThread",
              "GetTickCount", "QueryPerformanceCounter", "ZwQueryInformationProcess", "NtQuerySystemInformation", "FindWindowA", "FindWindowW", "BlockInput"],
    "crypto": ["CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptAcquireContextA", "CryptAcquireContextW", "CryptImportKey", "CryptDeriveKey",
              "BCryptEncrypt", "BCryptDecrypt", "BCryptGenerateSymmetricKey", "CryptProtectData", "CryptUnprotectData", "CryptStringToBinaryA", "CryptBinaryToStringA"],
    "keylog": ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState", "GetKeyboardState",
              "RegisterRawInputDevices", "GetRawInputData", "AttachThreadInput", "MapVirtualKeyA", "MapVirtualKeyW"],
    "network": ["InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "InternetReadFile", "HttpSendRequestA", "HttpSendRequestW", "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup", "socket",
              "connect", "send", "recv", "WinHttpOpen", "WinHttpSendRequest", "WinHttpReadData", "gethostbyname", "getaddrinfo", "InternetConnectA", "InternetConnectW", "FtpPutFileA"],
    "privilege": ["AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueA", "LookupPrivilegeValueW",
              "ImpersonateLoggedOnUser", "DuplicateTokenEx", "CreateProcessAsUserA", "CreateProcessWithTokenW", "SetTokenInformation"],
    "persistence": ["CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW", "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
              "RegCreateKeyExW", "ChangeServiceConfigA", "ChangeServiceConfigW", "OpenSCManagerA", "OpenSCManagerW", "SHGetSpecialFolderPathA", "SHGetSpecialFolderPathW"],
    "execution": ["WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA",
              "ShellExecuteExW", "CreateProcessA", "CreateProcessW", "system", "_wsystem"],
}


_API_CATEGORY: Dict[str, str] = {api: cat for cat, apis in SUSPICIOUS_APIS.items() for api in apis}


def pe_rva_to_offset(rva: int, sections: List[Dict[str, Any]], size_of_headers: int = 0,
                     file_align: int = 0x200) -> Optional[int]:
    if rva < size_of_headers:
        return rva
    for s in sections:
        va = s["virtual_address"]
        span = max(s["virtual_size"], s["raw_size"])
        if va <= rva < va + span:
            raw_ptr = s["raw_ptr"]
            if file_align and file_align >= 0x200:
                raw_ptr = raw_ptr & ~0x1FF
            delta = rva - va
            if delta >= s["raw_size"]:
                return None
            return raw_ptr + delta
    return None


def _debug_types(b: Blob, rva: int, size: int, sections: List[Dict[str, Any]], soh: int) -> List[int]:
    off = pe_rva_to_offset(rva, sections, soh) if rva else None
    try:
        return [b.u32(off + i * 28 + 12) for i in range(min(size // 28, 64))] if off is not None else []
    except ParseError:
        return []

def _section_flags(ch: int) -> str:
    return ("R" if ch & SCN_READ else "-") + ("W" if ch & SCN_WRITE else "-") + \
           ("X" if ch & SCN_EXEC else "-")


def _decode_flags(value: int, table: Dict[int, str]) -> List[str]:
    return [name for bit, name in table.items() if value & bit]


def pe_checksum(data: bytes, checksum_off: int) -> int:
    n = len(data)
    padded = data + (b"\x00" * ((4 - n % 4) % 4))
    count = len(padded) // 4
    ints = struct.unpack("<" + str(count) + "I", padded)
    skip = checksum_off // 4
    total = sum(ints)
    if 0 <= skip < count:
        total -= ints[skip]
    while total >> 32:
        total = (total & 0xFFFFFFFF) + (total >> 32)
    total = (total & 0xFFFF) + (total >> 16)
    total = total + (total >> 16)
    total = total & 0xFFFF
    return (total + n) & 0xFFFFFFFF


def parse_rich_header(data: bytes, e_lfanew: int) -> Optional[Dict[str, Any]]:
    end = data.find(b"Rich", 0x40, e_lfanew)
    if end < 0 or end + 8 > len(data):
        return None
    key = struct.unpack_from("<I", data, end + 4)[0]
    dans = struct.pack("<I", 0x536E6144 ^ key)  # 'DanS' xor key
    start = data.rfind(dans, 0x40, end)
    if start < 0:
        return None
    entries: List[Dict[str, int]] = []
    pos = start + 16  # DanS + 3 padding dwords
    while pos + 8 <= end:
        comp, cnt = struct.unpack_from("<II", data, pos)
        comp ^= key
        cnt ^= key
        entries.append({"prod_id": comp >> 16, "build": comp & 0xFFFF, "count": cnt})
        pos += 8
    # Rich checksum validation
    chk = start
    for i in range(start):
        if 0x3C <= i < 0x40:
            continue
        b = data[i]
        chk = (chk + (((b << (i % 32)) | (b >> (32 - (i % 32)))) & 0xFFFFFFFF)) & 0xFFFFFFFF
    for e in entries:
        comp = (e["prod_id"] << 16) | e["build"]
        r = e["count"] % 32
        chk = (chk + (((comp << r) | (comp >> (32 - r))) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return {"offset": start, "key": hex(key), "entries": entries,
            "checksum_valid": chk == key,
            "rich_hash": hashlib.md5(data[start:end]).hexdigest()}


def _compiler_guess(rich: Optional[Dict[str, Any]], sections: List[Dict[str, Any]],
                    imports: Dict[str, List[str]], strings_blob: bytes, linker: str) -> List[str]:
    guesses: List[str] = []
    names = {s["name"] for s in sections}
    dlls = {d.lower() for d in imports}
    if rich:
        prods = {e["prod_id"] for e in rich["entries"]}
        if prods & {0x0102, 0x0104, 0x0105, 0x0103, 0x0109, 0x010A} or any(p > 0x100 for p in prods):
            guesses.append("Microsoft Visual C++ (VS2015+)")
        elif prods:
            guesses.append("Microsoft Visual C++ (legacy, linker " + linker + ")")
    if b"Go build ID:" in strings_blob or b"runtime.gopanic" in strings_blob or ".symtab" in names and b"go.buildid" in strings_blob:
        guesses.append("Go")
    if b"rust_panic" in strings_blob or b"/rustc/" in strings_blob:
        guesses.append("Rust")
    if "mscoree.dll" in dlls:
        guesses.append(".NET (CLR)")
    if b"Borland" in strings_blob or "CODE" in names and "DATA" in names:
        guesses.append("Borland Delphi / C++Builder")
    if b"libgcc" in strings_blob or b"mingw" in strings_blob[:4000000].lower() or "/4" in names:
        guesses.append("MinGW / GCC")
    if b"PyInstaller" in strings_blob or b"_MEIPASS" in strings_blob:
        guesses.append("PyInstaller (Python bundle)")
    if b"Nullsoft" in strings_blob or ".ndata" in names:
        guesses.append("NSIS installer")
    if b"Inno Setup" in strings_blob:
        guesses.append("Inno Setup installer")
    if b"AutoIt" in strings_blob:
        guesses.append("AutoIt compiled script")
    return guesses


def _parse_pe_imports(b: Blob, imp_rva: int, sections: List[Dict[str, Any]], soh: int,
                      is64: bool, warnings: List[str]) -> Dict[str, List[str]]:
    imports: Dict[str, List[str]] = {}
    off = pe_rva_to_offset(imp_rva, sections, soh)
    if off is None:
        warnings.append("import directory RVA not mapped to file")
        return imports
    thunk_size = 8 if is64 else 4
    ord_flag = (1 << 63) if is64 else (1 << 31)
    for _ in range(1024):  # descriptor cap
        try:
            oft, ts, fwd, name_rva, ft = b.unpack("IIIII", off)
        except ParseError:
            warnings.append("import descriptor table truncated")
            break
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        noff = pe_rva_to_offset(name_rva, sections, soh)
        dll = b.cstr(noff, 256) if noff is not None else "<bad-name-rva>"
        dll = dll or "<empty>"
        funcs: List[str] = []
        thunk_rva = oft or ft
        toff = pe_rva_to_offset(thunk_rva, sections, soh) if thunk_rva else None
        if toff is not None:
            for _i in range(8192):
                try:
                    val = b.u64(toff) if is64 else b.u32(toff)
                except ParseError:
                    warnings.append("thunk array truncated in " + dll)
                    break
                if val == 0:
                    break
                if val & ord_flag:
                    funcs.append("ord#" + str(val & 0xFFFF))
                else:
                    hoff = pe_rva_to_offset(val & 0x7FFFFFFF, sections, soh)
                    if hoff is None:
                        funcs.append("<bad-hint-rva>")
                    else:
                        funcs.append(b.cstr(hoff + 2, 256) or "<empty>")
                toff += thunk_size
        imports.setdefault(dll, []).extend(funcs)
        off += 20
    return imports


def _parse_pe_delay_imports(b: Blob, rva: int, sections: List[Dict[str, Any]], soh: int,
                            is64: bool, image_base: int) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    off = pe_rva_to_offset(rva, sections, soh)
    if off is None:
        return out
    thunk_size = 8 if is64 else 4
    ord_flag = (1 << 63) if is64 else (1 << 31)
    for _ in range(256):
        try:
            attrs, name_rva, hmod, iat, int_rva = b.unpack("IIIII", off)
        except ParseError:
            break
        if name_rva == 0:
            break
        rva_based = attrs & 1
        def fix(v: int) -> int:
            return v if rva_based else v - image_base
        noff = pe_rva_to_offset(fix(name_rva), sections, soh)
        dll = b.cstr(noff, 256) if noff is not None else "<bad>"
        funcs: List[str] = []
        toff = pe_rva_to_offset(fix(int_rva), sections, soh) if int_rva else None
        if toff is not None:
            for _i in range(4096):
                try:
                    val = b.u64(toff) if is64 else b.u32(toff)
                except ParseError:
                    break
                if val == 0:
                    break
                if val & ord_flag:
                    funcs.append("ord#" + str(val & 0xFFFF))
                else:
                    hoff = pe_rva_to_offset(fix(val & 0x7FFFFFFF), sections, soh)
                    funcs.append(b.cstr(hoff + 2, 256) if hoff is not None else "<bad>")
                toff += thunk_size
        out[dll] = funcs
        off += 32
    return out


def _parse_pe_exports(b: Blob, rva: int, size: int, sections: List[Dict[str, Any]],
                      soh: int) -> Dict[str, Any]:
    off = pe_rva_to_offset(rva, sections, soh)
    res: Dict[str, Any] = {"dll_name": "", "count": 0, "names": [], "forwarders": []}
    if off is None:
        return res
    try:
        (_ch, ts, _maj, _min, name_rva, base, nfuncs, nnames,
         funcs_rva, names_rva, ords_rva) = b.unpack("IIHHIIIIIII", off)
    except ParseError:
        return res
    noff = pe_rva_to_offset(name_rva, sections, soh)
    res["dll_name"] = b.cstr(noff, 256) if noff is not None else ""
    res["count"] = nfuncs
    res["timestamp"] = ts
    n_off = pe_rva_to_offset(names_rva, sections, soh)
    o_off = pe_rva_to_offset(ords_rva, sections, soh)
    f_off = pe_rva_to_offset(funcs_rva, sections, soh)
    if n_off is None or o_off is None:
        return res
    for i in range(min(nnames, 8192)):
        try:
            nrva = b.u32(n_off + i * 4)
            ordi = b.u16(o_off + i * 2)
        except ParseError:
            break
        p = pe_rva_to_offset(nrva, sections, soh)
        name = b.cstr(p, 256) if p is not None else "<bad>"
        res["names"].append(name)
        if f_off is not None:
            try:
                frva = b.u32(f_off + ordi * 4)
            except ParseError:
                continue
            if rva <= frva < rva + size:
                fp = pe_rva_to_offset(frva, sections, soh)
                if fp is not None:
                    res["forwarders"].append(name + " -> " + b.cstr(fp, 256))
    return res


def _walk_resources(b: Blob, base_off: int, sections: List[Dict[str, Any]], soh: int,
                    data: bytes) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    visited: set = set()
    def name_of(entry_name: int) -> str:
        if entry_name & 0x80000000:
            p = base_off + (entry_name & 0x7FFFFFFF)
            try:
                ln = b.u16(p)
                raw = b.bytes_at(p + 2, min(ln, 256) * 2)
                return raw.decode("utf-16-le", errors="replace")
            except ParseError:
                return "<bad>"
        return str(entry_name)
    def walk(dir_off: int, depth: int, path: List[str]) -> None:
        if depth > 3 or dir_off in visited or len(out) > 2000:
            return
        visited.add(dir_off)
        try:
            _c, _t, _ma, _mi, n_named, n_id = b.unpack("IIHHHH", dir_off)
        except ParseError:
            return
        for i in range(min(n_named + n_id, 512)):
            eo = dir_off + 16 + i * 8
            try:
                nm, od = b.unpack("II", eo)
            except ParseError:
                return
            label = name_of(nm)
            if depth == 0 and not nm & 0x80000000:
                label = RESOURCE_TYPES.get(nm, str(nm))
            if od & 0x80000000:
                walk(base_off + (od & 0x7FFFFFFF), depth + 1, path + [label])
            else:
                try:
                    drva, dsize, _cp, _r = b.unpack("IIII", base_off + od)
                except ParseError:
                    continue
                foff = pe_rva_to_offset(drva, sections, soh)
                chunk = data[foff:foff + min(dsize, 16 << 20)] if foff is not None else b""
                emb = ""
                if chunk[:2] == b"MZ" and _plausible_pe_at(chunk, 0):
                    emb = "PE"
                elif chunk[:4] == MAGIC_ELF:
                    emb = "ELF"
                out.append({"path": "/".join(path + [label]), "type": path[0] if path else label,
                            "rva": drva, "offset": foff, "size": dsize,
                            "entropy": shannon_entropy(chunk) if chunk else 0.0,
                            "embedded": emb})
    walk(base_off, 0, [])
    return out


def _imphash(imports: Dict[str, List[str]]) -> str:
    parts: List[str] = []
    for dll, funcs in imports.items():
        lib = dll.lower()
        for ext in (".dll", ".ocx", ".sys"):
            if lib.endswith(ext):
                lib = lib[:-4]
        for fn in funcs:
            parts.append(lib + "." + fn.lower())
    if not parts:
        return ""
    return hashlib.md5(",".join(parts).encode()).hexdigest()


def parse_pe(data: bytes) -> Dict[str, Any]:
    b = Blob(data, True)
    r: Dict[str, Any] = {"format": "PE", "warnings": [], "sections": [], "imports": {},
                         "delay_imports": {}, "exports": {}, "resources": [], "tls_callbacks": [],
                         "data_dirs": {}, "overlay": None, "signature": None, "rich": None}
    w = r["warnings"]
    try:
        e_magic = b.u16(0)
        e_lfanew = b.u32(0x3C)
        r["dos"] = {"e_magic": hex(e_magic), "e_lfanew": hex(e_lfanew),
                    "stub_has_message": b"This program cannot be run in DOS mode" in data[:e_lfanew]
                    if e_lfanew < 4096 else False}
        if b.bytes_at(e_lfanew, 4) != b"PE\x00\x00":
            raise ParseError("PE signature missing")
        (machine, nsec, ts, ptr_sym, nsym, opt_size, chars) = b.unpack("HHIIIHH", e_lfanew + 4)
        r["coff"] = {"machine": PE_MACHINES.get(machine, hex(machine)), "machine_raw": machine,
                     "sections": nsec, "timestamp": ts, "timestamp_str": ts_to_str(ts),
                     "symbols_ptr": ptr_sym, "symbols": nsym, "opt_header_size": opt_size,
                     "characteristics": _decode_flags(chars, PE_CHARACTERISTICS),
                     "characteristics_raw": chars}
        r["is_dll"] = bool(chars & 0x2000)
        opt = e_lfanew + 24
        magic = b.u16(opt)
        is64 = magic == 0x20B
        if magic not in (0x10B, 0x20B):
            w.append("unknown optional header magic " + hex(magic))
        r["is64"] = is64
        (maj_l, min_l, size_code, size_init, size_uninit, ep, base_code) = b.unpack("BBIIIII", opt + 2)
        if is64:
            image_base = b.u64(opt + 24)
            o = opt + 32
        else:
            image_base = b.u32(opt + 28)
            o = opt + 32
        (sect_align, file_align, maj_os, min_os, maj_img, min_img, maj_sub, min_sub,
         win32ver, size_image, size_headers, checksum, subsystem, dllchar) = \
            b.unpack("IIHHHHHHIIIIHH", o)
        checksum_off = o + 32
        o2 = o + 40
        if is64:
            o2 += 32
        else:
            o2 += 16
        nrva_off = o2 + 4                      # skip LoaderFlags
        n_rva = b.u32(nrva_off)
        dd_off = nrva_off + 4
        r["optional"] = {
            "magic": "PE32+" if is64 else "PE32", "linker": str(maj_l) + "." + str(min_l),
            "size_of_code": size_code, "entry_point": ep, "image_base": hex(image_base),
            "section_alignment": sect_align, "file_alignment": file_align,
            "os_version": str(maj_os) + "." + str(min_os),
            "subsystem_version": str(maj_sub) + "." + str(min_sub),
            "size_of_image": size_image, "size_of_headers": size_headers,
            "checksum": checksum, "subsystem": PE_SUBSYSTEMS.get(subsystem, str(subsystem)),
            "dll_characteristics": _decode_flags(dllchar, PE_DLLCHAR),
            "dll_characteristics_raw": dllchar, "rva_count": n_rva,
        }
        dirs: List[Tuple[int, int]] = []
        for i in range(min(n_rva, 16)):
            try:
                va, sz = b.unpack("II", dd_off + i * 8)
            except ParseError:
                w.append("data directory table truncated")
                break
            dirs.append((va, sz))
            if va or sz:
                r["data_dirs"][DATA_DIR_NAMES[i]] = {"rva": va, "size": sz}
        while len(dirs) < 16:
            dirs.append((0, 0))
        sec_off = opt + opt_size
        if nsec > 96:
            w.append("abnormal section count " + str(nsec) + " (capped at 96)")
        for i in range(min(nsec, 96)):
            so = sec_off + i * 40
            try:
                raw_name = b.bytes_at(so, 8)
                (vsize, va, rsize, rptr, _rel, _ln, _nrel, _nln, sch) = b.unpack("IIIIIIHHI", so + 8)
            except ParseError:
                w.append("section table truncated at entry " + str(i))
                break
            name = raw_name.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            chunk = data[rptr:rptr + rsize] if rsize and rptr < len(data) else b""
            sec = {"name": name, "virtual_size": vsize, "virtual_address": va,
                   "raw_size": rsize, "raw_ptr": rptr, "characteristics": sch,
                   "flags": _section_flags(sch), "entropy": shannon_entropy(chunk),
                   "truncated": rptr + rsize > len(data),
                   "md5": hashlib.md5(chunk).hexdigest() if chunk else ""}
            r["sections"].append(sec)
        secs = r["sections"]
        r["entry_section"] = ""
        for s in secs:
            if s["virtual_address"] <= ep < s["virtual_address"] + max(s["virtual_size"], s["raw_size"]):
                r["entry_section"] = s["name"]
                break
        imp_rva, imp_sz = dirs[1]
        if imp_rva:
            r["imports"] = _parse_pe_imports(b, imp_rva, secs, size_headers, is64, w)
        d_rva, _dsz = dirs[13]
        if d_rva:
            r["delay_imports"] = _parse_pe_delay_imports(b, d_rva, secs, size_headers, is64, image_base)
        e_rva, e_sz = dirs[0]
        if e_rva:
            r["exports"] = _parse_pe_exports(b, e_rva, e_sz, secs, size_headers)
        rs_rva, _rs_sz = dirs[2]
        if rs_rva:
            roff = pe_rva_to_offset(rs_rva, secs, size_headers)
            if roff is not None:
                r["resources"] = _walk_resources(b, roff, secs, size_headers, data)
        tls_rva, _tls_sz = dirs[9]
        if tls_rva:
            toff = pe_rva_to_offset(tls_rva, secs, size_headers)
            if toff is not None:
                try:
                    cb_va = b.u64(toff + 24) if is64 else b.u32(toff + 12)
                    if cb_va:
                        cb_off = pe_rva_to_offset(cb_va - image_base, secs, size_headers)
                        step = 8 if is64 else 4
                        for _ in range(64):
                            if cb_off is None:
                                break
                            cb = b.u64(cb_off) if is64 else b.u32(cb_off)
                            if not cb:
                                break
                            r["tls_callbacks"].append(hex(cb))
                            cb_off += step
                except ParseError:
                    w.append("TLS directory truncated")
        sec_off_f, sec_sz = dirs[4]
        if sec_off_f and sec_sz:
            try:
                dw_len, rev, ctype = b.unpack("IHH", sec_off_f)
                r["signature"] = {"offset": sec_off_f, "size": sec_sz, "length": dw_len,
                                  "revision": hex(rev),
                                  "type": "PKCS#7 SignedData" if ctype == 2 else hex(ctype),
                                  "in_bounds": sec_off_f + sec_sz <= len(data)}
                blob = data[sec_off_f + 8:sec_off_f + sec_sz]
                names: List[str] = []
                for m in re.finditer(rb"\x06\x03\x55\x04\x03[\x0c\x13\x16]", blob):
                    p = m.end()
                    if p < len(blob):
                        ln = blob[p]
                        nm = blob[p + 1:p + 1 + ln].decode("utf-8", errors="replace")
                        if nm and nm not in names:
                            names.append(nm)
                r["signature"]["subjects"] = names[:6]
            except ParseError:
                r["signature"] = {"offset": sec_off_f, "size": sec_sz, "in_bounds": False}
        # 16: the time stamp is a hash of the content, so that builds can be repeated
        r["repro"] = 16 in _debug_types(b, *dirs[6], secs, size_headers)
        clr_rva, _ = dirs[14]
        r["is_dotnet"] = bool(clr_rva)
        end_of_image = size_headers
        for s in secs:
            end_of_image = max(end_of_image, s["raw_ptr"] + s["raw_size"])
        if ptr_sym == end_of_image and nsym and b.has(ptr_sym + nsym * 18, 4):
            # symbol table of MinGW, followed by its names
            end_of_image = min(len(data), ptr_sym + nsym * 18 + b.u32(ptr_sym + nsym * 18))
        if r["signature"] and r["signature"].get("in_bounds") and \
                r["signature"]["offset"] >= end_of_image:
            ov_end = r["signature"]["offset"]
        else:
            ov_end = len(data)
        if end_of_image < ov_end:
            ov = data[end_of_image:ov_end]
            r["overlay"] = {"offset": end_of_image, "size": len(ov),
                            "entropy": shannon_entropy(ov[:8 << 20]),
                            "starts_with": ov[:8].hex()}
        r["checksum_calc"] = pe_checksum(data, checksum_off) if len(data) < (64 << 20) else None
        r["rich"] = parse_rich_header(data, e_lfanew) if e_lfanew < 4096 else None
        r["imphash"] = _imphash(r["imports"])
        r["compiler"] = _compiler_guess(r["rich"], secs, r["imports"], data,
                                        r["optional"]["linker"])
    except ParseError as e:
        w.append("fatal: " + str(e))
        r["fatal"] = str(e)
    except (struct.error, ValueError, IndexError, OverflowError) as e:
        w.append("fatal: " + type(e).__name__ + ": " + str(e))
        r["fatal"] = str(e)
    return r


def pe_findings(r: Dict[str, Any], thresh: float) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    if r.get("fatal"):
        ff.append(finding("GEN-002", "PE parsing stopped: " + r["fatal"]))
        if "coff" not in r:
            return ff
    secs = r.get("sections", [])
    opt = r.get("optional", {})
    # sections
    odd: List[str] = []
    driver = opt.get("subsystem") == "Native (driver)"
    for s in secs:
        nm = s["name"]
        where = "section " + nm
        # pictures in resources are compressed; those are judged one by one
        if s["entropy"] >= thresh and s["raw_size"] >= 512 and not (nm == ".rsrc" and r.get("resources")):
            code = bool(s["characteristics"] & (SCN_EXEC | SCN_CODE))
            ff.append(finding("PE-001", nm + " entropy " + str(s["entropy"]), "", where=where, severity=None if code or nm in PACKER_SECTIONS else "medium"))
        # the start code of a driver lies in INIT, which is thrown away after loading
        if s["characteristics"] & SCN_WRITE and s["characteristics"] & SCN_EXEC and not (driver and nm == "INIT"):
            ff.append(finding("PE-002", nm + " flags " + s["flags"], hex(s["characteristics"]), where=where))
        if nm in PACKER_SECTIONS:
            ff.append(finding("PE-003", nm + " → " + PACKER_SECTIONS[nm], where=where, severity="low" if PACKER_SECTIONS[nm] == "NSIS" else None))
        elif nm not in STANDARD_SECTIONS and nm and not re.fullmatch(r"/\d+", nm):
            odd.append(nm)
        if s["raw_size"] == 0 and s["virtual_size"] >= 0x1000 and s["characteristics"] & SCN_EXEC:
            ff.append(finding("PE-024", nm + " raw=0 virtual=" + hex(s["virtual_size"]), where=where))
    if odd:
        ff.append(finding("PE-028", ", ".join(odd[:8])))
    # entry point
    ep_sec = r.get("entry_section", "")
    ep = opt.get("entry_point", 0)
    if secs and ep:
        exec_secs = [s for s in secs if s["characteristics"] & SCN_EXEC]
        first_code = exec_secs[0]["name"] if exec_secs else ""
        last = secs[-1]["name"]
        if not ep_sec:
            ff.append(finding("PE-016", "EP " + hex(ep) + " is not inside any section"))
        elif ep_sec != first_code and not (driver and ep_sec in ("INIT", "PAGE")) and (ep_sec == last or ep_sec not in (".text", "CODE", ".itext")):
            ep_s = next((s for s in secs if s["name"] == ep_sec), None)
            sev = "high" if ep_s and ep_s["characteristics"] & SCN_WRITE else "medium"
            ff.append(finding("PE-016", "EP " + hex(ep) + " in section " + ep_sec, severity=sev))
    # imports
    flat: List[str] = []
    for funcs in list(r.get("imports", {}).values()) + list(r.get("delay_imports", {}).values()):
        flat.extend(funcs)
    fset = set(flat)
    hits: Dict[str, List[str]] = {}
    for fn in fset:
        cat = _API_CATEGORY.get(fn)
        if cat:
            hits.setdefault(cat, []).append(fn)
    r["suspicious_imports"] = {k: sorted(v) for k, v in hits.items()}
    inj = set(hits.get("injection", []))
    if ({"WriteProcessMemory"} <= inj and ({"CreateRemoteThread", "CreateRemoteThreadEx",
        "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "SetThreadContext"} & inj)):
        ff.append(finding("PE-004", "Injection chain imported", ", ".join(sorted(inj))))
    elif inj & {"WriteProcessMemory", "NtWriteVirtualMemory", "NtMapViewOfSection"} and len(inj) >= 3:
        ff.append(finding("PE-004", "Several injection primitives", ", ".join(sorted(inj)), severity="high"))
    dyn = set(hits.get("dynamic", []))
    if "GetProcAddress" in dyn and dyn & {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
                                          "LoadLibraryExW", "LdrLoadDll"}:
        ff.append(finding("PE-005", "", ", ".join(sorted(dyn))))
    ad = hits.get("antidebug", [])
    strong_ad = [a for a in ad if a not in ("GetTickCount", "QueryPerformanceCounter", "FindWindowA",
                                            "FindWindowW", "OutputDebugStringA", "OutputDebugStringW")]
    if strong_ad:
        ff.append(finding("PE-006", "", ", ".join(sorted(ad)), severity="medium" if set(strong_ad) - {"IsDebuggerPresent"} else None))
    if hits.get("crypto"):
        ff.append(finding("PE-007", "", ", ".join(sorted(hits["crypto"]))))
    kl = set(hits.get("keylog", []))
    if kl & {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetRawInputData"}:
        ff.append(finding("PE-008", "", ", ".join(sorted(kl))))
    if hits.get("network"):
        sev = "medium" if set(hits["network"]) & {"URLDownloadToFileA", "URLDownloadToFileW"} else None
        ff.append(finding("PE-009", "", ", ".join(sorted(hits["network"])), severity=sev))
    if hits.get("privilege"):
        ff.append(finding("PE-026", "", ", ".join(sorted(hits["privilege"]))))
    pers = set(hits.get("persistence", []))
    if pers & {"CreateServiceA", "CreateServiceW", "RegSetValueExA", "RegSetValueExW"}:
        ff.append(finding("PE-027", "", ", ".join(sorted(pers)), severity="medium" if pers & {"CreateServiceA", "CreateServiceW"} else None))
    if "coff" in r and not r.get("is_dotnet"):
        if not r.get("imports") and not r.get("delay_imports"):
            ff.append(finding("PE-011", "Import directory empty or absent", severity="low" if r.get("is_dll") and not opt.get("entry_point") else None))
        elif len(flat) <= 6:
            ff.append(finding("PE-010", str(len(flat)) + " imported function(s)", ", ".join(flat[:8]), severity="low" if r.get("is_dll") else None))
    # mitigations
    dc = opt.get("dll_characteristics_raw", 0)
    if "optional" in r and opt.get("subsystem") not in ("Native (driver)",):
        if not dc & 0x0040:
            ff.append(finding("PE-017", "DllCharacteristics=" + hex(dc)))
        if not dc & 0x0100:
            ff.append(finding("PE-018", "DllCharacteristics=" + hex(dc)))
        if not dc & 0x4000:
            ff.append(finding("PE-019", "GUARD_CF bit clear"))
    # timestamp
    ts = r.get("coff", {}).get("timestamp", None)
    if ts is not None:
        now = int(time.time())
        if r.get("repro"):
            pass
        elif ts == 0 or ts > now + 86400 or ts < 631152000:  # before 1990
            ff.append(finding("PE-015", "TimeDateStamp=" + hex(ts) + " (" + ts_to_str(ts) + ")"))
    # checksum
    calc = r.get("checksum_calc")
    stored = opt.get("checksum", 0)
    if calc is not None and stored and calc != stored:
        ff.append(finding("PE-020", "stored " + hex(stored) + " ≠ computed " + hex(calc)))
    # rich
    if "coff" in r and not r.get("rich"):
        ff.append(finding("PE-021"))
    elif r.get("rich") and not r["rich"].get("checksum_valid"):
        ff.append(finding("PE-021", "Rich header present but checksum invalid (tampered/forged)",
                          severity="medium"))
    # TLS
    if r.get("tls_callbacks"):
        ff.append(finding("PE-022", str(len(r["tls_callbacks"])) + " callback(s)",
                          ", ".join(r["tls_callbacks"][:6])))
    # resources
    for res in r.get("resources", []):
        if res.get("embedded"):
            ff.append(finding("PE-023", res["path"] + " contains " + res["embedded"],
                              "offset " + str(res["offset"]), where="resource " + res["path"]))
        elif res["entropy"] >= 7.5 and res["size"] >= 8192 and res["type"] in ("RCDATA", "10") \
                or res["entropy"] >= 7.8 and res["size"] >= 65536 and res["type"] not in ("ICON", "BITMAP"):
            ff.append(finding("PE-029", res["path"] + " entropy " + str(res["entropy"]) +
                              " size " + human_size(res["size"]), where="resource " + res["path"]))
    # overlay
    ov = r.get("overlay")
    if ov and ov["size"] >= 512:
        sev = None                              # installers and bundled Python programs have one too
        if ov["starts_with"].startswith("4d5a"):
            sev = "high"
        ff.append(finding("PE-012", human_size(ov["size"]) + " at " + hex(ov["offset"]) +
                          ", entropy " + str(ov["entropy"]), "first bytes " + ov["starts_with"], sev))
    # signature
    if "coff" in r:
        if r.get("signature"):
            subj = ", ".join(r["signature"].get("subjects", [])[:3])
            ff.append(finding("PE-030", r["signature"].get("type", "") +
                              (" — " + subj if subj else ""), severity="info"))
        else:
            ff.append(finding("PE-013"))
    if r.get("is_dotnet"):
        ff.append(finding("PE-025"))
    return ff
