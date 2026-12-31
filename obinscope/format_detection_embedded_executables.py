from __future__ import annotations

import struct
from typing import Any, Dict, List, Tuple

MAGIC_ELF        = b"\x7fELF"


MAGIC_MZ         = b"MZ"


MACHO_MAGICS: Dict[int, Tuple[str, bool, bool]] = {
    # magic (read big-endian) : (name, is64, little_endian_payload)
    0xFEEDFACE: ("MH_MAGIC", False, False),
    0xCEFAEDFE: ("MH_CIGAM", False, True),
    0xFEEDFACF: ("MH_MAGIC_64", True, False),
    0xCFFAEDFE: ("MH_CIGAM_64", True, True),
}


FAT_MAGIC    = 0xCAFEBABE


FAT_MAGIC_64 = 0xCAFEBABF


def detect_format(data: bytes) -> str:
    if len(data) < 4:
        return "unknown"
    if data[:4] == MAGIC_ELF:
        return "elf"
    be = struct.unpack(">I", data[:4])[0]
    if be in MACHO_MAGICS:
        return "macho"
    if be in (FAT_MAGIC, FAT_MAGIC_64):
        # Java class files share 0xCAFEBABE; fat headers have a small nfat_arch
        if len(data) >= 8:
            n = struct.unpack(">I", data[4:8])[0]
            if 0 < n <= 20:
                return "fat"
        return "unknown"
    if data[:2] == MAGIC_MZ:
        if len(data) >= 0x40:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if e_lfanew + 4 <= len(data) and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
                return "pe"
        return "mz"
    return "unknown"


def _plausible_pe_at(data: bytes, off: int) -> bool:
    if off + 0x40 > len(data):
        return False
    lf = struct.unpack_from("<I", data, off + 0x3C)[0]
    if lf < 0x40 or lf > 0x1000:
        return False
    p = off + lf
    return data[p:p + 4] == b"PE\x00\x00"


def _plausible_elf_at(data: bytes, off: int) -> bool:
    if off + 20 > len(data):
        return False
    cls, enc, ver = data[off + 4], data[off + 5], data[off + 6]
    if cls not in (1, 2) or enc not in (1, 2) or ver != 1:
        return False
    fmt = "<H" if enc == 1 else ">H"
    et = struct.unpack_from(fmt, data, off + 16)[0]
    return et in (1, 2, 3, 4)


def _plausible_macho_at(data: bytes, off: int) -> bool:
    if off + 28 > len(data):
        return False
    be = struct.unpack_from(">I", data, off)[0]
    if be not in MACHO_MAGICS:
        return False
    _, _, le = MACHO_MAGICS[be]
    ncmds = struct.unpack_from("<I" if le else ">I", data, off + 16)[0]
    return 0 < ncmds < 512


def find_embedded(data: bytes, skip_first: bool = True, limit: int = 32) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    start = 1 if skip_first else 0
    for sig, kind, check in ((b"MZ", "PE", _plausible_pe_at),
                             (MAGIC_ELF, "ELF", _plausible_elf_at),
                             (b"\xcf\xfa\xed\xfe", "Mach-O 64", _plausible_macho_at),
                             (b"\xce\xfa\xed\xfe", "Mach-O 32", _plausible_macho_at),
                             (b"\xfe\xed\xfa\xcf", "Mach-O 64 BE", _plausible_macho_at)):
        pos = data.find(sig, start)
        while pos != -1 and len(hits) < limit:
            if check(data, pos):
                hits.append({"offset": pos, "type": kind})
            pos = data.find(sig, pos + 1)
    hits.sort(key=lambda h: h["offset"])
    return hits
