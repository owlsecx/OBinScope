from __future__ import annotations

import hashlib
import math
import struct
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from .ansi_colour_system import C, color

class ParseError(Exception):
    pass


class Blob:
    def __init__(self, data: bytes, little: bool = True) -> None:
        self.data = data
        self.size = len(data)
        self.little = little
    def _fmt(self, f: str) -> str:
        return ("<" if self.little else ">") + f
    def has(self, off: int, n: int) -> bool:
        return 0 <= off and n >= 0 and off + n <= self.size
    def unpack(self, f: str, off: int) -> Tuple[Any, ...]:
        fmt = self._fmt(f)
        n = struct.calcsize(fmt)
        if not self.has(off, n):
            raise ParseError("read of " + str(n) + " bytes at " + hex(off) + " out of bounds")
        return struct.unpack_from(fmt, self.data, off)
    def u8(self, off: int) -> int:
        return self.unpack("B", off)[0]
    def u16(self, off: int) -> int:
        return self.unpack("H", off)[0]
    def u32(self, off: int) -> int:
        return self.unpack("I", off)[0]
    def u64(self, off: int) -> int:
        return self.unpack("Q", off)[0]
    def bytes_at(self, off: int, n: int) -> bytes:
        if off < 0 or off >= self.size or n <= 0:
            return b""
        return self.data[off:off + n]
    def cstr(self, off: int, maxlen: int = 512) -> str:
        if off < 0 or off >= self.size:
            return ""
        end = self.data.find(b"\x00", off, min(self.size, off + maxlen))
        if end < 0:
            end = min(self.size, off + maxlen)
        return self.data[off:end].decode("latin-1", errors="replace")


def shannon_entropy(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return round(ent, 4)


def entropy_profile(data: bytes, chunk: int = 4096, max_chunks: int = 64) -> List[float]:
    if not data:
        return []
    n = len(data)
    count = min(max_chunks, max(1, n // chunk))
    step = max(chunk, n // count)
    out = []
    for i in range(count):
        seg = data[i * step:i * step + chunk]
        if seg:
            out.append(shannon_entropy(seg))
    return out


_SPARK = " ▁▂▃▄▅▆▇█"


def sparkline(values: List[float], top: float = 8.0) -> str:
    if not values:
        return ""
    return "".join(_SPARK[min(8, max(0, int(round(v / top * 8))))] for v in values)


def entropy_label(e: float) -> str:
    if e >= 7.5:
        return "encrypted/compressed"
    if e >= 7.0:
        return "packed?"
    if e >= 6.0:
        return "code/dense"
    if e >= 4.0:
        return "normal"
    if e > 0.5:
        return "sparse"
    return "empty/padding"


def entropy_colored(e: float) -> str:
    clr = C.RED if e >= 7.2 else C.ORANGE if e >= 6.8 else C.GREEN if e >= 1 else C.DIM
    return color(format(e, ".3f"), clr)


def file_hashes(data: bytes) -> Dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def fuzzy_summary(data: bytes) -> Dict[str, Any]:
    prof = entropy_profile(data, 4096, 32)
    q = "".join("0123456789ABCDEFG"[min(16, int(v * 2))] for v in prof)
    n = len(data) or 1
    printable = sum(1 for b in data[:1 << 20] if 32 <= b < 127)
    zeros = data[:1 << 20].count(0)
    sample = min(n, 1 << 20)
    size_bucket = 0 if n <= 0 else int(math.log2(n))
    digest_src = (str(size_bucket) + ":" + q).encode()
    return {
        "size_bucket": "2^" + str(size_bucket),
        "entropy_profile": q,
        "profile_hash": hashlib.sha1(digest_src).hexdigest()[:16],
        "printable_ratio": round(printable / sample, 3),
        "zero_ratio": round(zeros / sample, 3),
        "overall_entropy": shannon_entropy(data),
    }


# names inside a program are bytes of a stranger: shown as codes, or they could steer the terminal
_VISIBLE = {c: f"\\x{c:02x}" for c in [*range(32), *range(127, 160)]}
_VISIBLE.update({c: f"\\u{c:04x}" for c in [0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A), *range(0xD800, 0xE000)]})

def plain(value: Any) -> Any:
    """Text without control characters, at any depth of a report."""
    if isinstance(value, str):
        return value if value.isascii() and value.isprintable() else value.translate(_VISIBLE)
    if isinstance(value, dict):
        return {plain(k) if isinstance(k, str) else k: plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return value

def human_size(n: int) -> str:
    f = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if f < 1024 or unit == "GB":
            return (str(int(f)) if unit == "B" else format(f, ".1f")) + " " + unit
        f /= 1024
    return str(n) + " B"


def ts_to_str(ts: int) -> str:
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return "invalid"
