from __future__ import annotations

import hashlib
import re
from typing import Callable, Dict, List, Tuple

from .finding_model_rule_catalog import finding

def extract_text(data: bytes, min_len: int = 5, sample: int = 20000, utf16: bool = True) -> Tuple[str, int, List[str]]:
    """(every printable string, one per line; how many; the first ones for the report)."""
    size = str(max(1, min_len)).encode()
    found = re.findall(rb"[\x20-\x7e\t]{" + size + rb",}", data)
    wide = [m.replace(b"\0", b"") for m in re.findall(rb"(?:[\x20-\x7e]\x00){" + size + rb",}", data)] if utf16 else []
    text = b"\n".join(found + wide).decode("ascii")
    shown = [s[:1024].decode("ascii") for s in found + wide if len(s) >= 8][:max(1, sample)]
    return text, len(found) + len(wide), shown

_RE_URL    = re.compile(r"\b(?:https?|ftp|wss?)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}", re.I)


_RE_IPV4   = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


_RE_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
                        r"(?:com|net|org|info|biz|ru|cn|io|xyz|top|tk|ml|ga|cf|gq|pw|cc|su|"
                        r"onion|online|site|club|live|me|co|us|uk|de|fr|in|br|ir|kp|ws|to)\b", re.I)


_RE_EMAIL  = re.compile(r"\b[A-Za-z0-9._%+\-]{2,}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,10}\b")


_RE_REG    = re.compile(r"\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|"
                        r"HKLM|HKCU|HKCR)\\[\\A-Za-z0-9 _.\-{}]{3,}", re.I)


_RE_REG_SOFT = re.compile(r"\b(?:Software|SYSTEM)\\(?:Microsoft|CurrentControlSet)\\[\\A-Za-z0-9 _.\-]{3,}", re.I)


_RE_WINPATH = re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\x00]{1,64}\\)*[^\\/:*?\"<>|\r\n\x00]{1,64}")


_RE_NIXPATH = re.compile(r"(?m)(?:^|[\s\"'=])(/(?:tmp|var/tmp|dev/shm|etc|proc|root|home|usr/lib|lib|bin|sbin|"
                         r"Library|Users|System|private)/[A-Za-z0-9_./\-]{1,120})")


_RE_ONION  = re.compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b", re.I)


_RE_B64    = re.compile(r"(?:[A-Za-z0-9+/]{4}){24,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


_RE_BTC    = re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")


_RE_XMR    = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")


_PERSIST_KEYS = [
    "currentversion\\run", "currentversion\\runonce", "currentversion\\runservices",
    "winlogon\\shell", "winlogon\\userinit", "currentversion\\policies\\explorer\\run",
    "appinit_dlls",
    "windows\\load", "\\startupapproved",
]


_SUSP_PATH_HINTS = [
    "\\appdata\\roaming\\", "\\appdata\\local\\temp", "\\temp\\",
    "\\programdata\\", "\\start menu\\programs\\startup", "\\system32\\drivers\\",
    "\\windows\\temp\\", "\\users\\public\\", "/tmp/",
    "/dev/shm/", "/var/tmp/", "/etc/cron",
    "/etc/rc.local", "/etc/ld.so.preload", "/etc/init.d/",
    "/.ssh/authorized_keys", "/etc/shadow", "/etc/passwd",
    "/etc/sudoers", "/library/launchagents", "/library/launchdaemons",
    "/proc/self/", ".bashrc", "/systemd/system/",
]


# (pattern, unusual even for a program that starts others)
_STRONG_PATHS = ["/etc/ld.so.preload", "/.ssh/authorized_keys", "/etc/shadow", "/etc/sudoers", "\\programs\\startup",
                 "/library/launchagents", "/library/launchdaemons", "/etc/rc.local", "/etc/cron"]

_CMD_PATTERNS = [
    (r"powershell(?:\.exe)?[ \t]+[^\n]{0,40}-(?:e|en|enc|encodedcommand|nop|w[ \t]+hidden|exec(?:utionpolicy)?[ \t]+bypass)\b", True),
    (r"\bcmd(?:\.exe)?[ \t]+/[ck][ \t]+\S", False),
    (r"\b(?:/bin/)?(?:ba)?sh[ \t]+-c[ \t]+\S", False),
    (r"\bwget[ \t]+\S+[ \t]*(?:-O|\|)", False),
    (r"\bcurl[ \t]+[^\n]{0,60}\|[ \t]*(?:ba)?sh", True),
    (r"\bschtasks[ \t]+/create\b", True),
    (r"\bvssadmin[ \t]+delete[ \t]+shadows\b", True),
    (r"\bbcdedit[ \t]+/set\b", True),
    (r"\bwmic[ \t]+shadowcopy[ \t]+delete\b", True),
    (r"\bchmod[ \t]+\+?[0-7]*x?[ \t]+/tmp/", True),
    (r"\bnc[ \t]+-[a-z]*e[ \t]+/bin/", True),
    (r"\bregsvr32[ \t]+/s[ \t]+/n[ \t]+/u[ \t]+/i:", True),
    (r"\bmshta[ \t]+(?:http|vbscript|javascript)", True),
    (r"\bcertutil[ \t]+-(?:urlcache|decode)\b", True),
]

_ANTI_ANALYSIS = [
    "vmware", "virtualbox", "vboxservice",
    "vboxtray", "qemu", "sandboxie",
    "sbiedll", "wireshark", "procmon",
    "ollydbg", "x64dbg", "idaq",
    "immunity debugger", "cuckoo",
    "joebox", "anubis", "xenservice",
    "prl_tools", "vmtoolsd",
    "wine_get_unix_file_name", "hardware\\acpi\\dsdt\\vbox",
]


_RANSOM = [
    "files have been encrypted", "files are encrypted", "decrypt your files", "recover your files", "restore your files",
    "pay the ransom", "download tor browser", "install tor browser", "readme_to_decrypt", "bitcoin address", "bitcoins to",
]

_IP_SKIP = ("0.", "127.", "255.", "224.")


def _is_public_ip(ip: str) -> bool:
    try:
        a, b, c, d = (int(x) for x in ip.split("."))
    except ValueError:
        return False
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 169 and b == 254:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    # Ignore version-number-looking strings such as 1.0.0.0 / 6.1.7600.16385
    if d == 0 and c == 0:
        return False
    if a < 10 and b < 10 and c < 10:
        return False
    return True


_DOMAIN_NOISE = {
    "apple.com", "digicert.com", "globalsign.com", "gnu.org",
    "microsoft.com", "schemas.microsoft.com", "sectigo.com", "symantec.com",
    "thawte.com", "verisign.com", "www.apple.com", "www.w3.org",
}


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def _is_wallet(text: str) -> bool:
    """Bitcoin addresses carry a checksum; random letters do not pass it."""
    if text.startswith("bc1"):
        letters = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        if any(c not in letters for c in text[3:]):
            return False
        chk = 1
        for v in [3, 3, 0, 2, 3] + [letters.index(c) for c in text[3:]]:
            top = chk >> 25
            chk = (chk & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                chk ^= g if top >> i & 1 else 0
        return chk in (1, 0x2BC830A3)
    number = 0
    for c in text:
        number = number * 58 + _B58.index(c)
    raw = number.to_bytes(25, "big") if number < 1 << 200 else b""
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:] != b""

def mine_iocs(text: str) -> Dict[str, List[str]]:
    buckets: Dict[str, List[str]] = {k: [] for k in (
        "urls", "ips", "domains", "emails", "registry", "persistence_keys", "win_paths",
        "unix_paths", "suspicious_paths", "commands", "shell_commands", "onion", "base64", "wallets",
        "anti_analysis", "ransom")}
    seen: Dict[str, set] = {k: set() for k in buckets}
    low = text.lower()

    def add(bucket: str, val: str) -> None:
        val = val.strip().strip("\"'")
        if val and val not in seen[bucket]:
            seen[bucket].add(val)
            if len(buckets[bucket]) < 5000:
                buckets[bucket].append(val)

    def scan(bucket: str, pattern: "re.Pattern[str]", fits: Callable[[str], bool] = lambda s: True, group: int = 0) -> None:
        for m in pattern.finditer(text):
            if fits(m.group(group)):
                add(bucket, m.group(group))

    def line(at: int, limit: int) -> str:
        """The string around a place, not more of it than limit."""
        start = max(text.rfind("\n", 0, at) + 1, at - limit // 2)
        return text[start:start + limit].split("\n", 1)[0]

    def words(bucket: str, needles: List[str]) -> None:
        for needle in needles:
            at = low.find(needle)
            while at >= 0 and len(buckets[bucket]) < 5000:
                add(bucket, line(at, 200))
                end = low.find("\n", at)
                at = low.find(needle, end) if end >= 0 else -1

    def is_domain(d: str) -> bool:
        # "main.cc" and "config.in" are files
        return d.lower() not in _DOMAIN_NOISE and len(d) > 4 and not (d.lower().endswith((".cc", ".in", ".me")) and d.count(".") < 2)

    for m in _RE_URL.finditer(text):
        add("urls", m.group().rstrip(".,;)'\""))
    scan("ips", _RE_IPV4, _is_public_ip)
    scan("onion", _RE_ONION)
    scan("domains", _RE_DOMAIN, is_domain)
    scan("emails", _RE_EMAIL)
    scan("registry", _RE_REG)
    scan("registry", _RE_REG_SOFT)
    scan("win_paths", _RE_WINPATH)
    scan("unix_paths", _RE_NIXPATH, group=1)
    words("persistence_keys", _PERSIST_KEYS)
    words("suspicious_paths", _SUSP_PATH_HINTS)
    for pattern, odd in _CMD_PATTERNS:
        for m in re.finditer(pattern, text, re.I):
            add("commands" if odd else "shell_commands", line(m.start(), 240))
    for m in _RE_B64.finditer(text):
        if len(set(m.group())) > 20:
            add("base64", m.group()[:80] + ("…" if len(m.group()) > 80 else ""))
    scan("wallets", _RE_BTC, _is_wallet)
    scan("wallets", _RE_XMR)
    buckets["anti_analysis"] = [kw for kw in _ANTI_ANALYSIS if kw in low]
    buckets["ransom"] = [kw for kw in _RANSOM if kw in low]
    return buckets

def ioc_findings(iocs: Dict[str, List[str]]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    def ev(lst: List[str], n: int = 5) -> str:
        return "; ".join(lst[:n]) + (" …(+" + str(len(lst) - n) + ")" if len(lst) > n else "")
    if iocs["urls"]:
        ff.append(finding("GEN-005", str(len(iocs["urls"])) + " URL(s) extracted", ev(iocs["urls"])))
    if iocs["ips"]:
        sev = "medium" if len(iocs["ips"]) >= 5 else None        # version numbers look the same
        ff.append(finding("GEN-006", str(len(iocs["ips"])) + " public IPv4 address(es)", ev(iocs["ips"]), sev))
    if iocs["persistence_keys"]:
        ff.append(finding("GEN-007", str(len(iocs["persistence_keys"])) + " autorun key reference(s)",
                          ev(iocs["persistence_keys"], 3)))
    if iocs["suspicious_paths"]:
        strong = [p for p in iocs["suspicious_paths"] if any(h in p.lower() for h in _STRONG_PATHS)]
        ff.append(finding("GEN-008", str(len(iocs["suspicious_paths"])) + " path reference(s)",
                          ev(strong or iocs["suspicious_paths"], 4), "low" if strong else None))
    if len(iocs["base64"]) >= 2:
        ff.append(finding("GEN-010", str(len(iocs["base64"])) + " long Base64-like blob(s)", ev(iocs["base64"], 2)))
    if iocs["onion"]:
        ff.append(finding("GEN-011", str(len(iocs["onion"])) + " onion host(s)", ev(iocs["onion"])))
    if iocs["commands"]:
        ff.append(finding("GEN-012", str(len(iocs["commands"])) + " embedded command line(s)", ev(iocs["commands"], 3)))
    elif iocs["shell_commands"]:
        ff.append(finding("GEN-012", str(len(iocs["shell_commands"])) + " command line(s) for a shell", ev(iocs["shell_commands"], 3), "info"))
    if len(iocs["anti_analysis"]) >= 2:
        ff.append(finding("GEN-013", "References to " + str(len(iocs["anti_analysis"])) + " analysis/VM artefacts",
                          ev(iocs["anti_analysis"], 8), "medium" if len(iocs["anti_analysis"]) >= 4 else None))
    if iocs["wallets"] or len(iocs["ransom"]) >= 2:
        sev = "high" if len(iocs["ransom"]) >= 2 else None
        ff.append(finding("GEN-014", "Wallets: " + str(len(iocs["wallets"])) + ", ransom keywords: "
                          + str(len(iocs["ransom"])), ev(iocs["wallets"] + iocs["ransom"], 6), sev))
    return ff
