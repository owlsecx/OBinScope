from __future__ import annotations

import re
from typing import Any, Dict, List

from .finding_model_rule_catalog import finding

def extract_strings(data: bytes, min_len: int = 5, max_count: int = 20000,
                    utf16: bool = True) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    ascii_re = re.compile(rb"[\x20-\x7e\t]{" + str(min_len).encode() + rb",}")
    for m in ascii_re.finditer(data):
        out.append({"offset": m.start(), "enc": "ascii",
                    "text": m.group().decode("ascii", errors="replace")[:1024]})
        if len(out) >= max_count:
            return out
    if utf16:
        u16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}")
        for m in u16_re.finditer(data):
            try:
                txt = m.group().decode("utf-16-le", errors="replace")
            except UnicodeDecodeError:
                continue
            out.append({"offset": m.start(), "enc": "utf16", "text": txt[:1024]})
            if len(out) >= max_count:
                break
    return out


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


_RE_NIXPATH = re.compile(r"(?:^|[\s\"'=])(/(?:tmp|var/tmp|dev/shm|etc|proc|root|home|usr/lib|lib|bin|sbin|"
                         r"Library|Users|System|private)/[A-Za-z0-9_./\-]{1,120})")


_RE_ONION  = re.compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b", re.I)


_RE_B64    = re.compile(r"(?:[A-Za-z0-9+/]{4}){24,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


_RE_BTC    = re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")


_RE_XMR    = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")


_PERSIST_KEYS = [
    "currentversion\\run", "currentversion\\runonce", "currentversion\\runservices",
    "winlogon\\shell", "winlogon\\userinit", "currentversion\\policies\\explorer\\run",
    "image file execution options", "appinit_dlls", "currentcontrolset\\services",
    "currentversion\\explorer\\shell folders", "windows\\load", "\\startupapproved",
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


_CMD_PATTERNS = [
    re.compile(r"powershell(?:\.exe)?\s+[^\n]{0,40}-(?:e|en|enc|encodedcommand|nop|w\s+hidden|exec(?:utionpolicy)?\s+bypass)\b", re.I),
    re.compile(r"\bcmd(?:\.exe)?\s+/[ck]\s+\S", re.I),
    re.compile(r"\b(?:/bin/)?(?:ba)?sh\s+-c\s+\S", re.I),
    re.compile(r"\bwget\s+\S+\s*(?:-O|\|)", re.I),
    re.compile(r"\bcurl\s+[^\n]{0,60}\|\s*(?:ba)?sh", re.I),
    re.compile(r"\bschtasks\s+/create\b", re.I),
    re.compile(r"\bvssadmin\s+delete\s+shadows\b", re.I),
    re.compile(r"\bbcdedit\s+/set\b", re.I),
    re.compile(r"\bwmic\s+shadowcopy\s+delete\b", re.I),
    re.compile(r"\bchmod\s+\+?[0-7]*x?\s+/tmp/", re.I),
    re.compile(r"\bnc\s+-[a-z]*e\s+/bin/", re.I),
    re.compile(r"\bregsvr32\s+/s\s+/n\s+/u\s+/i:", re.I),
    re.compile(r"\bmshta\s+(?:http|vbscript|javascript)", re.I),
    re.compile(r"\bcertutil\s+-(?:urlcache|decode)\b", re.I),
]


_ANTI_ANALYSIS = [
    "vmware", "virtualbox", "vboxservice",
    "vboxtray", "qemu", "sandboxie",
    "sbiedll", "wireshark", "procmon",
    "ollydbg", "x64dbg", "idaq",
    "immunity debugger", "windbg", "cuckoo",
    "joebox", "anubis", "xenservice",
    "prl_tools", "vmtoolsd", "hyper-v",
    "dbghelp.dll", "wine_get_unix_file_name", "hardware\\acpi\\dsdt\\vbox",
]


_RANSOM = [
    "your files have been encrypted", "bitcoin", "decrypt your files",
    "ransom", "tor browser", "recover your files",
    "private key", "readme_to_decrypt", "monero",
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


def mine_iocs(strings: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    buckets: Dict[str, List[str]] = {k: [] for k in (
        "urls", "ips", "domains", "emails", "registry", "persistence_keys", "win_paths",
        "unix_paths", "suspicious_paths", "commands", "onion", "base64", "wallets",
        "anti_analysis", "ransom")}
    seen: Dict[str, set] = {k: set() for k in buckets}
    def add(bucket: str, val: str) -> None:
        val = val.strip().strip("\"'")
        if not val or val in seen[bucket] or len(buckets[bucket]) >= 500:
            return
        seen[bucket].add(val)
        buckets[bucket].append(val)
    for s in strings:
        t = s["text"]
        low = t.lower()
        for m in _RE_URL.finditer(t):
            add("urls", m.group().rstrip(".,;)'\""))
        for m in _RE_IPV4.finditer(t):
            if _is_public_ip(m.group()):
                add("ips", m.group())
        for m in _RE_ONION.finditer(t):
            add("onion", m.group().lower())
        for m in _RE_DOMAIN.finditer(t):
            d = m.group().lower()
            if d not in _DOMAIN_NOISE and not d.endswith(".dll") and len(d) > 4:
                add("domains", d)
        for m in _RE_EMAIL.finditer(t):
            add("emails", m.group())
        for m in _RE_REG.finditer(t):
            add("registry", m.group())
        for m in _RE_REG_SOFT.finditer(t):
            add("registry", m.group())
        for key in _PERSIST_KEYS:
            if key in low:
                add("persistence_keys", t[:200])
                break
        for m in _RE_WINPATH.finditer(t):
            add("win_paths", m.group())
        for m in _RE_NIXPATH.finditer(t):
            add("unix_paths", m.group(1))
        for hint_ in _SUSP_PATH_HINTS:
            if hint_ in low:
                add("suspicious_paths", t[:200])
                break
        for rx in _CMD_PATTERNS:
            if rx.search(t):
                add("commands", t[:240])
                break
        if len(t) >= 96:
            for m in _RE_B64.finditer(t):
                if len(set(m.group())) > 20:
                    add("base64", m.group()[:80] + ("…" if len(m.group()) > 80 else ""))
        for m in _RE_BTC.finditer(t):
            if any(ch.isdigit() for ch in m.group()) and any(ch.isupper() for ch in m.group()) \
                    or m.group().startswith("bc1"):
                add("wallets", m.group())
        for m in _RE_XMR.finditer(t):
            add("wallets", m.group())
        for kw in _ANTI_ANALYSIS:
            if kw in low:
                add("anti_analysis", kw)
        for kw in _RANSOM:
            if kw in low:
                add("ransom", kw)
    return buckets


def ioc_findings(iocs: Dict[str, List[str]]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    def ev(lst: List[str], n: int = 5) -> str:
        return "; ".join(lst[:n]) + (" …(+" + str(len(lst) - n) + ")" if len(lst) > n else "")
    if iocs["urls"]:
        ff.append(finding("GEN-005", str(len(iocs["urls"])) + " URL(s) extracted", ev(iocs["urls"])))
    if iocs["ips"]:
        sev = "high" if len(iocs["ips"]) >= 5 else None
        ff.append(finding("GEN-006", str(len(iocs["ips"])) + " public IPv4 address(es)", ev(iocs["ips"]), sev))
    if iocs["persistence_keys"]:
        ff.append(finding("GEN-007", str(len(iocs["persistence_keys"])) + " autorun key reference(s)",
                          ev(iocs["persistence_keys"], 3)))
    if iocs["suspicious_paths"]:
        ff.append(finding("GEN-008", str(len(iocs["suspicious_paths"])) + " suspicious path reference(s)",
                          ev(iocs["suspicious_paths"], 4)))
    if len(iocs["base64"]) >= 2:
        ff.append(finding("GEN-010", str(len(iocs["base64"])) + " long Base64-like blob(s)", ev(iocs["base64"], 2)))
    if iocs["onion"]:
        ff.append(finding("GEN-011", str(len(iocs["onion"])) + " onion host(s)", ev(iocs["onion"])))
    if iocs["commands"]:
        ff.append(finding("GEN-012", str(len(iocs["commands"])) + " embedded command line(s)", ev(iocs["commands"], 3)))
    if len(iocs["anti_analysis"]) >= 2:
        ff.append(finding("GEN-013", "References to " + str(len(iocs["anti_analysis"])) + " analysis/VM artefacts",
                          ev(iocs["anti_analysis"], 8)))
    if iocs["wallets"] or len(iocs["ransom"]) >= 2:
        sev = "high" if iocs["wallets"] and len(iocs["ransom"]) >= 2 else None
        ff.append(finding("GEN-014", "Wallets: " + str(len(iocs["wallets"])) + ", ransom keywords: "
                          + str(len(iocs["ransom"])), ev(iocs["wallets"] + iocs["ransom"], 6), sev))
    return ff
