from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .ansi_colour_system import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]


_SEV_RANK: Dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


_SEV_WEIGHT: Dict[str, int] = {"info": 0, "low": 2, "medium": 10, "high": 22, "critical": 40}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}


def sev_label(sev: str) -> str:
    return color(("[" + sev.upper() + "]").ljust(10), _SEV_COLOR.get(sev, C.WHITE))


RULES: Dict[str, Tuple[str, str, str, str, str, str]] = {
    "ELF-001": ("elf", "low", "Executable is not position independent (no PIE)", "", "CAPEC-0", "Rebuild with -fPIE -pie to benefit from full ASLR."),
    "ELF-002": ("elf", "high", "Executable stack (PT_GNU_STACK RWX or missing)", "", "CAPEC-100", "Link with -z noexecstack; executable stacks make exploitation trivial."),
    "ELF-003": ("elf", "low", "RELRO missing or only partial", "", "CAPEC-0", "Link with -Wl,-z,relro,-z,now for full RELRO."),
    "ELF-004": ("elf", "low", "No stack canary (__stack_chk_fail not referenced)", "", "CAPEC-100", "Compile with -fstack-protector-strong."),
    "ELF-005": ("elf", "info", "FORTIFY_SOURCE not detected", "", "", "Compile with -D_FORTIFY_SOURCE=2 (or 3) and optimisation enabled."),
    "ELF-006": ("elf", "medium", "RPATH/RUNPATH set (library hijacking risk)", "T1574.006", "CAPEC-38", "Remove RPATH/RUNPATH or make sure the directories are root-owned and not relative."),
    "ELF-007": ("elf", "info", "Binary is stripped (no .symtab)", "T1027", "CAPEC-0", "Stripping is normal for releases but hampers triage; obtain debug symbols if available."),
    "ELF-008": ("elf", "low", "Command-execution imports (system/execve/popen)", "T1059.004", "CAPEC-88", "Review how command strings are built; untrusted input reaching system() is injectable."),
    "ELF-009": ("elf", "medium", "ptrace imported (anti-debugging / process tampering)", "T1622", "CAPEC-554", "ptrace(PTRACE_TRACEME) is a common anti-debug trick; ptrace on others enables injection."),
    "ELF-010": ("elf", "info", "Dynamic loading imports (dlopen/dlsym)", "T1129", "CAPEC-0", "Runtime-loaded modules can hide functionality; review loaded library names."),
    "ELF-011": ("elf", "high", "Segment is both writable and executable (W+X)", "T1055", "CAPEC-640", "W+X segments allow self-modifying code; normal toolchains avoid them."),
    "ELF-012": ("elf", "info", "Statically linked executable", "", "", "Static binaries embed libc; import-based heuristics are limited."),
    "ELF-013": ("elf", "info", "Network socket imports", "T1071", "CAPEC-0", "Confirm network capability is expected for this binary."),
    "ELF-014": ("elf", "high", "Unusual program interpreter (PT_INTERP)", "T1574.006", "CAPEC-38", "A non-standard dynamic loader path is a rootkit/hijack indicator."),
    "ELF-015": ("elf", "high", "UPX or packer signature in ELF", "T1027.002", "CAPEC-267", "Unpack (upx -d on a copy) and re-analyze."),
    "ELF-016": ("elf", "low", "Privilege / preload manipulation references", "T1548.001", "CAPEC-233", "setuid/setgid calls and LD_PRELOAD references deserve review for privilege abuse."),
    "ELF-017": ("elf", "medium", "No section header table (anti-analysis)", "T1027", "CAPEC-0", "Removing section headers breaks many tools; analyze via program headers."),
    "ELF-018": ("elf", "high", "Packed / high-entropy ELF section or segment", "T1027.002", "CAPEC-267", "Unpack in a lab before trusting import/strings results."),
    "GEN-001": ("any", "info", "File is not a recognised executable format", "", "", "Confirm the file type; OBinScope only parses PE, ELF and Mach-O headers."),
    "GEN-002": ("any", "medium", "Truncated or malformed executable headers", "T1027", "CAPEC-153", "Malformed headers often defeat analysis tools."),
    "GEN-003": ("any", "medium", "Very high overall file entropy (packed/encrypted content)", "T1027.002", "CAPEC-267", "Unpack in an isolated lab."),
    "GEN-004": ("any", "high", "Embedded executable payload found inside the file", "T1027.009", "CAPEC-165", "Carve the embedded image at the reported offset and triage it separately."),
    "GEN-005": ("any", "info", "Hard-coded URLs present in strings", "T1071.001", "CAPEC-118", "Check URLs against threat-intel; block unknown endpoints at the egress proxy."),
    "GEN-006": ("any", "low", "Hard-coded public IPv4 addresses present", "T1071", "CAPEC-118", "Look up the IPs in threat-intel feeds; hard-coded C2 IPs warrant blocking."),
    "GEN-007": ("any", "medium", "Autorun / persistence registry keys referenced", "T1547.001", "CAPEC-270", "Audit the referenced Run/RunOnce/Winlogon keys on hosts where this binary ran."),
    "GEN-008": ("any", "info", "Suspicious filesystem paths referenced", "T1036.005", "CAPEC-177", "Review references to temp/startup/system paths; legitimate software rarely writes there."),
    "GEN-009": ("any", "low", "File exceeds the configured size limit — analysis truncated", "", "", "Raise max_file_mb in Settings if a full scan is required."),
    "GEN-010": ("any", "low", "Large Base64-looking blobs embedded", "T1027", "CAPEC-267", "Decode the blobs offline; they frequently hide configs or second stages."),
    "GEN-011": ("any", "medium", "Tor .onion addresses referenced", "T1090.003", "CAPEC-118", "Tor hidden-service references are a strong C2/ransom indicator; escalate to IR."),
    "GEN-012": ("any", "high", "Shell / script execution command lines embedded", "T1059", "CAPEC-88", "Inspect embedded command lines (powershell -enc, cmd /c, sh -c); they indicate staged execution."),
    "GEN-013": ("any", "low", "Anti-analysis / sandbox / VM detection strings", "T1497.001", "CAPEC-554", "Detonate only in hardened sandboxes; the sample checks for analysis environments."),
    "GEN-014": ("any", "low", "Cryptocurrency wallet or ransom-note indicators", "T1486", "CAPEC-0", "Wallet addresses and ransom wording suggest ransomware or a miner; correlate with IR data."),
    "MACHO-001": ("macho", "low", "Mach-O executable without MH_PIE", "", "CAPEC-0", "Rebuild with -pie (default in modern Xcode)."),
    "MACHO-002": ("macho", "low", "No LC_CODE_SIGNATURE (unsigned Mach-O)", "T1553.001", "CAPEC-0", "Unsigned code cannot pass Gatekeeper; obtain a notarized vendor build."),
    "MACHO-003": ("macho", "high", "Segment with writable + executable protection", "T1055", "CAPEC-640", "W+X segments enable self-modifying code; investigate."),
    "MACHO-004": ("macho", "medium", "Dylib loaded from relative / user-writable path", "T1574.004", "CAPEC-38", "Use absolute system paths or @rpath with hardened runtime + library validation."),
    "MACHO-005": ("macho", "info", "Weakly linked dylibs (dylib hijacking surface)", "T1574.004", "CAPEC-38", "Weak dylibs that are missing can be planted; enable library validation."),
    "MACHO-006": ("macho", "high", "MH_ALLOW_STACK_EXECUTION flag set", "", "CAPEC-100", "Remove the flag; stacks must not be executable."),
    "MACHO-007": ("macho", "medium", "Encrypted segment (LC_ENCRYPTION_INFO cryptid≠0)", "T1027", "CAPEC-267", "FairPlay or custom encryption hides code from static analysis."),
    "MACHO-008": ("macho", "low", "Suspicious imported symbols (ptrace/system/exec)", "T1059.004", "CAPEC-88", "Review command execution and anti-debug symbol usage."),
    "MACHO-009": ("macho", "info", "Universal (FAT) binary with multiple architectures", "", "", "Each slice is analyzed independently."),
    "MACHO-010": ("macho", "low", "Heap execution not disabled (MH_NO_HEAP_EXECUTION absent)", "", "", "Informational hardening flag; Apple Silicon enforces W^X regardless."),
    "MACHO-011": ("macho", "medium", "Rpath points to relative or temporary directory", "T1574.004", "CAPEC-38", "LC_RPATH entries must be absolute, root-owned directories."),
    "PE-001": ("pe", "high", "Packed / encrypted section (entropy above threshold)", "T1027.002", "CAPEC-267", "Unpack the sample in a lab and re-analyze; high-entropy code hides the real payload."),
    "PE-002": ("pe", "high", "Section is both writable and executable (W+X)", "T1055", "CAPEC-640", "W+X sections enable self-modifying code; legitimate compilers do not emit them."),
    "PE-003": ("pe", "high", "Known packer / protector section names", "T1027.002", "CAPEC-267", "Identify the packer (UPX, Themida, VMProtect…) and unpack before analysis."),
    "PE-004": ("pe", "critical", "Process-injection API combination imported", "T1055", "CAPEC-640", "VirtualAllocEx + WriteProcessMemory + CreateRemoteThread is classic injection; treat as malicious until explained."),
    "PE-005": ("pe", "info", "Dynamic API resolution (LoadLibrary + GetProcAddress)", "T1106", "CAPEC-0", "Dynamic resolution hides the true import set; review strings for resolved API names."),
    "PE-006": ("pe", "low", "Anti-debugging APIs imported", "T1622", "CAPEC-554", "The runtime library of Visual C++ asks once; more calls than IsDebuggerPresent point to evasion."),
    "PE-007": ("pe", "info", "Cryptographic APIs imported", "T1486", "CAPEC-0", "Crypto API use is common but combined with file enumeration may indicate ransomware."),
    "PE-008": ("pe", "medium", "Keylogging / input-hooking APIs imported", "T1056.001", "CAPEC-568", "Keyboard hooks/polling APIs are rare in normal software; confirm the vendor and purpose."),
    "PE-009": ("pe", "info", "Network / download APIs imported", "T1105", "CAPEC-0", "Verify network capability is expected for this program."),
    "PE-010": ("pe", "medium", "Very small import table (typical of packed binaries)", "T1027.002", "CAPEC-267", "A tiny import table hides what the program really calls."),
    "PE-011": ("pe", "medium", "No import table at all", "T1027", "CAPEC-267", "Binaries without imports resolve everything manually — a common shellcode/packer trait."),
    "PE-012": ("pe", "medium", "Overlay data appended after the last section", "T1027.009", "CAPEC-165", "Inspect the overlay; installers use it legitimately, droppers hide payloads there."),
    "PE-013": ("pe", "low", "No Authenticode signature present", "T1553.002", "CAPEC-0", "Prefer vendor-signed binaries; verify provenance of unsigned executables."),
    "PE-015": ("pe", "info", "Compile timestamp is zero, in the future or implausibly old", "T1070.006", "CAPEC-0", "Timestomping hides build provenance; do not rely on the header timestamp."),
    "PE-016": ("pe", "high", "Entry point outside the normal code section", "T1027.002", "CAPEC-267", "An EP in the last/writable section is a hallmark of packers and file infectors."),
    "PE-017": ("pe", "low", "ASLR (DYNAMICBASE) not enabled", "", "CAPEC-0", "Rebuild with /DYNAMICBASE to enable address-space layout randomization."),
    "PE-018": ("pe", "low", "DEP (NX_COMPAT) not enabled", "", "CAPEC-0", "Rebuild with /NXCOMPAT so data pages are non-executable."),
    "PE-019": ("pe", "info", "Control Flow Guard not enabled", "", "", "Rebuild with /guard:cf for CFG protection."),
    "PE-020": ("pe", "low", "PE checksum mismatch", "T1027", "CAPEC-0", "A wrong non-zero checksum suggests post-build patching of the file."),
    "PE-021": ("pe", "info", "Rich header absent (non-MSVC linker or stripped)", "", "", "Informational: the Rich header identifies MSVC toolchains; absence is normal for MinGW, Go and Delphi."),
    "PE-022": ("pe", "low", "TLS callbacks present (code runs before entry point)", "T1055.005", "CAPEC-0", "TLS callbacks are abused for anti-debugging; inspect each callback address."),
    "PE-023": ("pe", "high", "Executable embedded inside a resource", "T1027.009", "CAPEC-165", "Extract the resource and analyze the dropped image separately."),
    "PE-024": ("pe", "medium", "Section with zero raw size but large virtual size (unpack stub)", "T1027.002", "CAPEC-267", "Empty-on-disk sections are filled at runtime by unpacking code."),
    "PE-025": ("pe", "info", ".NET / CLR managed assembly", "", "", "Use a .NET decompiler for deeper review of managed code."),
    "PE-026": ("pe", "low", "Token / privilege manipulation APIs imported", "T1134", "CAPEC-122", "AdjustTokenPrivileges/OpenProcessToken enable privilege escalation; verify intent."),
    "PE-027": ("pe", "low", "Service / registry persistence APIs imported", "T1543.003", "CAPEC-0", "Service creation and Run-key writes are persistence primitives; verify the installer context."),
    "PE-028": ("pe", "info", "Unusual or non-standard section names", "T1027", "CAPEC-0", "Odd section names can indicate custom packers or obfuscators."),
    "PE-029": ("pe", "medium", "Resource section has very high entropy", "T1027.002", "CAPEC-267", "Encrypted resources often contain a second-stage payload."),
    "PE-030": ("pe", "info", "Authenticode certificate table present", "", "", "A signature blob exists; validate the chain with signtool/osslsigncode (OBinScope does not verify it)."),
}


# they tell how well a program is protected, not what it is up to
HARDENING = {"ELF-001", "ELF-002", "ELF-003", "ELF-004", "ELF-005", "MACHO-001", "MACHO-002", "MACHO-006", "MACHO-010", "PE-013", "PE-017", "PE-018", "PE-019"}

def rule_meta(rid: str) -> Dict[str, str]:
    fmt, sev, title, mitre, capec, rem = RULES.get(
        rid, ("any", "info", rid, "", "", ""))
    return {"format": fmt, "severity": sev, "title": title,
            "mitre": mitre, "capec": capec, "remediation": rem}


def finding(rid: str, detail: str = "", evidence: str = "",
            severity: Optional[str] = None, where: str = "") -> Dict[str, str]:
    m = rule_meta(rid)
    return {
        "id": rid,
        "severity": severity or m["severity"],
        "title": m["title"],
        "detail": detail,
        "evidence": evidence[:400],
        "where": where,
        "mitre": m["mitre"],
        "capec": m["capec"],
        "remediation": m["remediation"],
    }


def filter_findings(ff: List[Dict[str, str]], min_sev: str) -> List[Dict[str, str]]:
    floor = _SEV_RANK.get(min_sev, 0)
    return [f for f in ff if _SEV_RANK.get(f["severity"], 0) >= floor]


def sort_findings(ff: List[Dict[str, str]]) -> List[Dict[str, str]]:
    return sorted(ff, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["id"]))
