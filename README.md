<h1 align="center">🦉 OBinScope</h1>

<p align="center"><b>Static Executable Triage Analyzer</b><br/>
ELF · PE · Mach-O structure · entropy · strings/IOC · hardening & packer flags · risk grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBinScope/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — OBinScope parses a binary statically and never executes it. Analyse only files you are authorised to examine. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBinScope is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBinScope triages an executable statically. It parses ELF, PE and Mach-O
(thin / fat universal) headers and sections, measures entropy, extracts strings
and IOCs, detects embedded executables, flags missing hardening and suspicious
imports, and grades the risk — all without running the file.

---

## 💭 Why I built this

First-look triage of a binary is a fixed checklist: what format is it really,
is it packed (entropy + section names), is it missing NX/PIE/RELRO/canaries,
what URLs and APIs hide in the strings. Doing that means `file`, `readelf`,
`strings`, a PE parser and a mental hardening checklist. I wanted one static
analyzer that answers all of it from the bytes, parses all three executable
formats, and prints a risk grade — without executing the sample. That is
OBinScope.

---

## ✨ Features

- **ELF / PE / Mach-O** (thin & fat/universal) header + section parsing
- **Entropy** analysis and packer detection
- **Strings + IOC** mining; embedded-executable detection
- **Hardening** checks (NX / PIE / RELRO / canary and their PE/Mach-O analogues)
- **Suspicious-import** flagging, a verdict (how suspicious) and a grade (that and how well protected);
  what every ordinary program has is listed but does not count
- Bounds-checked parsers that never crash on malformed input
- `--demo` self-test; exports TXT / MD / JSON / CSV / SARIF / HTML; interactive menu + CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBinScope` from the
[v2.0.0 release](https://github.com/owlsecx/OBinScope/releases/tag/v2.0.0):

```bash
chmod +x OBinScope
./OBinScope --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBinScope.git
cd OBinScope
python3 -m obinscope --help        # run in place
pip install .                  # or install the `OBinScope` command
```

---

## 🚀 Usage

```bash
OBinScope                                 # interactive menu
OBinScope --demo
OBinScope --path /usr/bin/ssh --json
OBinScope --path sample.exe --format-out sarif -o scan.sarif
OBinScope --path ./bin -o report.html     # page with every program of a folder
OBinScope --path ./bin --fail-on suspicious
OBinScope --list-rules
OBinScope --version            # print version and exit
```

`--help` lists every option. Exit codes: 0 fine, 1 error or a file that could not be read, 2 `--fail-on`
reached or wrong option, 3 self-test failed. A file that is no program gets no grade.

---

## 🗂️ Project layout

A Python package (`obinscope/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OBinScope.desktop
obinscope/
obinscope/__init__.py
obinscope/__main__.py
obinscope/analysis_engine.py
obinscope/ansi_colour_system.py
obinscope/app.py
obinscope/byte_level_helpers_bounds_checked_never_raise_on_bad_input.py
obinscope/cli.py
obinscope/configuration.py
obinscope/demo_sample_synthesis_minimal_but_structurally_valid_images.py
obinscope/elf_parser.py
obinscope/entry_point.py
obinscope/finding_model_rule_catalog.py
obinscope/format_detection_embedded_executables.py
obinscope/htmlkit.py
obinscope/identity.py
obinscope/interrupt.py
obinscope/mach_o_parser_thin_fat_universal.py
obinscope/menu.py
obinscope/pe_portable_executable_parser.py
obinscope/rendering.py
obinscope/strings_extraction_ioc_mining.py
obinscope/ui_primitives.py
```

---

## 🔍 Transparency

OBinScope is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBinScope/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
