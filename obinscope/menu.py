from __future__ import annotations

import sys
import time

from . import app as ui
from .identity import __website__
from .ansi_colour_system import C, clear, color, pause, terminal_width
from .demo_sample_synthesis_minimal_but_structurally_valid_images import module_about, module_analyze, module_demo, module_entropy, module_rules, module_settings, module_strings, module_verdict
from .ui_primitives import banner, err, warn

_MENU_ITEMS = [
    ("1", C.GREEN,   "Analyze File/Dir",  "full static triage of a file or folder"),
    ("2", C.GREEN,   "Quick Verdict",     "grade + top indicators only"),
    ("3", C.CYAN,    "Strings & IOCs",    "extract strings, mine URLs/IPs/keys"),
    ("4", C.CYAN,    "Entropy & Packing", "per-section entropy, packer detection"),
    ("5", C.MAGENTA, "Detection Rules",   "list the rule catalog with ATT&CK tags"),
    ("6", C.MAGENTA, "Self-Test (demo)",  "synthesize & analyze sample binaries"),
    ("S", C.YELLOW,  "Settings",          "size limit, entropy threshold, severity"),
    ("A", C.YELLOW,  "About",             "version, concept & ethics"),
    ("X", C.RED,     "Exit",              ""),
]


_DISPATCH = {
    "1": module_analyze, "2": module_verdict, "3": module_strings, "4": module_entropy,
    "5": module_rules, "6": module_demo, "S": module_settings, "A": module_about,
}


def main_menu() -> None:
    while True:
        clear()
        banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color("─ " + desc, C.DIM) if desc else ""
            print("  " + color("[" + key + "]", clr).ljust(14 if ui._NO_COLOR else 23) +
                  color(label.ljust(20), C.WHITE) + " " + desc_s)
        print()
        print(color("─" * min(terminal_width(), 76), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color("\n  [✔] Goodbye! — " + __website__ + "\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                raise
            pause()
        else:
            err("Unknown option '" + choice + "'.")
            time.sleep(1)
