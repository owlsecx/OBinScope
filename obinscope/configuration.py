from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui_primitives import err

_APP_DIR     = Path.home() / "OBinScope"


_CONFIG_FILE = _APP_DIR / "config.json"


_DEFAULT_CONFIG: Dict[str, Any] = {
    "max_file_mb":       200,
    "min_string_len":    5,
    "max_strings":       20000,
    "utf16_strings":     True,
    "entropy_threshold": 7.2,
    "recursive":         True,
    "follow_symlinks":   False,
    "show_strings":      25,
    "min_severity":      "info",
    "save_dir":          str(_APP_DIR),
    "clipboard":         True,
}


def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False


CONFIG: Dict[str, Any] = load_config()
