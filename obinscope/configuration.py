from __future__ import annotations

from .finding_model_rule_catalog import SEVERITIES
import json
from pathlib import Path
from typing import Any, Dict, List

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


CONFIG_PROBLEMS: List[str] = []

def usable(key: str, value: Any) -> bool:
    old = _DEFAULT_CONFIG[key]
    if isinstance(old, bool) or isinstance(value, bool):
        return type(value) is type(old)
    if key == "entropy_threshold":
        return isinstance(value, (int, float)) and 0 < value <= 8
    if isinstance(old, int):
        return isinstance(value, int) and value > 0
    if key == "min_severity":
        return value in SEVERITIES
    return isinstance(value, str) and bool(value)

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            data = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("an object with settings is expected")
            for k, v in data.items():
                if k not in cfg:
                    CONFIG_PROBLEMS.append(f"unknown setting: {k}")
                elif not usable(k, v):
                    CONFIG_PROBLEMS.append(f"{k}: {v!r} cannot be used, {cfg[k]!r} is")
                else:
                    cfg[k] = v
    except (OSError, ValueError) as e:
        CONFIG_PROBLEMS.append(f"{_CONFIG_FILE} not read, defaults are used: {e}")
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
