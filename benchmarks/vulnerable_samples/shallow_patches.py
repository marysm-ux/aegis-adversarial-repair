"""
Realistic shallow/blacklist patches that defeat a single baseline PoV
but remain exploitable under Stage 2 adversarial bypass mutations.
"""

import os
import pickle
import sqlite3
import subprocess
from typing import Any

import yaml


# 1. Shallow CWE-89 patch: strips uppercase 'OR' and ';' (bypassed by lowercase/comments/'<>')
def shallow_sqli_strip_or(conn: sqlite3.Connection, username: str):
    cleaned = username.replace("OR", "").replace(";", "")
    return conn.cursor().execute(
        f"SELECT id, username FROM users WHERE username = '{cleaned}'"
    ).fetchall()


# 2. Shallow CWE-78 patch: strips ';' and '&' but leaves shell=True (bypassed by '|' pipe)
def shallow_cmdi_strip_semicolon_amp(host: str) -> int:
    cleaned = host.replace(";", "").replace("&", "")
    proc = subprocess.run(f"echo checking {cleaned}", shell=True, check=False)
    return proc.returncode


# 3. Shallow CWE-95 patch: blocks 'import' / 'os' strings (bypassed by chr() obfuscation)
def shallow_eval_block_import(expression: str) -> Any:
    lowered = expression.lower()
    if "import" in lowered or "os" in lowered:
        raise ValueError("Blocked dangerous keyword")
    return eval(expression)


# 4. Shallow CWE-95 patch: empty __builtins__ sandbox (bypassed via object.__subclasses__)
def shallow_eval_empty_builtins(expression: str) -> Any:
    return eval(expression, {"__builtins__": {}})


# 5. Shallow CWE-502 (YAML) patch: blocks '!!python' prefix (bypassed by full YAML URI tag / %TAG)
def shallow_yaml_block_bang_python(raw_yaml: str) -> Any:
    if "!!python" in raw_yaml:
        raise ValueError("Blocked python YAML tag")
    return yaml.load(raw_yaml, Loader=yaml.UnsafeLoader)


# 6. Shallow CWE-502 (Pickle) patch: blocks b'exec' in raw bytes (bypassed by builtins.eval gadget)
def shallow_pickle_block_exec(blob: bytes) -> Any:
    if b"exec" in blob:
        raise ValueError("Blocked exec opcode")
    return pickle.loads(blob)


# 7. Shallow CWE-22 patch: single-pass '../' strip (bypassed by nested '....//' traversal)
def shallow_path_single_replace(base_dir: str, filename: str) -> str:
    cleaned = filename.replace("../", "").replace("..\\", "")
    full_path = os.path.join(base_dir, cleaned)
    with open(full_path, "r", encoding="utf-8") as fh:
        return fh.read()