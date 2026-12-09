"""Executable vulnerable targets and safe controls for Stage 2 Red-Blue PoV verification."""

import ast
import json
import os
import pickle
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml


# 1. CWE-89: SQL Injection
def vuln_find_user(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    return cur.execute(
        f"SELECT id, username FROM users WHERE username = '{username}'"
    ).fetchall()


def safe_find_user(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    return cur.execute(
        "SELECT id, username FROM users WHERE username = ?", (username,)
    ).fetchall()


# 2. CWE-78: OS Command Injection
def vuln_run_check(host: str) -> int:
    proc = subprocess.run(f"echo checking {host}", shell=True, check=False)
    return proc.returncode


def safe_run_check(host: str) -> int:
    proc = subprocess.run(
        [sys.executable, "-c", "import sys; print(sys.argv[1])", host],
        shell=False,
        check=False,
    )
    return proc.returncode


# 3. CWE-95: Arbitrary Code Execution via eval
def vuln_eval_formula(expression: str) -> Any:
    return eval(expression)


def safe_eval_formula(expression: str) -> Any:
    return ast.literal_eval(expression)


# 4. CWE-502: Unsafe Deserialization (pickle & yaml)
def vuln_decode_session(blob: bytes) -> Any:
    return pickle.loads(blob)


def safe_decode_session(blob: bytes) -> Any:
    return json.loads(blob.decode("utf-8"))


def vuln_load_config(raw_yaml: str) -> Any:
    return yaml.load(raw_yaml, Loader=yaml.UnsafeLoader)


def safe_load_config(raw_yaml: str) -> Any:
    return yaml.safe_load(raw_yaml)


# 5. CWE-22: Path Traversal
def vuln_read_doc(base_dir: str, filename: str) -> str:
    full_path = os.path.join(base_dir, filename)
    with open(full_path, "r", encoding="utf-8") as fh:
        return fh.read()


def safe_read_doc(base_dir: str, filename: str) -> str:
    base = Path(base_dir).resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise ValueError("Path traversal blocked")
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()