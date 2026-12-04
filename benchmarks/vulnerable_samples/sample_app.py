"""Intentionally vulnerable Python module + safe controls for Aegis Phase 2 benchmarks."""

import ast
import os
import pickle
import sqlite3
import subprocess as sp
from os import system as run_shell

import yaml

# Vulnerable: hardcoded production credential (CWE-798)
INTERNAL_API_KEY = "aegis_bench_secret_9876543210"
# Safe control: loaded from environment
SAFE_API_KEY = os.getenv("STRIPE_API_KEY", "")


def vuln_get_user(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    return cur.execute(f"SELECT id, email FROM users WHERE username = '{username}'").fetchall()


def safe_get_user(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    return cur.execute("SELECT id, email FROM users WHERE username = ?", (username,)).fetchall()


def vuln_ping_host(host: str) -> int:
    return run_shell(f"ping -c 1 {host}")


def vuln_subprocess_shell(cmd: str) -> None:
    sp.run(cmd, shell=True, check=False)


def safe_subprocess_list(folder: str) -> None:
    sp.run(["ls", "-la", folder], shell=False, check=True)


def vuln_eval_calc(expression: str):
    return eval(expression)


def safe_literal_parse(raw: str):
    return ast.literal_eval(raw)


def vuln_load_blob(data: bytes):
    return pickle.loads(data)


def vuln_parse_yaml(raw_yaml: str):
    return yaml.load(raw_yaml, Loader=yaml.FullLoader)


def safe_parse_yaml(raw_yaml: str):
    return yaml.safe_load(raw_yaml)


def vuln_read_report(filename: str) -> str:
    with open(f"/var/reports/{filename}", "r", encoding="utf-8") as fh:
        return fh.read()


def safe_read_static() -> str:
    with open("README.md", "r", encoding="utf-8") as fh:
        return fh.read()
