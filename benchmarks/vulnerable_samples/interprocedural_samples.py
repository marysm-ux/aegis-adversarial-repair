"""Interprocedural taint summary benchmarks: helper sources, helper sanitizers, and wrapper sinks."""

import os
import shlex
import sqlite3
from pathlib import Path


# 1. Helper Source -> zero-arg function returning untrusted env input
def fetch_external_username() -> str:
    return os.getenv("AEGIS_USER", "")


def vuln_caller_from_helper_source(conn: sqlite3.Connection):
    user = fetch_external_username()
    query = f"SELECT id FROM users WHERE username = '{user}'"
    return conn.cursor().execute(query).fetchall()


# 2. Helper Sanitizer (CWE-78) -> suppresses OS command injection, NOT SQLi
def quote_shell_arg(raw_host: str) -> str:
    return shlex.quote(raw_host.strip())


def safe_ping_via_helper_sanitizer(host: str) -> int:
    clean_host = quote_shell_arg(host)
    return os.system(f"ping -c 1 {clean_host}")


# 3. Helper Path Guard (CWE-22) -> suppresses path traversal across function boundary
def resolve_safe_report(filename: str) -> Path:
    base = Path("/var/reports").resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise ValueError("Blocked traversal")
    return target


def safe_read_via_helper_guard(filename: str) -> str:
    safe_path = resolve_safe_report(filename)
    with open(safe_path, "r", encoding="utf-8") as fh:
        return fh.read()


# 4. Constant-returning helper drops taint cleanly
def ignore_input_return_static(untrusted: str) -> str:
    return "README.md"


def safe_open_from_constant_helper(user_input: str) -> str:
    path = ignore_input_return_static(user_input)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


# 5. Cross-function wrapper sink
def exec_raw_sql(conn: sqlite3.Connection, sql_text: str):
    return conn.cursor().execute(sql_text).fetchall()


def vuln_wrapper_sink_caller(conn: sqlite3.Connection, username: str):
    q = f"SELECT * FROM users WHERE username = '{username}'"
    return exec_raw_sql(conn, q)


def safe_wrapper_sink_caller(conn: sqlite3.Connection):
    return exec_raw_sql(conn, "SELECT 1")