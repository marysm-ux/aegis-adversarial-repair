"""Multi-hop taint propagation and sanitizer benchmarks for Aegis Stage 1."""

import os
import shlex
import sqlite3
from pathlib import Path


def vuln_multihop_sqli(conn: sqlite3.Connection, raw_username: str):
    cleaned = raw_username.strip().lower()
    query = "SELECT id FROM users WHERE username = '" + cleaned + "'"
    return conn.cursor().execute(query).fetchall()


def safe_int_cast_sqli(conn: sqlite3.Connection, raw_user_id: str):
    user_id = int(raw_user_id)
    query = f"SELECT id FROM users WHERE id = {user_id}"
    return conn.cursor().execute(query).fetchall()


def vuln_branch_cmdi(host: str, use_ipv6: bool) -> int:
    if use_ipv6:
        cmd = f"ping6 -c 1 {host}"
    else:
        cmd = "ping -c 1 127.0.0.1"
    return os.system(cmd)


def safe_shlex_cmdi(host: str) -> int:
    quoted = shlex.quote(host)
    cmd = f"ping -c 1 {quoted}"
    return os.system(cmd)


def vuln_path_join_traversal(filename: str) -> str:
    full_path = os.path.join("/var/reports", filename)
    with open(full_path, "r", encoding="utf-8") as fh:
        return fh.read()


def safe_guarded_path_read(filename: str) -> str:
    base = Path("/var/reports").resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise ValueError("Path traversal blocked")
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()


def safe_basename_path_read(filename: str) -> str:
    safe_name = os.path.basename(filename)
    full_path = os.path.join("/var/reports", safe_name)
    with open(full_path, "r", encoding="utf-8") as fh:
        return fh.read()