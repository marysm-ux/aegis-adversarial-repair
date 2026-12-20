"""Database access layer with one SQLi defect, one safe control, and one inline suppression."""

import sqlite3


def vuln_lookup_account(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    return cur.execute(
        f"SELECT id, username FROM users WHERE username = '{username}'"
    ).fetchall()


def safe_lookup_account(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    return cur.execute(
        "SELECT id, username FROM users WHERE username = ?", (username,)
    ).fetchall()


def intentional_admin_query(conn: sqlite3.Connection, role_filter: str):
    sql = f"SELECT id, username FROM users WHERE role = '{role_filter}'"
    return conn.cursor().execute(sql).fetchall()  # aegis: ignore[CWE-89]
