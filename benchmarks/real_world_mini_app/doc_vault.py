"""Invoice document store with one Path Traversal defect and one canonicalized safe reader."""

import os
from pathlib import Path


def vuln_fetch_invoice(base_dir: str, filename: str) -> str:
    full_path = os.path.join(base_dir, filename)
    with open(full_path, "r", encoding="utf-8") as fh:
        return fh.read()


def safe_fetch_invoice(base_dir: str, filename: str) -> str:
    base = Path(base_dir).resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise ValueError("Path traversal blocked")
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
