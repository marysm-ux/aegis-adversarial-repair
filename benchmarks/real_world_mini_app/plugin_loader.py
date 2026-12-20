"""YAML plugin loader with one unsafe loader defect and one safe_load control."""

from typing import Any
import yaml


def vuln_parse_yaml_plugin(raw_yaml: str) -> Any:
    return yaml.load(raw_yaml, Loader=yaml.UnsafeLoader)


def safe_parse_yaml_plugin(raw_yaml: str) -> Any:
    return yaml.safe_load(raw_yaml)
