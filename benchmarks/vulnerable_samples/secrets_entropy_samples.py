"""Aho-Corasick prefix signature and Shannon entropy secret detection benchmarks."""

import os
from typing import Dict

# Vulnerable 1: Aho-Corasick credential prefix inside a non-keyword variable name
SERVICE_CRED = "aegis_sk_9fK3mP8xQ2vL7nR4wZ6tB1cD"


# Vulnerable 2: Inline credential prefix inside a returned dict literal
def build_auth_headers() -> Dict[str, str]:
    return {"Authorization": "vault_tok_7pQ2mR9xL4vN8kW1"}


# Vulnerable 3: High-entropy opaque token with no keyword or known prefix
def get_opaque_credential() -> str:
    opaque_val = "X9kL2mP8qR4vW7nB1cD5fG3hJ6tY0zA"
    return opaque_val


# Safe controls: low-entropy config, URLs/paths, and explicit placeholders
def safe_low_entropy_config() -> str:
    service_identifier = "aegis_production_telemetry_collector_v1"
    return service_identifier


def safe_urls_and_paths() -> Dict[str, str]:
    return {
        "endpoint": "https://api.example.com/v1/telemetry/AbCdEf1234567890",
        "binary_path": "/usr/local/bin/AegisRunner2026Prod",
        "env_ref": os.getenv("SERVICE_CRED", ""),
    }


def safe_placeholders() -> str:
    demo_secret = "aegis_sk_placeholder_example_12345"
    return demo_secret