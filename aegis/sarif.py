import json
from pathlib import Path
from typing import Any, Dict, List, Sequence

from aegis.models import VulnerabilityFinding

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "Aegis Adversarial Vulnerability Repair Agent"
TOOL_VERSION = "0.1.0"


def to_sarif_dict(findings: Sequence[VulnerabilityFinding]) -> Dict[str, Any]:
    """Serializes findings into a deterministic SARIF 2.1.0 document for GitHub Code Scanning."""
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for finding in findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.remediation},
                "defaultConfiguration": {"level": finding.severity.to_sarif_level()},
                "properties": {
                    "tags": ["security", finding.cwe_id],
                    "security-severity": finding.severity.value,
                },
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.severity.to_sarif_level(),
                "message": {
                    "text": f"[{finding.cwe_id}] {finding.description} Remediation: {finding.remediation}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.col,
                                "endLine": finding.end_line,
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": finding.fingerprint,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(findings: Sequence[VulnerabilityFinding], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_doc = to_sarif_dict(findings)
    output_path.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
    return output_path