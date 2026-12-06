import csv
import hashlib
import io
import json
from collections.abc import Iterable, Sequence

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_SARIF_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "7.8",
    "medium": "5.3",
    "low": "3.1",
    "info": "0.0",
}


def _safe_cell(value):
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        value = str(value)
    if isinstance(value, (int, float)):
        return value
    text = str(value)
    # Spreadsheet formula injection: neutralize cells whose first meaningful
    # character is interpreted as a formula by common spreadsheet software.
    probe = text.lstrip(" \t\r\n")
    if probe.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def render_csv(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow([_safe_cell(value) for value in headers])
    for row in rows:
        writer.writerow([_safe_cell(value) for value in row])
    return buffer.getvalue()


def render_sarif(
    assessments: Iterable[object],
    *,
    tool_version: str = "0.7.0-pre",
    max_results: int = 5000,
) -> str:
    """Serialize retained posture assessments as OASIS SARIF 2.1.0 JSON."""
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    for assessment in assessments:
        target = str(getattr(assessment, "target", "unknown"))
        assessment_id = str(getattr(assessment, "id", ""))
        created_at = getattr(assessment, "created_at", None)
        observed_at = created_at.isoformat() if hasattr(created_at, "isoformat") else ""
        findings = getattr(assessment, "findings", None) or []

        for finding in findings:
            if len(results) >= max_results:
                break
            code = str(finding.get("code") or "SENTINEL_FINDING")
            severity = str(finding.get("severity") or "info").lower()
            if severity not in _SARIF_LEVEL:
                severity = "info"
            title = str(finding.get("title") or code)
            description = str(finding.get("description") or title)
            recommendation = str(finding.get("recommendation") or "")
            category = str(finding.get("category") or "security")

            if code not in rules_by_id:
                rules_by_id[code] = {
                    "id": code,
                    "name": code,
                    "shortDescription": {"text": title},
                    "fullDescription": {"text": description},
                    "help": {
                        "text": recommendation or description,
                    },
                    "defaultConfiguration": {"level": _SARIF_LEVEL[severity]},
                    "properties": {
                        "tags": ["security", category],
                        "security-severity": _SARIF_SECURITY_SEVERITY[severity],
                    },
                }

            fingerprint_source = f"{target}:{category}:{code}".encode("utf-8", errors="replace")
            fingerprint = hashlib.sha256(fingerprint_source).hexdigest()[:32]
            results.append(
                {
                    "ruleId": code,
                    "level": _SARIF_LEVEL[severity],
                    "message": {
                        "text": f"[{target}] {title}: {description}"
                        + (f" Recommendation: {recommendation}" if recommendation else "")
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": f"https://{target}/",
                                }
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": fingerprint,
                    },
                    "properties": {
                        "assessment_id": assessment_id,
                        "target": target,
                        "severity": severity,
                        "category": category,
                        "confidence": finding.get("confidence", 1.0),
                        "observed_at": observed_at,
                    },
                }
            )
        if len(results) >= max_results:
            break

    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SENTINEL Defensive Security Platform",
                        "semanticVersion": tool_version,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)
