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


def render_markdown_report(
    assessment: object,
    *,
    controls: Sequence[dict] = (),
    remediations: Sequence[object] = (),
    tool_version: str = "0.7.0-pre",
) -> str:
    """Render a shareable executive Markdown security briefing for one assessment."""
    target = str(getattr(assessment, "target", "unknown"))
    assessment_id = str(getattr(assessment, "id", ""))
    score = getattr(assessment, "score", 0)
    risk_level = str(getattr(assessment, "risk_level", "unknown")).upper()
    status = str(getattr(assessment, "status", "unknown"))
    created_at = getattr(assessment, "created_at", None)
    observed_at = (
        created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at or "")
    )
    findings = getattr(assessment, "findings", None) or []
    evidence = getattr(assessment, "evidence", None) or {}
    tls = evidence.get("tls") or {}
    web = evidence.get("web") or {}
    dns = evidence.get("dns") or {}
    explanation = evidence.get("risk_explanation") or {}
    observed_headers = web.get("observed_headers") or {}

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        sev = str(item.get("severity", "info")).lower()
        severity_counts[sev if sev in severity_counts else "info"] += 1

    lines = [
        f"# SENTINEL Security Posture Report — `{target}`",
        "",
        f"- **Assessment ID:** `{assessment_id}`",
        f"- **Observed at (UTC):** `{observed_at}`",
        f"- **Status:** `{status}`",
        f"- **Risk Score:** **{score} / 100** (`{risk_level}`)",
        f"- **Scoring Model:** `{explanation.get('model', 'sentinel-exponential-v2')}`",
        f"- **Generator:** SENTINEL Defensive Security Platform `v{tool_version}`",
        "",
        "## Executive Summary",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {severity_counts['critical']} | {severity_counts['high']} | {severity_counts['medium']} | {severity_counts['low']} | {severity_counts['info']} | {len(findings)} |",
        "",
        "## Transport & TLS Evidence",
        "",
        f"- **HTTP Status:** `{web.get('http_version', '—')} {web.get('status_code', '—')}`",
        f"- **Connected Public IP:** `{web.get('connected_address', '—')}`",
        f"- **TLS Protocol:** `{tls.get('protocol', '—')}`",
        f"- **Cipher Suite:** `{tls.get('cipher', '—')}`"
        + (f" ({tls['cipher_bits']}-bit)" if tls.get("cipher_bits") else ""),
        f"- **Certificate Subject CN:** `{tls.get('subject_cn') or '—'}`",
        f"- **Certificate Issuer:** `{tls.get('issuer_cn') or '—'}`",
        f"- **Certificate Expiry:** `{tls.get('certificate_expires_at') or '—'}` "
        f"({tls.get('certificate_days_remaining', '—')} days remaining)",
        "",
        "## DNS & Email Authentication Posture",
        "",
        "| Check | Present / Value |",
        "| :--- | :--- |",
        f"| Complete | `{dns.get('complete', '—')}` |",
        f"| MX | `{dns.get('mx', '—')}` |",
        f"| SPF | `{dns.get('spf', '—')}` (records: `{dns.get('spf_record_count', 0)}`) |",
        f"| DMARC | `{dns.get('dmarc', '—')}` (policy: `{dns.get('dmarc_policy') or 'none'}`) |",
        f"| CAA | `{dns.get('caa', '—')}` (source: `{dns.get('caa_source') or '—'}`) |",
        f"| MTA-STS | `{dns.get('mta_sts', '—')}` |",
        f"| TLS-RPT | `{dns.get('tls_rpt', '—')}` |",
        "",
    ]

    if observed_headers:
        lines.extend(
            [
                "## Observed Security Headers (Sanitized Allowlist)",
                "",
                "| Header | Value |",
                "| :--- | :--- |",
            ]
        )
        for header_name, header_val in sorted(observed_headers.items()):
            safe_val = str(header_val).replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{header_name}` | `{safe_val}` |")
        lines.append("")

    lines.extend(["## Recorded Findings", ""])
    if not findings:
        lines.append(
            "No findings were triggered by the passive baseline ruleset during this review."
        )
        lines.append("")
    else:
        for idx, item in enumerate(findings, start=1):
            code = item.get("code", "UNKNOWN")
            sev = str(item.get("severity", "info")).upper()
            title = item.get("title", code)
            desc = item.get("description", "")
            rec = item.get("recommendation", "")
            lines.extend(
                [
                    f"### {idx}. [{sev}] {title} (`{code}`)",
                    f"- **Category:** `{item.get('category', 'security')}`",
                    f"- **Description:** {desc}",
                    f"- **Recommendation:** {rec}",
                    "",
                ]
            )

    if controls:
        attention = [c for c in controls if c.get("status") == "attention"]
        lines.extend(
            [
                "## Operational Control Mapping",
                "",
                f"{len(attention)} of {len(controls)} control themes require attention.",
                "",
            ]
        )
        for ctrl in controls:
            matched = ", ".join(ctrl.get("matched_findings") or []) or "none"
            lines.append(
                f"- **`{ctrl.get('id')}` — {ctrl.get('title')}**: `{ctrl.get('status')}` ({matched})"
            )
        lines.append("")

    if remediations:
        lines.extend(["## Linked Remediation Tasks", ""])
        for task in remediations:
            t_status = getattr(task, "status", "open")
            t_code = getattr(task, "finding_code", "")
            t_assignee = getattr(task, "assignee", "") or "Unassigned"
            t_due = getattr(task, "due_at", None)
            due_str = t_due.isoformat() if hasattr(t_due, "isoformat") else "No due date"
            lines.append(
                f"- `[{'x' if t_status == 'resolved' else ' '}]` `{t_code}` — **{t_status}** · Assignee: {t_assignee} · Due: `{due_str}`"
            )
        lines.append("")

    return "\n".join(lines)


def render_json_report(
    assessment: object,
    *,
    controls: Sequence[dict] = (),
    remediations: Sequence[object] = (),
    tool_version: str = "0.7.0-pre",
) -> str:
    """Render a structured JSON executive report for automation/SIEM ingestion."""
    created_at = getattr(assessment, "created_at", None)
    payload = {
        "schema": "sentinel.assessment.report.v1",
        "generator": {"name": "SENTINEL Defensive Security Platform", "version": tool_version},
        "assessment": {
            "id": getattr(assessment, "id", ""),
            "asset_id": getattr(assessment, "asset_id", None),
            "target": getattr(assessment, "target", ""),
            "status": getattr(assessment, "status", ""),
            "score": getattr(assessment, "score", 0),
            "risk_level": getattr(assessment, "risk_level", ""),
            "created_at": created_at.isoformat() if hasattr(created_at, "isoformat") else None,
            "findings": getattr(assessment, "findings", None) or [],
            "evidence": getattr(assessment, "evidence", None) or {},
        },
        "controls": list(controls),
        "remediations": [
            {
                "id": getattr(task, "id", ""),
                "finding_code": getattr(task, "finding_code", ""),
                "title": getattr(task, "title", ""),
                "severity": getattr(task, "severity", ""),
                "status": getattr(task, "status", ""),
                "assignee": getattr(task, "assignee", ""),
                "due_at": (
                    task.due_at.isoformat()
                    if hasattr(getattr(task, "due_at", None), "isoformat")
                    else None
                ),
                "notes": getattr(task, "notes", ""),
            }
            for task in remediations
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
