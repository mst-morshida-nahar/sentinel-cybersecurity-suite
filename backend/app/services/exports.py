import csv
import hashlib
import io
import json
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta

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


def _prom_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _md_cell(value: object) -> str:
    return str(value if value is not None else "—").replace("|", "\\|").replace("\n", " ").strip()


def _utc_aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def render_portfolio_markdown_report(
    assets: Sequence[object],
    assessments: Sequence[object],
    remediations: Sequence[object],
    controls: Sequence[dict],
    audit_integrity: dict,
    *,
    tool_version: str = "0.7.0-pre",
) -> str:
    """Render an organization-wide Markdown executive security posture briefing."""
    now = datetime.now(UTC)
    soon_cutoff = now + timedelta(days=14)

    active_assets = [a for a in assets if getattr(a, "status", "") == "active"]
    expired_assets = [
        a
        for a in active_assets
        if (exp := _utc_aware(getattr(a, "authorization_expires_at", None))) is not None
        and exp <= now
    ]
    expiring_assets = [
        a
        for a in active_assets
        if (exp := _utc_aware(getattr(a, "authorization_expires_at", None))) is not None
        and now < exp <= soon_cutoff
    ]

    latest_by_target: dict[str, object] = {}
    for item in assessments:
        target = str(getattr(item, "target", ""))
        if target and target not in latest_by_target:
            latest_by_target[target] = item

    latest_list = list(latest_by_target.values())
    scores = [int(getattr(item, "score", 0)) for item in latest_list]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
    max_score = max(scores) if scores else 0

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in latest_list:
        for finding in getattr(item, "findings", None) or []:
            sev = str(finding.get("severity", "info")).lower()
            if sev in sev_counts:
                sev_counts[sev] += 1

    open_tasks = [t for t in remediations if getattr(t, "status", "") in {"open", "in_progress"}]
    overdue_tasks = [
        t
        for t in open_tasks
        if (due := _utc_aware(getattr(t, "due_at", None))) is not None and due < now
    ]
    resolved_tasks = [t for t in remediations if getattr(t, "status", "") == "resolved"]

    lines = [
        "# SENTINEL Executive Portfolio Security Briefing",
        "",
        f"- **Generated (UTC):** `{now.isoformat()}`",
        f"- **Generator:** SENTINEL Defensive Security Platform `v{tool_version}`",
        f"- **Audit Hash Chain:** `{'VERIFIED' if audit_integrity.get('integrity_valid') else audit_integrity.get('verification_status', 'review')}` "
        f"({audit_integrity.get('sealed_events', 0)} / {audit_integrity.get('total_events', 0)} events sealed)",
        "",
        "## Fleet Overview",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Total registered assets | {len(assets)} |",
        f"| Active assets | {len(active_assets)} |",
        f"| Expired active authorizations | {len(expired_assets)} |",
        f"| Authorizations expiring ≤ 14 days | {len(expiring_assets)} |",
        f"| Distinct assessed targets | {len(latest_list)} |",
        f"| Retained assessments examined | {len(assessments)} |",
        f"| Fleet average latest risk score | {avg_score} / 100 |",
        f"| Peak latest risk score | {max_score} / 100 |",
        f"| Open / in-progress remediations | {len(open_tasks)} ({len(overdue_tasks)} overdue) |",
        f"| Resolved remediations | {len(resolved_tasks)} |",
        "",
        "## Severity Distribution (Latest Assessment per Target)",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {sev_counts['critical']} | {sev_counts['high']} | {sev_counts['medium']} | {sev_counts['low']} | {sev_counts['info']} | {sum(sev_counts.values())} |",
        "",
    ]

    if latest_list:
        ranked = sorted(latest_list, key=lambda x: int(getattr(x, "score", 0)), reverse=True)[:25]
        lines.extend(
            [
                "## Highest-Risk Assessed Targets",
                "",
                "| Target | Score | Risk Level | Findings | Last Assessed |",
                "| :--- | ---: | :--- | ---: | :--- |",
            ]
        )
        for item in ranked:
            created = _utc_aware(getattr(item, "created_at", None))
            created_str = created.strftime("%Y-%m-%d %H:%M UTC") if created else "—"
            lines.append(
                f"| `{_md_cell(getattr(item, 'target', ''))}` | {int(getattr(item, 'score', 0))} | "
                f"{_md_cell(getattr(item, 'risk_level', ''))} | {len(getattr(item, 'findings', None) or [])} | {created_str} |"
            )
        lines.append("")

    if expired_assets or expiring_assets:
        lines.extend(
            [
                "## Authorization Renewal Attention",
                "",
                "| Hostname | Owner | Environment | Expires (UTC) | State |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for asset in expired_assets + expiring_assets:
            exp = _utc_aware(getattr(asset, "authorization_expires_at", None))
            state = "EXPIRED" if exp and exp <= now else "EXPIRING SOON"
            exp_str = exp.strftime("%Y-%m-%d %H:%M UTC") if exp else "—"
            lines.append(
                f"| `{_md_cell(getattr(asset, 'hostname', ''))}` | {_md_cell(getattr(asset, 'owner', ''))} | "
                f"{_md_cell(getattr(asset, 'environment', ''))} | {exp_str} | **{state}** |"
            )
        lines.append("")

    if overdue_tasks:
        lines.extend(
            [
                "## Overdue Remediation Tasks",
                "",
                "| Finding Code | Severity | Assignee | Status | Due (UTC) |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for task in overdue_tasks[:30]:
            due = _utc_aware(getattr(task, "due_at", None))
            due_str = due.strftime("%Y-%m-%d") if due else "—"
            lines.append(
                f"| `{_md_cell(getattr(task, 'finding_code', ''))}` | {_md_cell(getattr(task, 'severity', ''))} | "
                f"{_md_cell(getattr(task, 'assignee', '') or 'Unassigned')} | {_md_cell(getattr(task, 'status', ''))} | {due_str} |"
            )
        lines.append("")

    if controls:
        lines.extend(
            [
                "## Operational Control Coverage",
                "",
                "| Control ID | Family | Title | Status | Mapped Findings |",
                "| :--- | :--- | :--- | :--- | ---: |",
            ]
        )
        for ctrl in controls:
            matched = ctrl.get("matched_findings") or []
            status_label = "ATTENTION" if ctrl.get("status") == "attention" else "NOT OBSERVED"
            lines.append(
                f"| `{_md_cell(ctrl.get('id'))}` | {_md_cell(ctrl.get('family'))} | "
                f"{_md_cell(ctrl.get('title'))} | {status_label} | {len(matched)} |"
            )
        lines.append("")

    lines.extend(
        [
            "---",
            "_Operational posture summary generated strictly from authorized passive assessments. "
            "This report is not a regulatory certification or audit opinion._",
            "",
        ]
    )
    return "\n".join(lines)


def render_prometheus_metrics(
    *,
    version: str,
    environment: str,
    db_latency_ms: float,
    migrations_synced: bool,
    asset_counts: dict[str, int],
    expired_active_assets: int,
    expiring_assets_14d: int,
    assessments_total: int,
    average_risk_score: float,
    severity_counts: dict[str, int],
    remediation_counts: dict[str, int],
    overdue_remediations: int,
    job_counts: dict[str, int],
    active_credentials: int,
    expiring_credentials_14d: int,
    security_events_24h: int,
    audit_chain_valid: bool,
    audit_events_total: int,
) -> str:
    """Render live SENTINEL runtime metrics in Prometheus text exposition format."""
    lines = [
        "# HELP sentinel_info Static build and environment metadata for the SENTINEL API.",
        "# TYPE sentinel_info gauge",
        f'sentinel_info{{version="{_prom_escape(version)}",environment="{_prom_escape(environment)}"}} 1',
        "# HELP sentinel_database_up Database reachability probe (1 = reachable).",
        "# TYPE sentinel_database_up gauge",
        "sentinel_database_up 1",
        "# HELP sentinel_database_latency_ms Database SELECT 1 probe latency in milliseconds.",
        "# TYPE sentinel_database_latency_ms gauge",
        f"sentinel_database_latency_ms {db_latency_ms:.3f}",
        "# HELP sentinel_database_migrations_synced Whether Alembic revision matches head (1 = synced).",
        "# TYPE sentinel_database_migrations_synced gauge",
        f"sentinel_database_migrations_synced {1 if migrations_synced else 0}",
        "# HELP sentinel_assets_total Registered authorized assets by status.",
        "# TYPE sentinel_assets_total gauge",
    ]
    for state in ("active", "paused", "inactive"):
        lines.append(f'sentinel_assets_total{{status="{state}"}} {int(asset_counts.get(state, 0))}')
    lines.extend(
        [
            "# HELP sentinel_assets_expired_active Active assets whose authorization has expired.",
            "# TYPE sentinel_assets_expired_active gauge",
            f"sentinel_assets_expired_active {int(expired_active_assets)}",
            "# HELP sentinel_assets_expiring_14d Active assets expiring within the next 14 days.",
            "# TYPE sentinel_assets_expiring_14d gauge",
            f"sentinel_assets_expiring_14d {int(expiring_assets_14d)}",
            "# HELP sentinel_assessments_retained_total Total retained posture assessment records.",
            "# TYPE sentinel_assessments_retained_total gauge",
            f"sentinel_assessments_retained_total {int(assessments_total)}",
            "# HELP sentinel_assessments_average_risk_score Average risk score across latest target assessments.",
            "# TYPE sentinel_assessments_average_risk_score gauge",
            f"sentinel_assessments_average_risk_score {average_risk_score:.2f}",
            "# HELP sentinel_findings_latest_total Findings count across latest target assessments by severity.",
            "# TYPE sentinel_findings_latest_total gauge",
        ]
    )
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(
            f'sentinel_findings_latest_total{{severity="{sev}"}} {int(severity_counts.get(sev, 0))}'
        )
    lines.extend(
        [
            "# HELP sentinel_remediations_total Tracked remediation tasks by workflow status.",
            "# TYPE sentinel_remediations_total gauge",
        ]
    )
    for state in ("open", "in_progress", "resolved", "accepted"):
        lines.append(
            f'sentinel_remediations_total{{status="{state}"}} {int(remediation_counts.get(state, 0))}'
        )
    lines.extend(
        [
            "# HELP sentinel_remediations_overdue Open or in-progress remediations past their due date.",
            "# TYPE sentinel_remediations_overdue gauge",
            f"sentinel_remediations_overdue {int(overdue_remediations)}",
            "# HELP sentinel_jobs_total Background assessment jobs by status.",
            "# TYPE sentinel_jobs_total gauge",
        ]
    )
    for state in (
        "queued",
        "running",
        "cancel_requested",
        "succeeded",
        "failed",
        "cancelled",
        "dead_letter",
    ):
        lines.append(f'sentinel_jobs_total{{status="{state}"}} {int(job_counts.get(state, 0))}')
    lines.extend(
        [
            "# HELP sentinel_credentials_active Active non-revoked managed API credentials.",
            "# TYPE sentinel_credentials_active gauge",
            f"sentinel_credentials_active {int(active_credentials)}",
            "# HELP sentinel_credentials_expiring_14d Active managed credentials expiring within 14 days.",
            "# TYPE sentinel_credentials_expiring_14d gauge",
            f"sentinel_credentials_expiring_14d {int(expiring_credentials_14d)}",
            "# HELP sentinel_security_events_24h_total Defensive security events recorded in the last 24 hours.",
            "# TYPE sentinel_security_events_24h_total gauge",
            f"sentinel_security_events_24h_total {int(security_events_24h)}",
            "# HELP sentinel_audit_chain_valid Hash-chain audit verification status (1 = valid).",
            "# TYPE sentinel_audit_chain_valid gauge",
            f"sentinel_audit_chain_valid {1 if audit_chain_valid else 0}",
            "# HELP sentinel_audit_events_total Total records in the audit journal.",
            "# TYPE sentinel_audit_events_total gauge",
            f"sentinel_audit_events_total {int(audit_events_total)}",
            "",
        ]
    )
    return "\n".join(lines)
