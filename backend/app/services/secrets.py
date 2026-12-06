import hashlib
import re
from pathlib import Path

_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("GITHUB_TOKEN", "high", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("GITHUB_FINE_GRAINED_TOKEN", "high", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("AWS_ACCESS_KEY", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS_SESSION_ACCESS_KEY", "high", re.compile(r"\bASIA[0-9A-Z]{16}\b")),
    ("SLACK_TOKEN", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("STRIPE_LIVE_KEY", "critical", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b")),
    ("GOOGLE_API_KEY", "medium", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    (
        "SENDGRID_API_KEY",
        "high",
        re.compile(r"\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b"),
    ),
    ("NPM_TOKEN", "high", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("PYPI_TOKEN", "high", re.compile(r"\bpypi-[A-Za-z0-9\-_]{50,}\b")),
    ("SUPABASE_ACCESS_TOKEN", "high", re.compile(r"\bsbp_[a-f0-9]{40}\b")),
    (
        "PRIVATE_KEY",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    ),
]


def _redacted_evidence(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"[REDACTED] sha256:{digest}"


def scan_text(text: str) -> list[dict]:
    findings: list[dict] = []
    seen_spans: set[tuple[int, int]] = set()
    for kind, severity, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            span = match.span()
            if span in seen_spans:
                continue
            seen_spans.add(span)
            raw = match.group(0)
            line_number = text.count("\n", 0, match.start()) + 1
            findings.append(
                {
                    "code": f"EXPOSED_{kind}",
                    "title": f"Potential {kind.replace('_', ' ').lower()} detected",
                    "severity": severity,
                    "category": "secret-hygiene",
                    "line": line_number,
                    "evidence": f"{_redacted_evidence(raw)} (line {line_number})",
                    "description": "A credential-like pattern was detected. The matched value is never returned.",
                    "recommendation": "Revoke or rotate the credential, inspect its usage, and move secrets to a managed secret store.",
                }
            )
    findings.sort(key=lambda item: (item["line"], item["code"]))
    return findings


def scan_directory(root: str | Path, max_file_bytes: int = 1_000_000) -> list[dict]:
    base = Path(root).resolve(strict=True)
    findings: list[dict] = []
    skipped_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
    for path in base.rglob("*"):
        if not path.is_file() or any(part in skipped_dirs for part in path.relative_to(base).parts):
            continue
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(base)
            if resolved.stat().st_size > max_file_bytes:
                continue
            content = resolved.read_bytes()
            if b"\x00" in content:
                continue
            text = content.decode("utf-8")
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        for item in scan_text(text):
            findings.append({**item, "path": str(resolved.relative_to(base))})
    return findings
