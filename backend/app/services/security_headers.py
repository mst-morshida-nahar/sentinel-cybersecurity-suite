import re

_KNOWN_REFERRER_POLICIES = frozenset(
    {
        "no-referrer",
        "no-referrer-when-downgrade",
        "same-origin",
        "origin",
        "strict-origin",
        "origin-when-cross-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    }
)


def _parse_csp_policies(header_value: str) -> list[dict[str, list[str]]]:
    policies: list[dict[str, list[str]]] = []
    for raw_policy in header_value.split(","):
        directives: dict[str, list[str]] = {}
        for item in raw_policy.split(";"):
            parts = item.strip().split()
            if parts:
                # CSP uses the first occurrence of a directive within each policy.
                directives.setdefault(parts[0], parts[1:])
        if directives:
            policies.append(directives)
    return policies


def _effective_referrer_policy(header_value: str) -> str:
    effective = ""
    for token in header_value.split(","):
        candidate = token.strip().lower()
        if candidate in _KNOWN_REFERRER_POLICIES:
            effective = candidate
    return effective


def _has_valid_frame_options(header_value: str | None) -> bool:
    if not header_value:
        return False
    tokens = [token.strip().lower() for token in header_value.split(",") if token.strip()]
    return bool(tokens) and all(token in {"deny", "sameorigin"} for token in tokens)


def _finding(code: str, title: str, severity: str, description: str, recommendation: str) -> dict:
    return {
        "code": code,
        "title": title,
        "severity": severity,
        "description": description,
        "recommendation": recommendation,
        "category": "web-security",
    }


def evaluate_security_headers(
    headers: dict[str, str],
    *,
    set_cookies: list[str] | None = None,
) -> list[dict]:
    normalized = {str(key).lower(): str(value) for key, value in headers.items()}
    findings: list[dict] = []

    hsts = normalized.get("strict-transport-security", "").strip()
    if not hsts:
        findings.append(
            _finding(
                "MISSING_HSTS",
                "HTTP Strict Transport Security is not present",
                "high",
                "The response does not advertise an HSTS policy.",
                "After confirming all subdomains support HTTPS, deploy a suitable Strict-Transport-Security policy.",
            )
        )
    else:
        max_age = re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?', hsts, re.IGNORECASE)
        if not max_age or int(max_age.group(1)) < 31_536_000:
            findings.append(
                _finding(
                    "HSTS_MAX_AGE_SHORT",
                    "HSTS max-age is missing or shorter than one year",
                    "low",
                    "The HSTS max-age directive is absent or below 31,536,000 seconds.",
                    "After testing HTTPS readiness, consider an HSTS max-age of at least one year.",
                )
            )
        if not re.search(r"(?:^|;)\s*includesubdomains(?:\s*;|\s*$)", hsts, re.IGNORECASE):
            findings.append(
                _finding(
                    "HSTS_SUBDOMAINS_NOT_COVERED",
                    "HSTS does not cover subdomains",
                    "info",
                    "The HSTS policy does not include the includeSubDomains directive.",
                    "If every subdomain is HTTPS-capable, consider includeSubDomains to extend browser enforcement.",
                )
            )

    csp = normalized.get("content-security-policy", "").lower().strip()
    csp_policies = _parse_csp_policies(csp) if csp else []
    if not csp_policies:
        findings.append(
            _finding(
                "MISSING_CSP",
                "Content Security Policy is not present",
                "medium",
                "The response does not include a Content-Security-Policy header.",
                "Define a restrictive CSP based on the application's actual script, style, image and connection requirements.",
            )
        )
    else:
        # Multiple comma-separated CSP headers are enforced concurrently (intersection).
        script_policies = [
            policy["script-src"] if "script-src" in policy else policy["default-src"]
            for policy in csp_policies
            if "script-src" in policy or "default-src" in policy
        ]
        if not script_policies:
            findings.append(
                _finding(
                    "CSP_SCRIPT_POLICY_UNRESTRICTED",
                    "CSP does not define a script-source fallback",
                    "high",
                    "Neither script-src nor default-src is present. Script requests not covered by a more specific script-src-elem directive may fall back to an unrestricted policy.",
                    "Define a restrictive script-src directive, or a suitable default-src fallback, and separately review script-src-elem and script-src-attr where used.",
                )
            )
        else:
            if all("'unsafe-eval'" in sources for sources in script_policies):
                findings.append(
                    _finding(
                        "CSP_UNSAFE_EVAL",
                        "CSP permits unsafe JavaScript evaluation",
                        "high",
                        "The effective script policy includes 'unsafe-eval'.",
                        "Remove unsafe-eval and replace dynamic evaluation with safer application patterns.",
                    )
                )
            if all("'unsafe-inline'" in sources for sources in script_policies):
                findings.append(
                    _finding(
                        "CSP_UNSAFE_INLINE_SCRIPT",
                        "CSP permits inline scripts",
                        "medium",
                        "The effective script policy includes 'unsafe-inline'.",
                        "Prefer nonces or hashes for required inline scripts and remove broad inline-script permission.",
                    )
                )
            if all("*" in sources for sources in script_policies):
                findings.append(
                    _finding(
                        "CSP_WILDCARD_SCRIPT_SOURCE",
                        "CSP allows scripts from any source",
                        "high",
                        "The effective script policy contains a wildcard source.",
                        "Replace wildcard script sources with explicit trusted origins.",
                    )
                )

    if normalized.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append(
            _finding(
                "MISSING_NOSNIFF",
                "MIME sniffing protection is missing",
                "low",
                "X-Content-Type-Options is absent or does not use nosniff.",
                "Set X-Content-Type-Options: nosniff.",
            )
        )
    has_frame_ancestors = any(bool(policy.get("frame-ancestors")) for policy in csp_policies)
    if not _has_valid_frame_options(normalized.get("x-frame-options")) and not has_frame_ancestors:
        findings.append(
            _finding(
                "MISSING_FRAME_PROTECTION",
                "Clickjacking protection is not apparent",
                "medium",
                "Neither a valid X-Frame-Options (DENY or SAMEORIGIN) nor a CSP frame-ancestors directive was detected.",
                "Set frame-ancestors in Content-Security-Policy; use X-Frame-Options for legacy clients where needed.",
            )
        )
    referrer_raw = normalized.get("referrer-policy", "").strip()
    referrer = _effective_referrer_policy(referrer_raw) if referrer_raw else ""
    if not referrer_raw:
        findings.append(
            _finding(
                "MISSING_REFERRER_POLICY",
                "Referrer Policy is not present",
                "low",
                "The response does not define a Referrer-Policy.",
                "Set Referrer-Policy to a policy appropriate for the application, such as strict-origin-when-cross-origin.",
            )
        )
    elif referrer in {"unsafe-url", "no-referrer-when-downgrade"}:
        findings.append(
            _finding(
                "REFERRER_POLICY_WEAK",
                "Referrer Policy may disclose excessive URL information",
                "low",
                f"The response uses the {referrer} policy.",
                "Consider strict-origin-when-cross-origin or no-referrer based on application requirements.",
            )
        )
    permissions = normalized.get("permissions-policy", "").strip().lower()
    if not permissions:
        findings.append(
            _finding(
                "MISSING_PERMISSIONS_POLICY",
                "Permissions Policy is not present",
                "low",
                "The response does not define a Permissions-Policy.",
                "Explicitly disable browser features the application does not need.",
            )
        )
    elif re.search(r"(?:^|[,;])\s*[a-z0-9-]+\s*=\s*\*", permissions):
        findings.append(
            _finding(
                "PERMISSIONS_POLICY_WILDCARD",
                "Permissions Policy contains a wildcard allowlist",
                "medium",
                "At least one browser feature is allowed for all origins.",
                "Replace wildcard feature allowlists with explicit trusted origins or disable unused features.",
            )
        )
    if "x-powered-by" in normalized:
        findings.append(
            _finding(
                "TECHNOLOGY_DISCLOSURE",
                "Server technology disclosure header detected",
                "low",
                "The response includes an X-Powered-By header.",
                "Remove unnecessary technology disclosure headers.",
            )
        )
    acao = normalized.get("access-control-allow-origin", "").strip()
    acac = normalized.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            _finding(
                "CORS_WILDCARD_WITH_CREDENTIALS",
                "CORS combines wildcard origin with credentials",
                "high",
                "Access-Control-Allow-Origin is '*' alongside Access-Control-Allow-Credentials: true.",
                "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins when credentials are permitted.",
            )
        )

    cookie_headers = list(set_cookies or [])
    if not cookie_headers and normalized.get("set-cookie"):
        cookie_headers = [normalized["set-cookie"]]
    if cookie_headers:
        missing_secure = 0
        missing_httponly = 0
        missing_samesite = 0
        for raw_cookie in cookie_headers:
            # Inspect only semicolon-separated attribute flags; never store cookie values.
            parts = raw_cookie.split(";")[1:]
            attrs: dict[str, str] = {}
            for part in parts:
                cleaned = part.strip()
                if not cleaned:
                    continue
                if "=" in cleaned:
                    attr_name, attr_val = cleaned.split("=", 1)
                    attrs[attr_name.strip().lower()] = attr_val.strip().lower()
                else:
                    attrs[cleaned.lower()] = ""
            if "secure" not in attrs:
                missing_secure += 1
            if "httponly" not in attrs:
                missing_httponly += 1
            if attrs.get("samesite") not in {"strict", "lax", "none"}:
                missing_samesite += 1
        if missing_secure:
            findings.append(
                _finding(
                    "COOKIE_MISSING_SECURE_FLAG",
                    "Response cookie omits the Secure attribute",
                    "high",
                    f"{missing_secure} Set-Cookie header(s) on the HTTPS response omit the Secure flag.",
                    "Add the Secure attribute to cookies issued over HTTPS so they are never sent over plaintext HTTP.",
                )
            )
        if missing_httponly:
            findings.append(
                _finding(
                    "COOKIE_MISSING_HTTPONLY_FLAG",
                    "Response cookie omits the HttpOnly attribute",
                    "medium",
                    f"{missing_httponly} Set-Cookie header(s) omit the HttpOnly flag.",
                    "Mark session and authentication cookies HttpOnly unless client-side script access is explicitly required.",
                )
            )
        if missing_samesite:
            findings.append(
                _finding(
                    "COOKIE_MISSING_SAMESITE",
                    "Response cookie omits an explicit SameSite policy",
                    "low",
                    f"{missing_samesite} Set-Cookie header(s) omit a valid SameSite attribute (Strict, Lax, or None).",
                    "Set SameSite=Lax or SameSite=Strict (or SameSite=None with Secure when cross-site delivery is required) to mitigate CSRF exposure.",
                )
            )
    return findings
