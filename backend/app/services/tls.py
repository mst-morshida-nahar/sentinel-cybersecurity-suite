import socket
import ssl
from datetime import UTC, datetime

from app.services.network_safety import assert_public_dns_resolution
from app.services.scope import normalize_domain


def inspect_tls(hostname: str, timeout: float = 4.0) -> list[dict | list[dict]]:
    """Inspect TLS certificate metadata over a validated, DNS-pinned public IP."""
    safe_hostname = normalize_domain(hostname)
    validated_addresses = assert_public_dns_resolution(safe_hostname, port=443)
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((validated_addresses[0], 443), timeout=timeout) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=safe_hostname) as connection:
            certificate = connection.getpeercert() or {}
            cipher = connection.cipher()
            expiry_raw = certificate.get("notAfter")
            expiry = (
                datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry_raw), tz=UTC)
                if expiry_raw
                else None
            )
            days_remaining = (expiry - datetime.now(UTC)).days if expiry else None
            findings: list[dict] = []
            if days_remaining is not None and days_remaining <= 30:
                findings.append(
                    {
                        "code": "TLS_CERT_EXPIRING",
                        "title": "TLS certificate expires soon",
                        "severity": "high" if days_remaining <= 3 else "medium",
                        "category": "tls",
                        "confidence": 1.0,
                        "description": f"The certificate has {days_remaining} days remaining.",
                        "recommendation": "Renew the certificate and verify automated certificate lifecycle monitoring.",
                    }
                )
            return [
                {
                    "protocol": connection.version(),
                    "cipher": cipher[0] if cipher else None,
                    "certificate_expires_at": expiry.isoformat() if expiry else None,
                    "certificate_days_remaining": days_remaining,
                },
                findings,
            ]
