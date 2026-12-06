"""DNS-pinned, TLS-verified security alert webhook delivery."""

from __future__ import annotations

import ipaddress
import ssl
from urllib.parse import urlsplit

import httpx

from app.services.network_safety import UnsafeResolution, assert_public_dns_resolution_async
from app.services.scope import ScopeViolation, normalize_domain
from app.services.security_monitor import sign_alert_payload

_WEBHOOK_TIMEOUT_SECONDS = 4.0


def _build_tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def validate_webhook_url(url: str) -> tuple[str, int, str, str]:
    """Validate an HTTPS webhook URL and return ``(hostname, port, host_header, path_and_query)``."""
    if not url or any(ch.isspace() for ch in url):
        raise ValueError("Webhook URL must not be empty or contain whitespace.")
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError("Webhook URL must use HTTPS without embedded credentials or fragments.")
    try:
        hostname = normalize_domain(parsed.hostname)
    except ScopeViolation as exc:
        raise ValueError("Webhook URL must target a valid DNS hostname.") from exc
    port = parsed.port or 443
    if not 1 <= port <= 65535:
        raise ValueError("Webhook port is out of range.")
    host_header = hostname if port == 443 else f"{hostname}:{port}"
    path = parsed.path or "/"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    return hostname, port, host_header, path_and_query


async def deliver_security_webhook(url: str, secret: str, payload: dict) -> None:
    """Deliver a signed JSON alert to a DNS-pinned public HTTPS endpoint."""
    hostname, port, host_header, path_and_query = validate_webhook_url(url)
    try:
        addresses = await assert_public_dns_resolution_async(hostname, port=port, timeout=2.0)
    except UnsafeResolution as exc:
        raise ValueError("Webhook target resolved to an unsafe address.") from exc

    pinned_ip = ipaddress.ip_address(addresses[0])
    connect_host = (
        f"[{pinned_ip}]" if isinstance(pinned_ip, ipaddress.IPv6Address) else str(pinned_ip)
    )
    pinned_url = f"https://{connect_host}:{port}{path_and_query}"
    body, signature = sign_alert_payload(payload, secret)

    async with httpx.AsyncClient(
        timeout=_WEBHOOK_TIMEOUT_SECONDS,
        follow_redirects=False,
        trust_env=False,
        verify=_build_tls_context(),
    ) as client:
        request = client.build_request(
            "POST",
            pinned_url,
            content=body,
            headers={
                "Host": host_header,
                "Content-Type": "application/json",
                "X-SENTINEL-Signature": signature,
                "X-SENTINEL-Event": str(payload.get("rule_id", "security-event")),
            },
            extensions={"sni_hostname": hostname},
        )
        response = await client.send(request)
        response.raise_for_status()
