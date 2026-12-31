"""Safe, passive checks for the HTTP response of a website's home page.

This module deliberately does not crawl pages, enumerate paths, scan ports,
submit forms, or attempt to exploit vulnerabilities.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from dataclasses import asdict, dataclass
from http.client import HTTPResponse
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

USER_AGENT = "WebsiteSecurityChecker/1.0 (+passive-header-check)"
MAX_REDIRECTS = 5
ALLOWED_PORTS = {80, 443}


@dataclass
class Finding:
    """One human-readable result from a security check."""

    check: str
    status: str  # PASS, WARNING, or INFO
    details: str
    recommendation: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class ScanReport:
    target: str
    final_url: str
    http_status: int
    elapsed_seconds: float
    findings: list[Finding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "final_url": self.final_url,
            "http_status": self.http_status,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "summary": {
                "pass": sum(f.status == "PASS" for f in self.findings),
                "warning": sum(f.status == "WARNING" for f in self.findings),
                "info": sum(f.status == "INFO" for f in self.findings),
            },
            "findings": [finding.to_dict() for finding in self.findings],
            "scope": "Single homepage response; passive checks only.",
        }


class _NoRedirect(HTTPRedirectHandler):
    """Disable automatic redirects so every destination can be validated."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def normalize_url(value: str) -> str:
    """Normalize a user-supplied URL and limit it to standard web ports."""
    value = value.strip()
    if not value:
        raise ValueError("Please provide a website URL.")
    if "://" not in value:
        value = "https://" + value

    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not parts.hostname:
        raise ValueError("The URL must contain a hostname.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URLs containing usernames or passwords are not accepted.")
    if parts.query or parts.fragment:
        # The tool checks the home page, not a user-specific query or fragment.
        parts = parts._replace(query="", fragment="")

    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("The URL contains an invalid port.") from exc
    expected_port = 443 if scheme == "https" else 80
    if port not in (None, expected_port):
        raise ValueError("For safety, only standard web ports 80 and 443 are allowed.")

    path = parts.path or "/"
    return urlunsplit((scheme, parts.netloc, path, "", ""))


def _validate_public_host(url: str) -> None:
    """Reject local/private destinations to prevent scanning internal services."""
    parts = urlsplit(url)
    host = parts.hostname
    if not host:
        raise ValueError("The URL must contain a hostname.")

    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            records = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve hostname: {host}") from exc
        addresses = []
        for record in records:
            address_text = record[4][0]
            try:
                addresses.append(ipaddress.ip_address(address_text))
            except ValueError:
                continue

    if not addresses:
        raise ValueError("The hostname did not resolve to a valid IP address.")
    if any(not address.is_global for address in addresses):
        raise ValueError("Local, private, reserved, or non-public IP destinations are blocked.")


def _fetch_homepage(url: str, timeout: float) -> tuple[str, int, Any, float]:
    """Fetch one homepage response, validating every redirect destination."""
    opener = build_opener(_NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
    current_url = url
    started = time.monotonic()

    for redirect_count in range(MAX_REDIRECTS + 1):
        _validate_public_host(current_url)
        request = Request(
            current_url,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.5"},
            method="GET",
        )
        try:
            response = opener.open(request, timeout=timeout)
        except HTTPError as exc:
            # HTTP errors such as 404 still have useful response headers to inspect.
            response = exc
        except (URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"Request failed: {exc}") from exc

        status = getattr(response, "status", response.getcode())
        headers = response.headers
        location = headers.get("Location")
        if status in {301, 302, 303, 307, 308} and location:
            response.close()
            if redirect_count >= MAX_REDIRECTS:
                raise RuntimeError(f"Too many redirects (maximum {MAX_REDIRECTS}).")
            current_url = normalize_url(urljoin(current_url, location))
            continue

        response.close()
        return current_url, int(status), headers, time.monotonic() - started

    raise RuntimeError("Redirect limit reached.")


def _header_findings(url: str, status: int, headers: Any) -> list[Finding]:
    findings: list[Finding] = []
    is_https = urlsplit(url).scheme == "https"

    checks = [
        (
            "Content-Security-Policy",
            "Content-Security-Policy",
            "A Content Security Policy helps limit the sources from which a page can load content.",
        ),
        (
            "X-Content-Type-Options",
            "X-Content-Type-Options",
            "Set this header to 'nosniff' to reduce MIME-type confusion.",
        ),
        (
            "Referrer-Policy",
            "Referrer-Policy",
            "Choose a policy such as 'strict-origin-when-cross-origin'.",
        ),
        (
            "Permissions-Policy",
            "Permissions-Policy",
            "Set an explicit policy for browser features that the site does not need.",
        ),
    ]

    for header_name, check_name, recommendation in checks:
        value = headers.get(header_name)
        if value:
            findings.append(Finding(check_name, "PASS", f"Header is present: {value[:180]}", ""))
        else:
            findings.append(Finding(check_name, "WARNING", "Header was not present in the homepage response.", recommendation))

    frame_options = headers.get("X-Frame-Options")
    csp = headers.get("Content-Security-Policy", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if frame_options or has_frame_ancestors:
        detail = f"X-Frame-Options: {frame_options}" if frame_options else "CSP includes frame-ancestors."
        findings.append(Finding("Clickjacking protection", "PASS", detail))
    else:
        findings.append(
            Finding(
                "Clickjacking protection",
                "WARNING",
                "Neither X-Frame-Options nor a CSP frame-ancestors directive was detected.",
                "Configure X-Frame-Options or Content-Security-Policy frame-ancestors.",
            )
        )

    hsts = headers.get("Strict-Transport-Security")
    if is_https and hsts:
        findings.append(Finding("HTTP Strict Transport Security", "PASS", f"Header is present: {hsts[:180]}"))
    elif is_https:
        findings.append(
            Finding(
                "HTTP Strict Transport Security",
                "WARNING",
                "HTTPS is in use, but Strict-Transport-Security was not present.",
                "Consider enabling HSTS after confirming that the entire site is HTTPS-ready.",
            )
        )
    else:
        findings.append(
            Finding(
                "HTTP Strict Transport Security",
                "WARNING",
                "The final page uses HTTP, so the connection is not encrypted.",
                "Enable HTTPS with a valid certificate and redirect HTTP to HTTPS.",
            )
        )

    if headers.get("Server"):
        findings.append(
            Finding(
                "Server banner disclosure",
                "INFO",
                f"The response discloses a Server header: {headers.get('Server')[:120]}",
                "Avoid revealing unnecessary server version details.",
            )
        )
    else:
        findings.append(Finding("Server banner disclosure", "PASS", "No Server header was observed."))

    if headers.get("X-Powered-By"):
        findings.append(
            Finding(
                "Technology disclosure",
                "INFO",
                f"The response discloses X-Powered-By: {headers.get('X-Powered-By')[:120]}",
                "Remove unnecessary technology-identifying headers where practical.",
            )
        )
    else:
        findings.append(Finding("Technology disclosure", "PASS", "No X-Powered-By header was observed."))

    findings.append(Finding("HTTP response", "INFO", f"The homepage returned HTTP status {status}."))
    return findings


def _cookie_findings(headers: Any) -> list[Finding]:
    findings: list[Finding] = []
    cookie_headers = headers.get_all("Set-Cookie") or []
    if not cookie_headers:
        return [Finding("Cookie attributes", "INFO", "The homepage did not set cookies in this response.")]

    for index, cookie_header in enumerate(cookie_headers, start=1):
        parts = [part.strip() for part in cookie_header.split(";")]
        cookie_name = parts[0].split("=", 1)[0].strip() if parts else f"cookie {index}"
        attributes = {part.split("=", 1)[0].strip().lower() for part in parts[1:] if part}
        missing = []
        if "secure" not in attributes:
            missing.append("Secure")
        if "httponly" not in attributes:
            missing.append("HttpOnly")
        if not any(attribute.startswith("samesite") for attribute in attributes):
            missing.append("SameSite")

        if missing:
            findings.append(
                Finding(
                    f"Cookie attributes ({cookie_name[:60]})",
                    "WARNING",
                    "Missing attributes: " + ", ".join(missing),
                    "Review whether Secure, HttpOnly, and an appropriate SameSite value should be set.",
                )
            )
        else:
            findings.append(
                Finding(
                    f"Cookie attributes ({cookie_name[:60]})",
                    "PASS",
                    "Secure, HttpOnly, and SameSite attributes were detected.",
                )
            )
    return findings


def scan_website(target: str, timeout: float = 10.0) -> ScanReport:
    """Run passive homepage checks for a public website."""
    if timeout <= 0 or timeout > 30:
        raise ValueError("Timeout must be greater than 0 and no more than 30 seconds.")
    normalized = normalize_url(target)
    final_url, status, headers, elapsed = _fetch_homepage(normalized, timeout)
    findings = _header_findings(final_url, status, headers)
    findings.extend(_cookie_findings(headers))
    return ScanReport(normalized, final_url, status, elapsed, findings)
