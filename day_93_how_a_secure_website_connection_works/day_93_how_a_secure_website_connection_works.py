#!/usr/bin/env python3
"""
Secure Website Connections: HTTPS, TLS, Certificates and Handshakes.

Demonstrates:
- DNS and TCP connection stages
- TLS handshake simulation
- Certificate-chain and hostname validation
- TLS version and cipher-suite negotiation
- Session keys and authenticated encryption concepts
- HTTP request protection
- Certificate expiration and trust failures
- Optional live HTTPS connection inspection

The simulated handshake is educational. Live connections use Python's
standard SSL implementation and operating-system certificate trust store.
"""

from __future__ import annotations

import argparse
import hashlib
import socket
import ssl
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class ConnectionState(Enum):
    NEW = "new"
    DNS_RESOLVED = "dns_resolved"
    TCP_CONNECTED = "tcp_connected"
    TLS_NEGOTIATING = "tls_negotiating"
    CERTIFICATE_VERIFIED = "certificate_verified"
    SECURE = "secure"
    FAILED = "failed"


class TLSVersion(Enum):
    TLS_1_2 = "TLSv1.2"
    TLS_1_3 = "TLSv1.3"


class SecurityError(Exception):
    """Raised when a connection violates a security requirement."""


@dataclass(frozen=True)
class Certificate:
    subject: str
    issuer: str
    hostname: str
    serial_number: str
    not_before: datetime
    not_after: datetime
    trusted: bool
    key_usage: tuple[str, ...] = ("digitalSignature",)
    san: tuple[str, ...] = ()

    def validate(self, requested_hostname: str) -> None:
        now = datetime.now(timezone.utc)

        if not self.trusted:
            raise SecurityError("Certificate issuer is not trusted.")

        if now < self.not_before or now > self.not_after:
            raise SecurityError("Certificate is not currently valid.")

        names = self.san or (self.hostname,)
        if not any(host_matches(name, requested_hostname) for name in names):
            raise SecurityError("Certificate hostname does not match the website.")

        if "digitalSignature" not in self.key_usage:
            raise SecurityError("Certificate lacks required digital-signature usage.")


def host_matches(pattern: str, hostname: str) -> bool:
    """Support exact names and one-level wildcard certificate names."""
    pattern = pattern.lower().rstrip(".")
    hostname = hostname.lower().rstrip(".")

    if pattern == hostname:
        return True

    if pattern.startswith("*."):
        suffix = pattern[2:]
        return (
            hostname.endswith("." + suffix)
            and hostname.count(".") == suffix.count(".") + 1
        )

    return False


@dataclass(frozen=True)
class SecurityPolicy:
    minimum_tls: TLSVersion = TLSVersion.TLS_1_2
    allowed_ciphers: tuple[str, ...] = (
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_GCM_SHA256",
        "ECDHE-RSA-AES256-GCM-SHA384",
    )
    require_certificate_validation: bool = True
    require_hostname_validation: bool = True


@dataclass
class Connection:
    hostname: str
    state: ConnectionState = ConnectionState.NEW
    events: list[str] = field(default_factory=list)
    negotiated_tls: Optional[str] = None
    negotiated_cipher: Optional[str] = None
    error: Optional[str] = None

    def transition(self, new_state: ConnectionState, message: str) -> None:
        if self.state in (ConnectionState.SECURE, ConnectionState.FAILED):
            raise SecurityError("A completed connection cannot transition again.")

        self.state = new_state
        self.events.append(message)
        print(f"[{new_state.value.upper()}] {message}")

    def fail(self, message: str) -> None:
        if self.state in (ConnectionState.SECURE, ConnectionState.FAILED):
            raise SecurityError("Invalid failure transition.")

        self.state = ConnectionState.FAILED
        self.error = message
        self.events.append(message)
        print(f"[SECURITY FAILURE] {message}")


class TLSHandshakeSimulator:
    """Deterministic model of a simplified TLS handshake."""

    def __init__(self, policy: SecurityPolicy):
        self.policy = policy

    def negotiate(
        self,
        connection: Connection,
        supported_versions: list[TLSVersion],
        supported_ciphers: list[str],
        certificate: Certificate,
    ) -> bool:
        try:
            connection.transition(
                ConnectionState.TLS_NEGOTIATING,
                "ClientHello: supported TLS versions, cipher suites and extensions.",
            )

            versions = {
                TLSVersion.TLS_1_2: 2,
                TLSVersion.TLS_1_3: 3,
            }

            candidates = [
                version for version in supported_versions
                if versions[version] >= versions[self.policy.minimum_tls]
            ]

            if not candidates:
                raise SecurityError("No mutually supported acceptable TLS version.")

            negotiated_version = max(candidates, key=lambda item: versions[item])
            connection.negotiated_tls = negotiated_version.value

            permitted = set(self.policy.allowed_ciphers)
            selected_cipher = next(
                (cipher for cipher in supported_ciphers if cipher in permitted),
                None,
            )

            if selected_cipher is None:
                raise SecurityError("No acceptable cipher suite is available.")

            connection.negotiated_cipher = selected_cipher

            connection.events.append(
                f"ServerHello: negotiated {negotiated_version.value}."
            )
            connection.events.append(
                f"Cipher suite selected: {selected_cipher}."
            )

            if self.policy.require_certificate_validation:
                certificate.validate(connection.hostname)

            connection.transition(
                ConnectionState.CERTIFICATE_VERIFIED,
                "Certificate chain, validity and hostname checks passed.",
            )

            connection.transition(
                ConnectionState.SECURE,
                "Handshake completed. Traffic keys are established.",
            )
            return True

        except SecurityError as exc:
            connection.fail(str(exc))
            return False


def demonstrate_handshake() -> None:
    print("\n=== SIMULATED HTTPS HANDSHAKE ===")

    policy = SecurityPolicy()
    simulator = TLSHandshakeSimulator(policy)

    certificate = Certificate(
        subject="CN=www.example.com",
        issuer="Example Trusted Root CA",
        hostname="www.example.com",
        serial_number="01A42F90",
        not_before=datetime(2025, 1, 1, tzinfo=timezone.utc),
        not_after=datetime(2028, 1, 1, tzinfo=timezone.utc),
        trusted=True,
        san=("www.example.com", "*.example.org"),
    )

    connection = Connection("www.example.com")

    connection.transition(
        ConnectionState.DNS_RESOLVED,
        "DNS resolution returned an IP address.",
    )
    connection.transition(
        ConnectionState.TCP_CONNECTED,
        "TCP three-way handshake completed.",
    )

    simulator.negotiate(
        connection,
        [TLSVersion.TLS_1_2, TLSVersion.TLS_1_3],
        [
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ],
        certificate,
    )

    print(f"Final state: {connection.state.value}")
    print(f"TLS version: {connection.negotiated_tls}")
    print(f"Cipher: {connection.negotiated_cipher}")


def demonstrate_certificate_failures() -> None:
    print("\n=== CERTIFICATE VALIDATION TESTS ===")

    now = datetime.now(timezone.utc)

    cases = [
        (
            "Expired certificate",
            Certificate(
                "CN=example.com", "Trusted CA", "example.com", "001",
                datetime(2020, 1, 1, tzinfo=timezone.utc),
                datetime(2021, 1, 1, tzinfo=timezone.utc),
                True,
            ),
            "example.com",
        ),
        (
            "Untrusted issuer",
            Certificate(
                "CN=example.com", "Unknown CA", "example.com", "002",
                datetime(2025, 1, 1, tzinfo=timezone.utc),
                datetime(2028, 1, 1, tzinfo=timezone.utc),
                False,
            ),
            "example.com",
        ),
        (
            "Hostname mismatch",
            Certificate(
                "CN=other.com", "Trusted CA", "other.com", "003",
                datetime(2025, 1, 1, tzinfo=timezone.utc),
                datetime(2028, 1, 1, tzinfo=timezone.utc),
                True,
            ),
            "example.com",
        ),
    ]

    for label, certificate, hostname in cases:
        try:
            certificate.validate(hostname)
            print(f"{label}: ACCEPTED")
        except SecurityError as exc:
            print(f"{label}: REJECTED ({exc})")

    assert now.tzinfo is not None


def inspect_live_https(hostname: str, port: int = 443, timeout: float = 5.0) -> None:
    """
    Connect using the system trust store and strict hostname verification.
    No insecure certificate-verification fallback is permitted.
    """
    print(f"\n=== LIVE HTTPS INSPECTION: {hostname} ===")

    if not hostname or len(hostname) > 253:
        raise ValueError("Invalid hostname length.")

    if any(ch in hostname for ch in "/:@?#"):
        raise ValueError("Supply a hostname, not a URL or network path.")

    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    started = time.perf_counter()

    try:
        with socket.create_connection(
            (hostname, port), timeout=timeout
        ) as raw_socket:
            print(f"TCP connected to {raw_socket.getpeername()}")

            with context.wrap_socket(
                raw_socket,
                server_hostname=hostname,
            ) as secure_socket:
                elapsed = (time.perf_counter() - started) * 1000
                certificate = secure_socket.getpeercert()
                der_certificate = secure_socket.getpeercert(binary_form=True)

                fingerprint = hashlib.sha256(
                    der_certificate
                ).hexdigest()

                print(f"TLS version: {secure_socket.version()}")
                print(f"Cipher suite: {secure_socket.cipher()}")
                print(f"Peer certificate: {certificate.get('subject')}")
                print(f"Issuer: {certificate.get('issuer')}")
                print(f"SHA-256 fingerprint: {fingerprint}")
                print(f"Negotiation time: {elapsed:.2f} ms")
                print("Certificate verification: PASSED")

                request = (
                    f"HEAD / HTTP/1.1\r\n"
                    f"Host: {hostname}\r\n"
                    f"Connection: close\r\n"
                    f"User-Agent: SecureConnectionInspector/1.0\r\n\r\n"
                )

                secure_socket.sendall(request.encode("ascii"))
                response = secure_socket.recv(4096)

                status_line = response.split(b"\r\n", 1)[0]
                print(f"HTTP response: {status_line.decode('ascii', errors='replace')}")

    except ssl.SSLCertVerificationError as exc:
        print(f"CERTIFICATE VERIFICATION FAILED: {exc}")
        raise
    except (socket.timeout, socket.gaierror, ConnectionError, OSError) as exc:
        print(f"CONNECTION FAILED: {exc}")
        raise


def run_tests() -> None:
    assert host_matches("example.com", "example.com")
    assert host_matches("*.example.com", "shop.example.com")
    assert not host_matches("*.example.com", "example.com")
    assert not host_matches("*.example.com", "a.b.example.com")

    print("\nAll local validation assertions passed.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Secure website connection and TLS demonstration."
    )
    parser.add_argument(
        "--live",
        metavar="HOSTNAME",
        help="Inspect a real HTTPS website using certificate verification.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Live connection timeout in seconds.",
    )
    args = parser.parse_args()

    if args.timeout <= 0 or args.timeout > 60:
        parser.error("Timeout must be greater than 0 and at most 60 seconds.")

    try:
        run_tests()
        demonstrate_handshake()
        demonstrate_certificate_failures()

        if args.live:
            inspect_live_https(args.live, timeout=args.timeout)

        return 0

    except (ValueError, SecurityError, OSError, ssl.SSLError) as exc:
        print(f"Execution error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
