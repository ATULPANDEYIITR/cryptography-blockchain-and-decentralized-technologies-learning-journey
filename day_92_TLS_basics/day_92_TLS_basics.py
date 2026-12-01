
#!/usr/bin/env python3
"""
TLS Basics: Transport Layer Security
Demonstrates TLS configuration, certificate validation, handshake
simulation, secure communication policies, and live endpoint inspection.
"""

from __future__ import annotations

import argparse
import socket
import ssl
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class TLSVersion(Enum):
    TLS_1_2 = "TLSv1.2"
    TLS_1_3 = "TLSv1.3"


class HandshakeState(Enum):
    INITIAL = "INITIAL"
    CLIENT_HELLO = "CLIENT_HELLO"
    SERVER_HELLO = "SERVER_HELLO"
    CERTIFICATE_VALIDATED = "CERTIFICATE_VALIDATED"
    KEY_ESTABLISHED = "KEY_ESTABLISHED"
    SECURE = "SECURE"
    FAILED = "FAILED"


class TLSException(Exception):
    """Base exception for TLS simulation errors."""


@dataclass(frozen=True)
class TLSConfig:
    minimum_version: TLSVersion = TLSVersion.TLS_1_2
    maximum_version: TLSVersion = TLSVersion.TLS_1_3
    verify_certificate: bool = True
    verify_hostname: bool = True
    require_sni: bool = True
    allowed_alpn: tuple[str, ...] = ("h2", "http/1.1")

    def validate(self) -> None:
        if self.minimum_version == TLSVersion.TLS_1_3:
            if self.maximum_version == TLSVersion.TLS_1_2:
                raise TLSException("Invalid TLS version range.")

        if not self.verify_certificate:
            raise TLSException("Certificate verification is mandatory.")

        if not self.verify_hostname:
            raise TLSException("Hostname verification is mandatory.")

        if not self.allowed_alpn:
            raise TLSException("At least one ALPN protocol is required.")


@dataclass
class Certificate:
    common_name: str
    san_names: list[str]
    issuer: str
    trusted: bool
    valid_from: datetime
    valid_until: datetime
    revoked: bool = False

    def validate(self, hostname: str) -> None:
        now = datetime.now(timezone.utc)

        if self.valid_from.tzinfo is None or self.valid_until.tzinfo is None:
            raise TLSException("Certificate dates must be timezone-aware.")

        if now < self.valid_from or now > self.valid_until:
            raise TLSException("Certificate is outside its validity period.")

        if not self.trusted:
            raise TLSException("Certificate chain is not trusted.")

        if self.revoked:
            raise TLSException("Certificate has been revoked.")

        # Simplified hostname matching. Production validation must use
        # standards-compliant certificate SAN matching.
        names = self.san_names or [self.common_name]

        if hostname not in names:
            raise TLSException("Hostname does not match certificate SAN.")


@dataclass
class TLSHandshake:
    hostname: str
    client_versions: set[TLSVersion]
    server_versions: set[TLSVersion]
    certificate: Certificate
    config: TLSConfig
    state: HandshakeState = HandshakeState.INITIAL
    negotiated_version: Optional[TLSVersion] = None
    transcript: list[str] = field(default_factory=list)

    def transition(self, state: HandshakeState, message: str) -> None:
        self.state = state
        self.transcript.append(f"{state.value}: {message}")

    def execute(self) -> TLSVersion:
        try:
            self.config.validate()

            self.transition(
                HandshakeState.CLIENT_HELLO,
                "Client sends supported TLS versions, cipher suites, "
                "key shares, SNI, and ALPN."
            )

            common = self.client_versions & self.server_versions

            if not common:
                raise TLSException("No mutually supported TLS version.")

            preference = {
                TLSVersion.TLS_1_3: 2,
                TLSVersion.TLS_1_2: 1,
            }

            selected = max(common, key=lambda item: preference[item])

            minimum = preference[self.config.minimum_version]
            maximum = preference[self.config.maximum_version]

            if not minimum <= preference[selected] <= maximum:
                raise TLSException("Negotiated version violates policy.")

            self.negotiated_version = selected

            self.transition(
                HandshakeState.SERVER_HELLO,
                f"Server selects {selected.value}."
            )

            self.certificate.validate(self.hostname)

            self.transition(
                HandshakeState.CERTIFICATE_VALIDATED,
                "Certificate trust, validity, revocation state, and "
                "hostname verified."
            )

            self.transition(
                HandshakeState.KEY_ESTABLISHED,
                "Authenticated key exchange establishes shared secrets."
            )

            self.transition(
                HandshakeState.SECURE,
                "Handshake complete. Protected application traffic permitted."
            )

            return selected

        except Exception as exc:
            self.transition(HandshakeState.FAILED, str(exc))
            raise TLSException(str(exc)) from exc


def create_secure_context() -> ssl.SSLContext:
    """Create a real certificate-verifying TLS client context."""

    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)

    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_3

    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    context.set_alpn_protocols(["h2", "http/1.1"])

    return context


def inspect_endpoint(hostname: str, port: int = 443, timeout: float = 5.0) -> None:
    """Perform a real TLS handshake using Python's SSL implementation."""

    if not hostname or len(hostname) > 253:
        raise ValueError("Invalid hostname.")

    if not 1 <= port <= 65535:
        raise ValueError("Invalid port.")

    context = create_secure_context()

    print(f"\nConnecting to {hostname}:{port}")

    with socket.create_connection((hostname, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=hostname) as secure:
            certificate = secure.getpeercert()

            print("TLS handshake successful")
            print("Protocol:", secure.version())
            print("Cipher:", secure.cipher())
            print("ALPN:", secure.selected_alpn_protocol())
            print("Certificate subject:", certificate.get("subject"))
            print("Certificate issuer:", certificate.get("issuer"))
            print("Certificate SAN:", certificate.get("subjectAltName"))


def demonstration() -> None:
    now = datetime.now(timezone.utc)

    certificate = Certificate(
        common_name="api.example.com",
        san_names=["api.example.com"],
        issuer="Example Trusted CA",
        trusted=True,
        valid_from=now.replace(year=now.year - 1),
        valid_until=now.replace(year=now.year + 1),
    )

    config = TLSConfig()

    handshake = TLSHandshake(
        hostname="api.example.com",
        client_versions={TLSVersion.TLS_1_2, TLSVersion.TLS_1_3},
        server_versions={TLSVersion.TLS_1_2, TLSVersion.TLS_1_3},
        certificate=certificate,
        config=config,
    )

    print("TLS Handshake Simulation")
    print("=" * 55)

    version = handshake.execute()

    for event in handshake.transcript:
        print(event)

    print("\nNegotiated version:", version.value)

    # Demonstrate rejection of an untrusted certificate.
    untrusted = Certificate(
        common_name="api.example.com",
        san_names=["api.example.com"],
        issuer="Unknown CA",
        trusted=False,
        valid_from=now.replace(year=now.year - 1),
        valid_until=now.replace(year=now.year + 1),
    )

    failed = TLSHandshake(
        hostname="api.example.com",
        client_versions={TLSVersion.TLS_1_3},
        server_versions={TLSVersion.TLS_1_3},
        certificate=untrusted,
        config=config,
    )

    try:
        failed.execute()
    except TLSException as exc:
        print("\nExpected security rejection:", exc)

    assert handshake.state == HandshakeState.SECURE
    assert failed.state == HandshakeState.FAILED

    print("\nAll simulation assertions passed.")


def main() -> None:
    parser = argparse.ArgumentParser(description="TLS fundamentals and diagnostics")
    parser.add_argument("--host", help="Inspect a real TLS endpoint.")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=5.0)

    args = parser.parse_args()

    try:
        if args.host:
            inspect_endpoint(args.host, args.port, args.timeout)
        else:
            demonstration()

    except (TLSException, ssl.SSLError, OSError, ValueError) as exc:
        print(f"TLS operation failed: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
