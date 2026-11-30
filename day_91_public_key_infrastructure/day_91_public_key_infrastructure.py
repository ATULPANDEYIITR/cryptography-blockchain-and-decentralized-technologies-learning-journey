#!/usr/bin/env python3
"""
Public Key Infrastructure (PKI)
Educational implementation of certificate authorities, RSA signatures,
certificate issuance, certificate-chain validation, revocation, and auditing.

Requirements: Python 3.10+
Dependencies: Python standard library only.

Security note:
This implementation uses a small educational RSA construction to demonstrate
PKI workflows. It is NOT suitable for production cryptography.
Production systems must use audited cryptographic libraries and X.509.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import time
from dataclasses import dataclass, asdict
from enum import Enum
from typing import Optional


class PKIError(Exception):
    """Base exception for PKI operations."""


class ValidationError(PKIError):
    pass


class RevokedCertificateError(ValidationError):
    pass


class CertificateStatus(Enum):
    VALID = "valid"
    REVOKED = "revoked"
    EXPIRED = "expired"
    SUSPENDED = "suspended"


class CertificateType(Enum):
    ROOT_CA = "root_ca"
    INTERMEDIATE_CA = "intermediate_ca"
    SERVER = "server"
    CLIENT = "client"
    CODE_SIGNING = "code_signing"


def is_prime(number: int) -> bool:
    if number < 2:
        return False
    for divisor in range(2, math.isqrt(number) + 1):
        if number % divisor == 0:
            return False
    return True


def modular_inverse(value: int, modulus: int) -> int:
    gcd, x, _ = extended_gcd(value, modulus)
    if gcd != 1:
        raise ValueError("Modular inverse does not exist")
    return x % modulus


def extended_gcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    return gcd, y1, x1 - (a // b) * y1


@dataclass(frozen=True)
class RSAKeyPair:
    public_exponent: int
    modulus: int
    private_exponent: int

    def sign(self, message: bytes) -> int:
        digest = int.from_bytes(
            hashlib.sha256(message).digest(), "big"
        ) % self.modulus
        return pow(digest, self.private_exponent, self.modulus)

    def verify(self, message: bytes, signature: int) -> bool:
        digest = int.from_bytes(
            hashlib.sha256(message).digest(), "big"
        ) % self.modulus
        return pow(signature, self.public_exponent, self.modulus) == digest


def generate_educational_rsa() -> RSAKeyPair:
    """Generate a deliberately small RSA key for demonstration."""
    primes = [p for p in range(101, 1000) if is_prime(p)]

    while True:
        p, q = secrets.SystemRandom().sample(primes, 2)
        modulus = p * q
        phi = (p - 1) * (q - 1)
        public_exponent = 65537

        if math.gcd(public_exponent, phi) == 1:
            private_exponent = modular_inverse(public_exponent, phi)
            return RSAKeyPair(
                public_exponent,
                modulus,
                private_exponent,
            )


@dataclass
class Certificate:
    serial_number: str
    subject: str
    issuer: str
    certificate_type: CertificateType
    public_exponent: int
    modulus: int
    not_before: float
    not_after: float
    signature: int
    is_ca: bool
    path_length: Optional[int] = None

    def unsigned_data(self) -> bytes:
        data = {
            "serial_number": self.serial_number,
            "subject": self.subject,
            "issuer": self.issuer,
            "certificate_type": self.certificate_type.value,
            "public_exponent": self.public_exponent,
            "modulus": self.modulus,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "is_ca": self.is_ca,
            "path_length": self.path_length,
        }
        return json.dumps(
            data, sort_keys=True, separators=(",", ":")
        ).encode()

    def fingerprint(self) -> str:
        return hashlib.sha256(
            self.unsigned_data() + str(self.signature).encode()
        ).hexdigest()


class CertificateAuthority:
    def __init__(
        self,
        name: str,
        certificate_type: CertificateType,
        parent: Optional["CertificateAuthority"] = None,
        validity_days: int = 3650,
        path_length: Optional[int] = None,
    ):
        if not name.strip():
            raise ValueError("CA name cannot be empty")

        if certificate_type not in {
            CertificateType.ROOT_CA,
            CertificateType.INTERMEDIATE_CA,
        }:
            raise ValueError("Invalid CA certificate type")

        if certificate_type == CertificateType.ROOT_CA and parent:
            raise ValueError("Root CA cannot have a parent")

        if certificate_type == CertificateType.INTERMEDIATE_CA and not parent:
            raise ValueError("Intermediate CA requires a parent")

        if validity_days <= 0:
            raise ValueError("Validity must be positive")

        self.name = name
        self.key_pair = generate_educational_rsa()
        self.parent = parent
        self.revoked_serials: dict[str, str] = {}
        self.issued: dict[str, Certificate] = {}

        issuer = parent.name if parent else name
        signer = parent.key_pair if parent else self.key_pair

        certificate_type_for_subject = certificate_type

        now = time.time()
        certificate = Certificate(
            serial_number=secrets.token_hex(12),
            subject=name,
            issuer=issuer,
            certificate_type=certificate_type_for_subject,
            public_exponent=self.key_pair.public_exponent,
            modulus=self.key_pair.modulus,
            not_before=now,
            not_after=now + validity_days * 86400,
            signature=0,
            is_ca=True,
            path_length=path_length,
        )

        certificate.signature = signer.sign(certificate.unsigned_data())
        self.certificate = certificate

        if parent:
            parent.issued[certificate.serial_number] = certificate

    def issue_certificate(
        self,
        subject: str,
        certificate_type: CertificateType,
        validity_days: int = 365,
        key_pair: Optional[RSAKeyPair] = None,
    ) -> tuple[Certificate, RSAKeyPair]:

        if not subject.strip():
            raise ValueError("Subject cannot be empty")

        if certificate_type in {
            CertificateType.ROOT_CA,
            CertificateType.INTERMEDIATE_CA,
        }:
            raise ValueError("Use a dedicated CA creation workflow")

        if validity_days <= 0:
            raise ValueError("Validity must be positive")

        if self.parent and self.parent.certificate.path_length is not None:
            remaining = self.parent.certificate.path_length
            if remaining < 0:
                raise ValidationError("CA path-length constraint violated")

        key_pair = key_pair or generate_educational_rsa()
        now = time.time()

        certificate = Certificate(
            serial_number=secrets.token_hex(12),
            subject=subject,
            issuer=self.name,
            certificate_type=certificate_type,
            public_exponent=key_pair.public_exponent,
            modulus=key_pair.modulus,
            not_before=now,
            not_after=now + validity_days * 86400,
            signature=0,
            is_ca=False,
        )

        certificate.signature = self.key_pair.sign(
            certificate.unsigned_data()
        )

        self.issued[certificate.serial_number] = certificate
        return certificate, key_pair

    def revoke(self, certificate: Certificate, reason: str):
        if certificate.serial_number not in self.issued:
            raise ValidationError("Certificate was not issued by this CA")

        if certificate.serial_number in self.revoked_serials:
            raise ValidationError("Certificate already revoked")

        self.revoked_serials[certificate.serial_number] = reason

    def is_revoked(self, serial_number: str) -> bool:
        return serial_number in self.revoked_serials


class PKIValidator:
    def __init__(self, trusted_roots: list[CertificateAuthority]):
        self.trusted_roots = {
            ca.name: ca for ca in trusted_roots
        }

    def validate_signature(
        self,
        certificate: Certificate,
        issuer_key: RSAKeyPair,
    ) -> bool:
        return issuer_key.verify(
            certificate.unsigned_data(),
            certificate.signature,
        )

    def validate(
        self,
        certificate: Certificate,
        issuer: CertificateAuthority,
        current_time: Optional[float] = None,
    ) -> bool:

        current_time = current_time or time.time()

        if certificate.subject == "":
            raise ValidationError("Missing certificate subject")

        if current_time < certificate.not_before:
            raise ValidationError("Certificate is not yet valid")

        if current_time > certificate.not_after:
            raise ValidationError("Certificate has expired")

        if certificate.issuer != issuer.name:
            raise ValidationError("Issuer mismatch")

        if issuer.is_revoked(certificate.serial_number):
            raise RevokedCertificateError("Certificate is revoked")

        if not self.validate_signature(certificate, issuer.key_pair):
            raise ValidationError("Invalid certificate signature")

        if issuer.name not in self.trusted_roots:
            raise ValidationError("Issuer is not a trusted root")

        if issuer.parent is not None:
            raise ValidationError(
                "This validator expects a directly trusted issuer"
            )

        if certificate.is_ca and certificate.path_length is not None:
            if certificate.path_length < 0:
                raise ValidationError("Invalid path-length constraint")

        return True


class CertificateRegistry:
    """Maintains certificate inventory and audit events."""

    def __init__(self):
        self.certificates: dict[str, Certificate] = {}
        self.audit_log: list[dict] = []

    def register(self, certificate: Certificate):
        if certificate.serial_number in self.certificates:
            raise PKIError("Duplicate certificate serial number")

        self.certificates[certificate.serial_number] = certificate
        self._audit("REGISTER", certificate.serial_number)

    def get(self, serial_number: str) -> Certificate:
        try:
            return self.certificates[serial_number]
        except KeyError:
            raise PKIError("Certificate not found") from None

    def _audit(self, action: str, serial: str):
        self.audit_log.append({
            "timestamp": time.time(),
            "action": action,
            "serial_number": serial,
        })

    def report(self):
        return {
            "total": len(self.certificates),
            "certificate_types": {
                item.value: sum(
                    cert.certificate_type == item
                    for cert in self.certificates.values()
                )
                for item in CertificateType
            },
        }


def demonstrate_pki():
    print("PUBLIC KEY INFRASTRUCTURE DEMONSTRATION")
    print("=" * 55)

    root = CertificateAuthority(
        "Example Root CA",
        CertificateType.ROOT_CA,
        validity_days=3650,
        path_length=1,
    )

    certificate, private_key = root.issue_certificate(
        "api.example.org",
        CertificateType.SERVER,
        validity_days=365,
    )

    registry = CertificateRegistry()
    registry.register(certificate)

    validator = PKIValidator([root])

    print("\n1. Certificate issuance")
    print("Subject:", certificate.subject)
    print("Issuer:", certificate.issuer)
    print("Serial:", certificate.serial_number)
    print("SHA-256 fingerprint:", certificate.fingerprint())

    print("\n2. Certificate validation")
    print("Valid:", validator.validate(certificate, root))

    print("\n3. Digital signature")
    message = b"Authenticated PKI transaction"
    signature = private_key.sign(message)

    print("Signature verified:", private_key.verify(message, signature))
    print(
        "Tampered message rejected:",
        not private_key.verify(b"Modified transaction", signature),
    )

    print("\n4. Certificate revocation")
    root.revoke(certificate, "KEY_COMPROMISE")

    try:
        validator.validate(certificate, root)
    except RevokedCertificateError as error:
        print("Revocation detected:", error)

    print("\n5. Certificate inventory")
    print(json.dumps(registry.report(), indent=2))

    print("\n6. Audit log")
    print(json.dumps(registry.audit_log, indent=2))

    print("\n7. Expiration edge case")
    try:
        validator.validate(
            certificate,
            root,
            current_time=certificate.not_after + 1,
        )
    except ValidationError as error:
        print("Expected failure:", error)


if __name__ == "__main__":
    demonstrate_pki()
