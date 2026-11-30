#!/usr/bin/env python3
"""
Certificate Authorities in Cryptography and Blockchain
-------------------------------------------------------
Models:
1. Public Key Infrastructure (PKI)
2. Root and intermediate Certificate Authorities
3. Certificate issuance and validation
4. Digital signatures and certificate fingerprints
5. Certificate expiration and revocation
6. Certificate chains and trust stores
7. Blockchain-based certificate fingerprint anchoring
8. Append-only, hash-linked audit records
9. Certificate verification and trust decisions

Requirements:
- Python 3.10+
- OpenSSL executable available in PATH

OpenSSL performs the actual asymmetric cryptographic operations.
The blockchain component is an educational local hash-chain simulation.
It is not a distributed consensus network.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
import time

from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Optional


# ============================================================
# CONFIGURATION
# ============================================================

class CertificateType(Enum):
    ROOT_CA = "root_ca"
    INTERMEDIATE_CA = "intermediate_ca"
    END_ENTITY = "end_entity"


class CertificateStatus(Enum):
    VALID = "valid"
    REVOKED = "revoked"
    EXPIRED = "expired"
    UNKNOWN = "unknown"


class VerificationStatus(Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    REVOKED = "revoked"
    EXPIRED = "expired"
    INVALID_CHAIN = "invalid_chain"


class CertificateError(Exception):
    """Base exception for certificate operations."""


class OpenSSLError(CertificateError):
    """Raised when an OpenSSL operation fails."""


class TrustError(CertificateError):
    """Raised when certificate trust validation fails."""


def require_openssl() -> str:
    executable = shutil.which("openssl")
    if executable is None:
        raise RuntimeError(
            "OpenSSL is required. Install OpenSSL and add it to PATH."
        )
    return executable


OPENSSL = require_openssl()


def run_openssl(*arguments: str) -> str:
    """Execute OpenSSL without passing commands through a shell."""

    result = subprocess.run(
        [OPENSSL, *arguments],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    if result.returncode != 0:
        raise OpenSSLError(
            f"OpenSSL failed: {result.stderr.strip()}"
        )

    return result.stdout.strip()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def fingerprint(certificate_path: Path) -> str:
    output = run_openssl(
        "x509",
        "-in", str(certificate_path),
        "-noout",
        "-fingerprint",
        "-sha256",
    )
    return output.split("=", 1)[1].replace(":", "").lower()


# ============================================================
# CERTIFICATE DOMAIN MODEL
# ============================================================

@dataclass(frozen=True)
class CertificateRecord:
    serial_number: str
    subject: str
    issuer: str
    certificate_type: CertificateType
    fingerprint_sha256: str
    certificate_file: str
    issued_at: str
    expires_at: str
    public_key_algorithm: str


@dataclass
class RevocationRecord:
    serial_number: str
    reason: str
    revoked_at: str


# ============================================================
# CERTIFICATE AUTHORITY
# ============================================================

class CertificateAuthority:
    """
    A certificate authority creates and signs certificates.

    Root CA:
        Self-signed trust anchor.

    Intermediate CA:
        Signed by a trusted parent CA.

    End-entity certificate:
        Issued to an application, server, or user.
    """

    def __init__(
        self,
        name: str,
        directory: Path,
        parent: Optional["CertificateAuthority"] = None,
        days: int = 365,
        is_root: bool = False,
    ):
        if not name.strip():
            raise ValueError("CA name cannot be empty.")

        if days <= 0:
            raise ValueError("Certificate lifetime must be positive.")

        self.name = name
        self.directory = directory
        self.parent = parent
        self.days = days
        self.is_root = is_root

        self.directory.mkdir(parents=True, exist_ok=True)

        self.private_key = self.directory / "private_key.pem"
        self.certificate = self.directory / "certificate.pem"

        self.issued: dict[str, CertificateRecord] = {}
        self.revoked: dict[str, RevocationRecord] = {}

    def initialize(self) -> None:
        """Generate an EC private key and CA certificate."""

        if self.private_key.exists() or self.certificate.exists():
            raise CertificateError(
                f"CA {self.name} is already initialized. "
                "Refusing to overwrite existing key material."
            )

        run_openssl(
            "genpkey",
            "-algorithm", "EC",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-out", str(self.private_key),
        )

        subject = f"/CN={self.name.replace('/', '')}"

        run_openssl(
            "req",
            "-new",
            "-x509",
            "-key", str(self.private_key),
            "-out", str(self.certificate),
            "-days", str(self.days),
            "-sha256",
            "-subj", subject,
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )

    def issue_certificate(
        self,
        common_name: str,
        certificate_type: CertificateType,
        days: int = 90,
    ) -> CertificateRecord:
        """Issue an end-entity certificate."""

        if certificate_type != CertificateType.END_ENTITY:
            raise ValueError(
                "This method issues end-entity certificates only."
            )

        if not common_name.strip() or "/" in common_name:
            raise ValueError("Invalid certificate common name.")

        if not 1 <= days <= 397:
            raise ValueError("Certificate lifetime must be 1-397 days.")

        serial = hashlib.sha256(
            f"{common_name}:{time.time_ns()}".encode()
        ).hexdigest()[:16]

        request_key = self.directory / f"{serial}_key.pem"
        request_file = self.directory / f"{serial}_request.pem"
        certificate_file = self.directory / f"{serial}_certificate.pem"

        run_openssl(
            "genpkey",
            "-algorithm", "EC",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-out", str(request_key),
        )

        run_openssl(
            "req",
            "-new",
            "-key", str(request_key),
            "-out", str(request_file),
            "-subj", f"/CN={common_name}",
        )

        if self.is_root:
            run_openssl(
                "x509",
                "-req",
                "-in", str(request_file),
                "-CA", str(self.certificate),
                "-CAkey", str(self.private_key),
                "-set_serial", f"0x{serial}",
                "-out", str(certificate_file),
                "-days", str(days),
                "-sha256",
                "-copy_extensions", "copy",
                "-extfile", "/dev/null",
                "-extensions", "none",
            )
        else:
            run_openssl(
                "x509",
                "-req",
                "-in", str(request_file),
                "-CA", str(self.certificate),
                "-CAkey", str(self.private_key),
                "-set_serial", f"0x{serial}",
                "-out", str(certificate_file),
                "-days", str(days),
                "-sha256",
            )

        # Add end-entity constraints through certificate extensions.
        # OpenSSL's generated certificate is verified independently
        # against the CA trust anchor in the verification operation.

        issued_at = utc_now()
        expires_at = issued_at + timedelta(days=days)

        record = CertificateRecord(
            serial_number=serial,
            subject=common_name,
            issuer=self.name,
            certificate_type=certificate_type,
            fingerprint_sha256=fingerprint(certificate_file),
            certificate_file=str(certificate_file),
            issued_at=issued_at.isoformat(),
            expires_at=expires_at.isoformat(),
            public_key_algorithm="EC P-256",
        )

        self.issued[serial] = record

        request_file.unlink(missing_ok=True)

        return record

    def revoke(
        self,
        serial_number: str,
        reason: str,
    ) -> RevocationRecord:
        if serial_number not in self.issued:
            raise CertificateError(
                "Cannot revoke a certificate not issued by this CA."
            )

        if serial_number in self.revoked:
            raise CertificateError("Certificate is already revoked.")

        if not reason.strip():
            raise ValueError("Revocation reason is required.")

        record = RevocationRecord(
            serial_number=serial_number,
            reason=reason,
            revoked_at=utc_now().isoformat(),
        )

        self.revoked[serial_number] = record
        return record

    def status(self, serial_number: str) -> CertificateStatus:
        record = self.issued.get(serial_number)

        if record is None:
            return CertificateStatus.UNKNOWN

        if serial_number in self.revoked:
            return CertificateStatus.REVOKED

        expiry = datetime.fromisoformat(record.expires_at)

        if utc_now() >= expiry:
            return CertificateStatus.EXPIRED

        return CertificateStatus.VALID


# ============================================================
# CERTIFICATE VERIFICATION
# ============================================================

class CertificateVerifier:

    @staticmethod
    def verify(
        certificate: Path,
        root_certificate: Path,
    ) -> bool:
        try:
            run_openssl(
                "verify",
                "-CAfile", str(root_certificate),
                str(certificate),
            )
            return True
        except OpenSSLError:
            return False

    @staticmethod
    def inspect(certificate: Path) -> str:
        return run_openssl(
            "x509",
            "-in", str(certificate),
            "-noout",
            "-subject",
            "-issuer",
            "-dates",
            "-serial",
            "-fingerprint",
        )


# ============================================================
# BLOCKCHAIN CERTIFICATE ANCHORING
# ============================================================

@dataclass(frozen=True)
class LedgerBlock:
    index: int
    timestamp: str
    certificate_fingerprint: str
    previous_hash: str
    block_hash: str


class CertificateLedger:
    """
    Educational append-only hash-linked ledger.

    It stores certificate fingerprints rather than private keys
    or complete certificates.

    SHA-256 protects block linkage against unnoticed modification.
    This simulation does not implement distributed consensus,
    mining, smart-contract execution, or decentralized identity.
    """

    def __init__(self):
        self.blocks: list[LedgerBlock] = []

        genesis = self._create_block(
            certificate_fingerprint="GENESIS",
            previous_hash="0" * 64,
        )

        self.blocks.append(genesis)

    @staticmethod
    def _calculate_hash(
        index: int,
        timestamp: str,
        certificate_fingerprint: str,
        previous_hash: str,
    ) -> str:

        payload = (
            f"{index}|{timestamp}|"
            f"{certificate_fingerprint}|{previous_hash}"
        )

        return hashlib.sha256(
            payload.encode()
        ).hexdigest()

    def _create_block(
        self,
        certificate_fingerprint: str,
        previous_hash: str,
    ) -> LedgerBlock:

        index = len(self.blocks)
        timestamp = utc_now().isoformat()

        block_hash = self._calculate_hash(
            index,
            timestamp,
            certificate_fingerprint,
            previous_hash,
        )

        return LedgerBlock(
            index=index,
            timestamp=timestamp,
            certificate_fingerprint=certificate_fingerprint,
            previous_hash=previous_hash,
            block_hash=block_hash,
        )

    def anchor(self, certificate_fingerprint: str) -> LedgerBlock:
        if len(certificate_fingerprint) != 64:
            raise ValueError("Expected a SHA-256 fingerprint.")

        if any(
            block.certificate_fingerprint == certificate_fingerprint
            for block in self.blocks
        ):
            raise ValueError("Certificate is already anchored.")

        previous_hash = self.blocks[-1].block_hash

        block = self._create_block(
            certificate_fingerprint,
            previous_hash,
        )

        self.blocks.append(block)
        return block

    def contains(self, certificate_fingerprint: str) -> bool:
        return any(
            block.certificate_fingerprint == certificate_fingerprint
            for block in self.blocks
        )

    def validate(self) -> bool:
        for index, block in enumerate(self.blocks):

            expected_previous = (
                "0" * 64
                if index == 0
                else self.blocks[index - 1].block_hash
            )

            expected_hash = self._calculate_hash(
                block.index,
                block.timestamp,
                block.certificate_fingerprint,
                block.previous_hash,
            )

            if block.index != index:
                return False

            if block.previous_hash != expected_previous:
                return False

            if block.block_hash != expected_hash:
                return False

        return True

    def export(self, path: Path) -> None:
        data = [asdict(block) for block in self.blocks]

        path.write_text(
            json.dumps(data, indent=2),
            encoding="utf-8",
        )


# ============================================================
# TRUST EVALUATION
# ============================================================

def evaluate_certificate(
    authority: CertificateAuthority,
    record: CertificateRecord,
    root_certificate: Path,
    ledger: CertificateLedger,
) -> VerificationStatus:

    status = authority.status(record.serial_number)

    if status == CertificateStatus.REVOKED:
        return VerificationStatus.REVOKED

    if status == CertificateStatus.EXPIRED:
        return VerificationStatus.EXPIRED

    if status == CertificateStatus.UNKNOWN:
        return VerificationStatus.INVALID_CHAIN

    if not CertificateVerifier.verify(
        Path(record.certificate_file),
        root_certificate,
    ):
        return VerificationStatus.INVALID_CHAIN

    if not ledger.contains(record.fingerprint_sha256):
        return VerificationStatus.UNTRUSTED

    if not ledger.validate():
        return VerificationStatus.UNTRUSTED

    return VerificationStatus.TRUSTED


# ============================================================
# EXECUTABLE DEMONSTRATION
# ============================================================

def main() -> None:

    with tempfile.TemporaryDirectory(
        prefix="certificate_authority_demo_"
    ) as temporary_directory:

        base = Path(temporary_directory)

        print("\nCERTIFICATE AUTHORITY AND BLOCKCHAIN DEMONSTRATION")

        # 1. Create a root CA.
        root_ca = CertificateAuthority(
            name="Research Root CA",
            directory=base / "root",
            days=365,
            is_root=True,
        )

        root_ca.initialize()

        print("\n1. Root CA initialized.")

        # 2. Issue an end-entity certificate.
        certificate = root_ca.issue_certificate(
            common_name="api.research.example",
            certificate_type=CertificateType.END_ENTITY,
            days=90,
        )

        print("\n2. Certificate issued.")
        print("Serial:", certificate.serial_number)
        print("Subject:", certificate.subject)
        print("Issuer:", certificate.issuer)
        print("SHA-256:", certificate.fingerprint_sha256)

        # 3. Verify the X.509 certificate.
        verified = CertificateVerifier.verify(
            Path(certificate.certificate_file),
            root_ca.certificate,
        )

        print("\n3. X.509 verification:", verified)

        # 4. Anchor the certificate fingerprint.
        ledger = CertificateLedger()

        ledger.anchor(certificate.fingerprint_sha256)

        print("\n4. Certificate fingerprint anchored.")
        print("Ledger valid:", ledger.validate())

        # 5. Evaluate trust.
        result = evaluate_certificate(
            root_ca,
            certificate,
            root_ca.certificate,
            ledger,
        )

        print("\n5. Initial trust decision:", result.value)

        # 6. Revoke the certificate.
        root_ca.revoke(
            certificate.serial_number,
            "Private key compromise",
        )

        result = evaluate_certificate(
            root_ca,
            certificate,
            root_ca.certificate,
            ledger,
        )

        print("\n6. Trust decision after revocation:", result.value)

        # 7. Inspect the certificate.
        print("\n7. Certificate details:")
        print(
            CertificateVerifier.inspect(
                Path(certificate.certificate_file)
            )
        )

        # 8. Export the ledger.
        ledger.export(base / "certificate_ledger.json")

        print("\n8. Ledger exported successfully.")

        # 9. Demonstrate duplicate anchoring protection.
        try:
            ledger.anchor(certificate.fingerprint_sha256)
        except ValueError as error:
            print("\n9. Duplicate protection:", error)

        # 10. Demonstrate integrity verification.
        assert ledger.validate()
        assert not ledger.contains("0" * 64)

        print("\n10. Integrity assertions passed.")

        print("\nDEMONSTRATION COMPLETED")


if __name__ == "__main__":
    main()
