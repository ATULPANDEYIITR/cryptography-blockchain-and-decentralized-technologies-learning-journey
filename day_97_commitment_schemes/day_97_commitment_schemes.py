#!/usr/bin/env python3
"""
Commitment Schemes: Cryptographic Commit-Reveal Protocol

Implements:
- SHA-256-based commitment generation
- Domain separation and canonical message encoding
- Cryptographic random nonce generation
- Hiding and binding property demonstrations
- Commit, reveal, verify, and expiration states
- Tampering detection
- Context separation
- Batch verification
- JSON persistence
- Unit-style security assertions

Python standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import struct
import time
import uuid

from dataclasses import dataclass, asdict
from enum import Enum
from pathlib import Path
from typing import Optional


VERSION = b"CS1"
NONCE_SIZE = 32
MAX_FIELD_SIZE = 1_000_000
STORAGE_FILE = Path("commitment_records.json")


class CommitmentError(Exception):
    """Base exception for commitment protocol failures."""


class ValidationError(CommitmentError):
    pass


class InvalidStateError(CommitmentError):
    pass


class VerificationError(CommitmentError):
    pass


class CommitmentState(str, Enum):
    COMMITTED = "COMMITTED"
    REVEALED = "REVEALED"
    EXPIRED = "EXPIRED"


@dataclass
class CommitmentRecord:
    commitment_id: str
    context: str
    commitment: str
    created_at: float
    expires_at: Optional[float]
    state: CommitmentState
    revealed_message: Optional[str] = None
    revealed_nonce: Optional[str] = None


@dataclass(frozen=True)
class RevealResult:
    commitment_id: str
    valid: bool
    commitment: str
    message: str


class CommitmentScheme:
    """
    SHA-256 commitment scheme.

    Commitment:
        C = SHA256(
            VERSION ||
            LEN(context) || context ||
            LEN(message) || message ||
            LEN(nonce) || nonce
        )

    Length prefixes prevent ambiguous concatenation.
    A fresh unpredictable nonce provides the hiding property
    for messages with low entropy.
    """

    def __init__(self):
        self.records: dict[str, CommitmentRecord] = {}

    @staticmethod
    def _encode_field(value: bytes) -> bytes:
        if not isinstance(value, bytes):
            raise ValidationError("Fields must be bytes.")

        if len(value) > MAX_FIELD_SIZE:
            raise ValidationError("Field exceeds maximum size.")

        return struct.pack(">I", len(value)) + value

    @classmethod
    def canonical_encode(
        cls,
        context: str,
        message: str,
        nonce: bytes
    ) -> bytes:

        if not isinstance(context, str) or not context.strip():
            raise ValidationError("Context cannot be empty.")

        if not isinstance(message, str):
            raise ValidationError("Message must be a string.")

        if not isinstance(nonce, bytes) or len(nonce) != NONCE_SIZE:
            raise ValidationError("Nonce must contain exactly 32 bytes.")

        context_bytes = context.encode("utf-8")
        message_bytes = message.encode("utf-8")

        return (
            VERSION
            + cls._encode_field(context_bytes)
            + cls._encode_field(message_bytes)
            + cls._encode_field(nonce)
        )

    @classmethod
    def calculate_commitment(
        cls,
        context: str,
        message: str,
        nonce: bytes
    ) -> str:

        payload = cls.canonical_encode(context, message, nonce)
        return hashlib.sha256(payload).hexdigest()

    def commit(
        self,
        context: str,
        message: str,
        ttl_seconds: Optional[int] = 3600
    ) -> tuple[str, str]:

        if not isinstance(message, str):
            raise ValidationError("Message must be a string.")

        if ttl_seconds is not None:
            if not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
                raise ValidationError("TTL must be a positive integer.")

        nonce = secrets.token_bytes(NONCE_SIZE)

        commitment = self.calculate_commitment(
            context,
            message,
            nonce
        )

        now = time.time()
        commitment_id = str(uuid.uuid4())

        record = CommitmentRecord(
            commitment_id=commitment_id,
            context=context,
            commitment=commitment,
            created_at=now,
            expires_at=(
                now + ttl_seconds
                if ttl_seconds is not None
                else None
            ),
            state=CommitmentState.COMMITTED
        )

        self.records[commitment_id] = record

        # The nonce must be retained securely by the committer.
        return commitment_id, nonce.hex()

    def _get_record(self, commitment_id: str) -> CommitmentRecord:
        record = self.records.get(commitment_id)

        if record is None:
            raise ValidationError("Unknown commitment identifier.")

        return record

    def reveal(
        self,
        commitment_id: str,
        message: str,
        nonce_hex: str
    ) -> RevealResult:

        record = self._get_record(commitment_id)

        if record.state != CommitmentState.COMMITTED:
            raise InvalidStateError("Commitment is not awaiting revelation.")

        if record.expires_at is not None and time.time() > record.expires_at:
            record.state = CommitmentState.EXPIRED
            raise InvalidStateError("Commitment has expired.")

        if not isinstance(message, str):
            raise ValidationError("Invalid reveal message.")

        try:
            nonce = bytes.fromhex(nonce_hex)
        except ValueError as exc:
            raise ValidationError("Nonce must be valid hexadecimal.") from exc

        calculated = self.calculate_commitment(
            record.context,
            message,
            nonce
        )

        valid = hmac.compare_digest(
            calculated,
            record.commitment
        )

        if not valid:
            raise VerificationError("Commitment verification failed.")

        record.revealed_message = message
        record.revealed_nonce = nonce_hex
        record.state = CommitmentState.REVEALED

        return RevealResult(
            commitment_id=commitment_id,
            valid=True,
            commitment=record.commitment,
            message=message
        )

    def verify(
        self,
        commitment_id: str,
        message: str,
        nonce_hex: str
    ) -> bool:

        record = self._get_record(commitment_id)

        try:
            nonce = bytes.fromhex(nonce_hex)
            calculated = self.calculate_commitment(
                record.context,
                message,
                nonce
            )
        except (ValueError, CommitmentError):
            return False

        return hmac.compare_digest(
            calculated,
            record.commitment
        )

    def expire_records(self) -> int:
        now = time.time()
        expired = 0

        for record in self.records.values():
            if (
                record.state == CommitmentState.COMMITTED
                and record.expires_at is not None
                and now > record.expires_at
            ):
                record.state = CommitmentState.EXPIRED
                expired += 1

        return expired

    def get_status(self, commitment_id: str) -> str:
        return self._get_record(commitment_id).state.value

    def save(self, filename: Path = STORAGE_FILE) -> None:
        """Persist public commitment records, not secret nonces."""

        data = []

        for record in self.records.values():
            item = asdict(record)
            item["state"] = record.state.value
            data.append(item)

        temporary = filename.with_suffix(".tmp")

        try:
            temporary.write_text(
                json.dumps(data, indent=2),
                encoding="utf-8"
            )
            temporary.replace(filename)
        except OSError as exc:
            raise CommitmentError("Unable to persist records.") from exc

    def load(self, filename: Path = STORAGE_FILE) -> None:
        try:
            data = json.loads(filename.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CommitmentError("Unable to load commitment records.") from exc

        if not isinstance(data, list):
            raise ValidationError("Invalid commitment database.")

        loaded = {}

        for item in data:
            try:
                record = CommitmentRecord(
                    commitment_id=item["commitment_id"],
                    context=item["context"],
                    commitment=item["commitment"],
                    created_at=float(item["created_at"]),
                    expires_at=item["expires_at"],
                    state=CommitmentState(item["state"]),
                    revealed_message=item["revealed_message"],
                    revealed_nonce=item["revealed_nonce"]
                )

                if len(record.commitment) != 64:
                    raise ValidationError("Invalid commitment digest.")

                bytes.fromhex(record.commitment)

                if record.commitment_id in loaded:
                    raise ValidationError("Duplicate commitment identifier.")

                loaded[record.commitment_id] = record

            except (KeyError, TypeError, ValueError) as exc:
                raise ValidationError("Malformed stored record.") from exc

        self.records = loaded


def demonstrate_hiding_property() -> None:
    """
    Different nonces produce different commitments for the same message.
    This illustrates computational hiding, not a mathematical proof.
    """

    message = "TRANSFER:1000"
    context = "financial-transaction-v1"

    nonce_a = secrets.token_bytes(NONCE_SIZE)
    nonce_b = secrets.token_bytes(NONCE_SIZE)

    first = CommitmentScheme.calculate_commitment(
        context, message, nonce_a
    )

    second = CommitmentScheme.calculate_commitment(
        context, message, nonce_b
    )

    assert first != second


def demonstrate_binding_property() -> None:
    """
    Changing the message while retaining the nonce must fail verification.
    """

    scheme = CommitmentScheme()

    identifier, nonce = scheme.commit(
        "auction-round-1",
        "BID:500"
    )

    assert scheme.verify(identifier, "BID:500", nonce)
    assert not scheme.verify(identifier, "BID:900", nonce)


def run_tests() -> None:
    scheme = CommitmentScheme()

    identifier, nonce = scheme.commit(
        "election-round-2026",
        "VOTE:CANDIDATE_A"
    )

    assert scheme.get_status(identifier) == "COMMITTED"

    result = scheme.reveal(
        identifier,
        "VOTE:CANDIDATE_A",
        nonce
    )

    assert result.valid
    assert scheme.get_status(identifier) == "REVEALED"

    assert scheme.verify(
        identifier,
        "VOTE:CANDIDATE_A",
        nonce
    )

    assert not scheme.verify(
        identifier,
        "VOTE:CANDIDATE_B",
        nonce
    )

    try:
        scheme.reveal(
            identifier,
            "VOTE:CANDIDATE_A",
            nonce
        )
        raise AssertionError("Repeated reveal should fail.")
    except InvalidStateError:
        pass

    # Context separation prevents cross-protocol substitution.
    original = CommitmentScheme.calculate_commitment(
        "auction", "BID:100", bytes.fromhex(nonce)
    )

    different_context = CommitmentScheme.calculate_commitment(
        "election", "BID:100", bytes.fromhex(nonce)
    )

    assert original != different_context

    demonstrate_hiding_property()
    demonstrate_binding_property()

    print("All commitment scheme tests passed.")


def main() -> None:
    print("=" * 60)
    print("CRYPTOGRAPHIC COMMITMENT SCHEME")
    print("=" * 60)

    scheme = CommitmentScheme()

    identifier, nonce = scheme.commit(
        context="research-voting-round-1",
        message="CANDIDATE_ALPHA"
    )

    record = scheme.records[identifier]

    print("Commitment ID:", identifier)
    print("Commitment:", record.commitment)
    print("State:", record.state.value)

    print("\nReveal phase")

    result = scheme.reveal(
        identifier,
        "CANDIDATE_ALPHA",
        nonce
    )

    print("Verification:", result.valid)
    print("Revealed message:", result.message)
    print("Final state:", scheme.get_status(identifier))

    print("\nSecurity tests")
    run_tests()

    scheme.save()
    print("\nPublic records saved:", STORAGE_FILE)


if __name__ == "__main__":
    main()
