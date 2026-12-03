#!/usr/bin/env python3
"""
Secure Communication Protocol Simulator

Demonstrates:
- Pre-shared key authentication
- HMAC-SHA256 message integrity
- Sequence-based replay protection
- Message expiration
- Secure session management
- Key rotation
- Audit logging
- Input validation
- Tamper and replay detection

Security boundary:
HMAC provides authentication and integrity, not confidentiality.
Production communication should use TLS 1.3 and a vetted AEAD cipher.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

logger = logging.getLogger("secure_communication")


class CommunicationError(Exception):
    """Base protocol exception."""


class AuthenticationError(CommunicationError):
    """Message authentication failed."""


class ReplayError(CommunicationError):
    """Duplicate or out-of-order message."""


class ExpiredMessageError(CommunicationError):
    """Message exceeded its permitted lifetime."""


class ValidationError(CommunicationError):
    """Invalid protocol input."""


class SessionState(Enum):
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"


@dataclass(frozen=True)
class Message:
    session_id: str
    sequence: int
    timestamp: float
    sender: str
    recipient: str
    payload: str
    key_version: int
    signature: str


@dataclass
class Session:
    session_id: str
    sender: str
    recipient: str
    secret: bytes = field(repr=False)
    key_version: int = 1
    next_send_sequence: int = 1
    last_received_sequence: int = 0
    state: SessionState = SessionState.ACTIVE
    created_at: float = field(default_factory=time.time)


class SecureChannel:
    MAX_PAYLOAD_BYTES = 16_384
    MAX_CLOCK_SKEW = 300
    SESSION_LIFETIME = 3600

    def __init__(self, master_key: bytes):
        if len(master_key) < 32:
            raise ValidationError("Master key must contain at least 32 bytes.")

        self._master_key = master_key
        self.sessions: dict[str, Session] = {}
        self.audit_log: list[dict] = []

    def _derive_session_key(
        self,
        session_id: str,
        version: int
    ) -> bytes:
        context = f"secure-channel:{session_id}:{version}".encode()

        return hmac.new(
            self._master_key,
            context,
            hashlib.sha256
        ).digest()

    @staticmethod
    def _canonical_message(
        session_id: str,
        sequence: int,
        timestamp: float,
        sender: str,
        recipient: str,
        payload: str,
        key_version: int
    ) -> bytes:
        document = {
            "session_id": session_id,
            "sequence": sequence,
            "timestamp": timestamp,
            "sender": sender,
            "recipient": recipient,
            "payload": payload,
            "key_version": key_version
        }

        return json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False
        ).encode("utf-8")

    def _audit(self, event: str, session_id: str, detail: str):
        self.audit_log.append({
            "time": time.time(),
            "event": event,
            "session_id": session_id,
            "detail": detail
        })

    def create_session(
        self,
        sender: str,
        recipient: str
    ) -> Session:

        if not sender or not recipient or sender == recipient:
            raise ValidationError("Invalid communication endpoints.")

        session_id = secrets.token_hex(16)

        session = Session(
            session_id=session_id,
            sender=sender,
            recipient=recipient,
            secret=self._derive_session_key(session_id, 1)
        )

        self.sessions[session_id] = session

        self._audit("SESSION_CREATED", session_id, "Session established")

        return session

    def send(
        self,
        session_id: str,
        payload: str
    ) -> Message:

        session = self._get_active_session(session_id)

        if not isinstance(payload, str):
            raise ValidationError("Payload must be text.")

        if len(payload.encode("utf-8")) > self.MAX_PAYLOAD_BYTES:
            raise ValidationError("Payload exceeds permitted size.")

        timestamp = time.time()
        sequence = session.next_send_sequence

        canonical = self._canonical_message(
            session.session_id,
            sequence,
            timestamp,
            session.sender,
            session.recipient,
            payload,
            session.key_version
        )

        signature = hmac.new(
            session.secret,
            canonical,
            hashlib.sha256
        ).hexdigest()

        session.next_send_sequence += 1

        return Message(
            session_id=session.session_id,
            sequence=sequence,
            timestamp=timestamp,
            sender=session.sender,
            recipient=session.recipient,
            payload=payload,
            key_version=session.key_version,
            signature=signature
        )

    def receive(
        self,
        message: Message,
        expected_recipient: str
    ) -> str:

        session = self._get_active_session(message.session_id)

        if message.sender != session.sender:
            raise AuthenticationError("Unexpected sender.")

        if message.recipient != expected_recipient:
            raise AuthenticationError("Unexpected recipient.")

        if message.recipient != session.recipient:
            raise AuthenticationError("Recipient mismatch.")

        if message.key_version != session.key_version:
            raise AuthenticationError("Invalid key version.")

        if message.sequence != session.last_received_sequence + 1:
            raise ReplayError("Duplicate or out-of-order message.")

        if abs(time.time() - message.timestamp) > self.MAX_CLOCK_SKEW:
            raise ExpiredMessageError("Message timestamp outside permitted window.")

        if not isinstance(message.payload, str):
            raise ValidationError("Invalid payload.")

        if len(message.payload.encode("utf-8")) > self.MAX_PAYLOAD_BYTES:
            raise ValidationError("Payload exceeds permitted size.")

        canonical = self._canonical_message(
            message.session_id,
            message.sequence,
            message.timestamp,
            message.sender,
            message.recipient,
            message.payload,
            message.key_version
        )

        expected_signature = hmac.new(
            session.secret,
            canonical,
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(
            expected_signature,
            message.signature
        ):
            self._audit(
                "AUTHENTICATION_FAILED",
                message.session_id,
                "Invalid message authentication code"
            )
            raise AuthenticationError("Message integrity verification failed.")

        # Update replay state only after successful authentication.
        session.last_received_sequence = message.sequence

        self._audit(
            "MESSAGE_ACCEPTED",
            message.session_id,
            f"Sequence {message.sequence}"
        )

        return message.payload

    def rotate_key(self, session_id: str):
        session = self._get_active_session(session_id)

        session.key_version += 1
        session.secret = self._derive_session_key(
            session_id,
            session.key_version
        )

        session.next_send_sequence = 1
        session.last_received_sequence = 0

        self._audit(
            "KEY_ROTATED",
            session_id,
            f"Version {session.key_version}"
        )

    def revoke_session(self, session_id: str):
        session = self._get_active_session(session_id)
        session.state = SessionState.REVOKED

        self._audit("SESSION_REVOKED", session_id, "Access revoked")

    def _get_active_session(self, session_id: str) -> Session:
        session = self.sessions.get(session_id)

        if session is None:
            raise ValidationError("Unknown session.")

        if session.state != SessionState.ACTIVE:
            raise CommunicationError("Session is not active.")

        if time.time() - session.created_at > self.SESSION_LIFETIME:
            session.state = SessionState.EXPIRED
            raise ExpiredMessageError("Session lifetime exceeded.")

        return session


def run_tests():
    master_key = secrets.token_bytes(32)

    channel = SecureChannel(master_key)

    session = channel.create_session(
        "service-A",
        "service-B"
    )

    message = channel.send(
        session.session_id,
        "Transfer request: transaction 1042"
    )

    received = channel.receive(message, "service-B")

    assert received == "Transfer request: transaction 1042"

    print("[PASS] Authenticated message accepted.")

    try:
        channel.receive(message, "service-B")
    except ReplayError:
        print("[PASS] Replay attack rejected.")
    else:
        raise AssertionError("Replay attack was not detected.")

    original = channel.send(
        session.session_id,
        "Approve transaction"
    )

    tampered = Message(
        session_id=original.session_id,
        sequence=original.sequence,
        timestamp=original.timestamp,
        sender=original.sender,
        recipient=original.recipient,
        payload="Approve unauthorized transaction",
        key_version=original.key_version,
        signature=original.signature
    )

    try:
        channel.receive(tampered, "service-B")
    except AuthenticationError:
        print("[PASS] Tampered message rejected.")
    else:
        raise AssertionError("Tampering was not detected.")

    assert channel.receive(original, "service-B") == "Approve transaction"

    channel.rotate_key(session.session_id)

    rotated_message = channel.send(
        session.session_id,
        "Message after key rotation"
    )

    assert channel.receive(
        rotated_message,
        "service-B"
    ) == "Message after key rotation"

    print("[PASS] Key rotation completed.")

    channel.revoke_session(session.session_id)

    try:
        channel.send(session.session_id, "Unauthorized")
    except CommunicationError:
        print("[PASS] Revoked session rejected.")
    else:
        raise AssertionError("Revoked session remained active.")

    print("\nAudit events:")

    for event in channel.audit_log:
        print(
            event["event"],
            event["session_id"],
            event["detail"]
        )


if __name__ == "__main__":
    run_tests()
