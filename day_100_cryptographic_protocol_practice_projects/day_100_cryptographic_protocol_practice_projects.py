#!/usr/bin/env python3
"""
Cryptographic Protocols Practice Project
=========================================
Implements an authenticated pre-shared-key handshake, HKDF-SHA256 key
derivation, mutual key confirmation, replay protection, authenticated
message records, and protocol auditing.

Security scope:
- Provides authentication and message integrity.
- Does not provide message confidentiality.
- Uses standard-library cryptographic primitives.
- Intended for protocol education and controlled testing.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import unittest

from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


PROTOCOL_NAME = "CPPP-PSK-1"
HASH_NAME = "sha256"
NONCE_SIZE = 32
KEY_SIZE = 32
MAX_RECORD_SIZE = 65536


class ProtocolError(Exception):
    """Base protocol exception."""


class AuthenticationError(ProtocolError):
    """Authentication or integrity verification failed."""


class ReplayError(ProtocolError):
    """A previously observed message was replayed."""


class StateError(ProtocolError):
    """An invalid protocol state transition was attempted."""


class ValidationError(ProtocolError):
    """Protocol input failed validation."""


class SessionState(Enum):
    NEW = "new"
    NEGOTIATING = "negotiating"
    ESTABLISHED = "established"
    CLOSED = "closed"
    FAILED = "failed"


def validate_identifier(value: str) -> str:
    if not isinstance(value, str):
        raise ValidationError("Identifier must be a string.")

    if not value or len(value) > 128:
        raise ValidationError("Invalid identifier length.")

    if not all(c.isalnum() or c in "-_." for c in value):
        raise ValidationError("Invalid identifier characters.")

    return value


def hkdf_sha256(
    input_key: bytes,
    salt: bytes,
    info: bytes,
    length: int = KEY_SIZE,
) -> bytes:
    """
    RFC 5869 HKDF using HMAC-SHA256.

    Extract:
        PRK = HMAC(salt, input_key)

    Expand:
        T(i) = HMAC(PRK, T(i-1) || info || counter)
    """
    if not input_key:
        raise ValidationError("Input key cannot be empty.")

    if not 1 <= length <= 255 * hashlib.sha256().digest_size:
        raise ValidationError("Invalid HKDF output length.")

    if not salt:
        salt = bytes(hashlib.sha256().digest_size)

    prk = hmac.new(salt, input_key, hashlib.sha256).digest()

    output = bytearray()
    previous = b""

    for counter in range(1, (length + 31) // 32 + 1):
        previous = hmac.new(
            prk,
            previous + info + bytes([counter]),
            hashlib.sha256,
        ).digest()
        output.extend(previous)

    return bytes(output[:length])


def canonical_json(value: dict) -> bytes:
    """Produce deterministic protocol transcript serialization."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValidationError("Invalid transcript data.") from exc


@dataclass(frozen=True)
class ClientHello:
    client_id: str
    client_nonce: bytes
    protocol: str = PROTOCOL_NAME

    def serialize(self) -> bytes:
        return canonical_json({
            "client_id": self.client_id,
            "client_nonce": self.client_nonce.hex(),
            "protocol": self.protocol,
            "type": "client_hello",
        })


@dataclass(frozen=True)
class ServerHello:
    server_id: str
    server_nonce: bytes
    protocol: str = PROTOCOL_NAME

    def serialize(self) -> bytes:
        return canonical_json({
            "protocol": self.protocol,
            "server_id": self.server_id,
            "server_nonce": self.server_nonce.hex(),
            "type": "server_hello",
        })


@dataclass
class AuditEvent:
    timestamp: float
    event: str
    session_id: str
    details: dict = field(default_factory=dict)


class AuditLog:
    """Append-only application-level audit collection."""

    def __init__(self):
        self.events: list[AuditEvent] = []

    def record(self, event: str, session_id: str, **details):
        self.events.append(
            AuditEvent(time.time(), event, session_id, details)
        )

    def count(self, event: str) -> int:
        return sum(item.event == event for item in self.events)


class ReplayCache:
    """Bounded cache for detecting reused client nonces."""

    def __init__(self, capacity: int = 10000):
        if capacity < 1:
            raise ValidationError("Replay cache capacity must be positive.")

        self.capacity = capacity
        self.entries: OrderedDict[str, float] = OrderedDict()

    def register(self, nonce: bytes):
        if len(nonce) != NONCE_SIZE:
            raise ValidationError("Invalid nonce size.")

        fingerprint = hashlib.sha256(nonce).hexdigest()

        if fingerprint in self.entries:
            raise ReplayError("Client nonce has already been used.")

        self.entries[fingerprint] = time.monotonic()

        if len(self.entries) > self.capacity:
            self.entries.popitem(last=False)


@dataclass
class Session:
    session_id: str
    client_id: str
    server_id: str
    state: SessionState = SessionState.NEW
    session_key: Optional[bytes] = field(default=None, repr=False)
    send_sequence: int = 0
    receive_sequence: int = 0
    transcript_hash: Optional[bytes] = None


class ProtocolClient:
    def __init__(self, client_id: str, psk: bytes):
        self.client_id = validate_identifier(client_id)

        if len(psk) < 32:
            raise ValidationError("PSK must contain at least 32 bytes.")

        self._psk = bytes(psk)

    def create_hello(self) -> ClientHello:
        return ClientHello(
            client_id=self.client_id,
            client_nonce=secrets.token_bytes(NONCE_SIZE),
        )

    def derive_session_key(
        self,
        hello: ClientHello,
        server_hello: ServerHello,
    ) -> bytes:
        salt = hello.client_nonce + server_hello.server_nonce

        info = (
            f"{PROTOCOL_NAME}|{hello.client_id}|"
            f"{server_hello.server_id}"
        ).encode()

        return hkdf_sha256(self._psk, salt, info)

    def create_finished(
        self,
        session_key: bytes,
        transcript: bytes,
        role: str,
    ) -> bytes:
        label = f"{PROTOCOL_NAME}|finished|{role}|".encode()

        return hmac.new(
            session_key,
            label + hashlib.sha256(transcript).digest(),
            hashlib.sha256,
        ).digest()


class ProtocolServer:
    def __init__(
        self,
        server_id: str,
        credentials: dict[str, bytes],
        replay_capacity: int = 10000,
    ):
        self.server_id = validate_identifier(server_id)
        self.credentials = {}

        for client_id, psk in credentials.items():
            validate_identifier(client_id)

            if not isinstance(psk, bytes) or len(psk) < 32:
                raise ValidationError("Invalid client credential.")

            self.credentials[client_id] = bytes(psk)

        self.replay_cache = ReplayCache(replay_capacity)
        self.audit = AuditLog()

    def accept_client(
        self,
        hello: ClientHello,
        session_id: Optional[str] = None,
    ) -> tuple[Session, ServerHello, bytes]:

        if hello.protocol != PROTOCOL_NAME:
            raise ValidationError("Unsupported protocol version.")

        validate_identifier(hello.client_id)

        if len(hello.client_nonce) != NONCE_SIZE:
            raise ValidationError("Invalid client nonce.")

        psk = self.credentials.get(hello.client_id)

        if psk is None:
            raise AuthenticationError("Unknown client credential.")

        self.replay_cache.register(hello.client_nonce)

        session_id = session_id or secrets.token_hex(16)

        server_hello = ServerHello(
            server_id=self.server_id,
            server_nonce=secrets.token_bytes(NONCE_SIZE),
        )

        transcript = hello.serialize() + server_hello.serialize()

        salt = hello.client_nonce + server_hello.server_nonce

        info = (
            f"{PROTOCOL_NAME}|{hello.client_id}|"
            f"{self.server_id}"
        ).encode()

        session_key = hkdf_sha256(psk, salt, info)

        session = Session(
            session_id=session_id,
            client_id=hello.client_id,
            server_id=self.server_id,
            state=SessionState.NEGOTIATING,
            session_key=session_key,
            transcript_hash=hashlib.sha256(transcript).digest(),
        )

        expected_client_finished = hmac.new(
            session_key,
            (
                f"{PROTOCOL_NAME}|finished|client|".encode()
                + session.transcript_hash
            ),
            hashlib.sha256,
        ).digest()

        self.audit.record(
            "handshake_started",
            session_id,
            client_id=hello.client_id,
        )

        return session, server_hello, expected_client_finished

    def verify_client_finished(
        self,
        session: Session,
        supplied: bytes,
    ) -> bytes:

        if session.state != SessionState.NEGOTIATING:
            raise StateError("Session is not negotiating.")

        expected = hmac.new(
            session.session_key,
            (
                f"{PROTOCOL_NAME}|finished|client|".encode()
                + session.transcript_hash
            ),
            hashlib.sha256,
        ).digest()

        if not hmac.compare_digest(expected, supplied):
            session.state = SessionState.FAILED
            self.audit.record("authentication_failed", session.session_id)
            raise AuthenticationError("Client key confirmation failed.")

        response = hmac.new(
            session.session_key,
            (
                f"{PROTOCOL_NAME}|finished|server|".encode()
                + session.transcript_hash
            ),
            hashlib.sha256,
        ).digest()

        session.state = SessionState.ESTABLISHED

        self.audit.record("handshake_established", session.session_id)

        return response


class AuthenticatedRecordLayer:
    """
    Integrity-protected record processing.

    Records are authenticated, not encrypted. Payload contents remain
    visible to anyone who can observe the transport.
    """

    def __init__(self, session: Session):
        if session.state != SessionState.ESTABLISHED:
            raise StateError("Session must be established.")

        self.session = session

    def send(self, payload: bytes) -> dict:
        if self.session.state != SessionState.ESTABLISHED:
            raise StateError("Session is not established.")

        if not isinstance(payload, bytes):
            raise ValidationError("Payload must be bytes.")

        if not 1 <= len(payload) <= MAX_RECORD_SIZE:
            raise ValidationError("Invalid payload length.")

        sequence = self.session.send_sequence

        if sequence >= 2**64:
            raise StateError("Sequence number exhausted.")

        message = (
            self.session.session_id.encode()
            + sequence.to_bytes(8, "big")
            + len(payload).to_bytes(4, "big")
            + payload
        )

        tag = hmac.new(
            self.session.session_key,
            b"record|" + message,
            hashlib.sha256,
        ).digest()

        self.session.send_sequence += 1

        return {
            "session_id": self.session.session_id,
            "sequence": sequence,
            "payload": payload,
            "tag": tag,
        }

    def receive(self, record: dict) -> bytes:
        if self.session.state != SessionState.ESTABLISHED:
            raise StateError("Session is not established.")

        try:
            session_id = record["session_id"]
            sequence = record["sequence"]
            payload = record["payload"]
            supplied_tag = record["tag"]
        except (KeyError, TypeError) as exc:
            raise ValidationError("Malformed record.") from exc

        if session_id != self.session.session_id:
            raise AuthenticationError("Incorrect session identifier.")

        if not isinstance(sequence, int) or sequence < 0:
            raise ValidationError("Invalid sequence number.")

        if sequence != self.session.receive_sequence:
            raise ReplayError("Unexpected or replayed sequence number.")

        if not isinstance(payload, bytes):
            raise ValidationError("Invalid record payload.")

        if not 1 <= len(payload) <= MAX_RECORD_SIZE:
            raise ValidationError("Invalid record size.")

        if not isinstance(supplied_tag, bytes) or len(supplied_tag) != 32:
            raise AuthenticationError("Invalid authentication tag.")

        message = (
            session_id.encode()
            + sequence.to_bytes(8, "big")
            + len(payload).to_bytes(4, "big")
            + payload
        )

        expected_tag = hmac.new(
            self.session.session_key,
            b"record|" + message,
            hashlib.sha256,
        ).digest()

        if not hmac.compare_digest(expected_tag, supplied_tag):
            raise AuthenticationError("Record integrity verification failed.")

        self.session.receive_sequence += 1

        return payload


def run_demo():
    psk = secrets.token_bytes(32)

    client = ProtocolClient("application-client", psk)

    server = ProtocolServer(
        "application-server",
        {"application-client": psk},
    )

    hello = client.create_hello()

    session, server_hello, _ = server.accept_client(hello)

    transcript = hello.serialize() + server_hello.serialize()

    client_key = client.derive_session_key(hello, server_hello)

    client_finished = client.create_finished(
        client_key,
        transcript,
        "client",
    )

    server_finished = server.verify_client_finished(
        session,
        client_finished,
    )

    expected_server_finished = client.create_finished(
        client_key,
        transcript,
        "server",
    )

    if not hmac.compare_digest(
        server_finished,
        expected_server_finished,
    ):
        raise AuthenticationError("Server key confirmation failed.")

    print("Handshake established.")
    print("Session:", session.session_id)
    print("State:", session.state.value)

    sender = AuthenticatedRecordLayer(session)

    record = sender.send(b"Protocol integrity verification test")

    # A separate receiving session shares the negotiated key and ID.
    receiver_session = Session(
        session_id=session.session_id,
        client_id=session.client_id,
        server_id=session.server_id,
        state=SessionState.ESTABLISHED,
        session_key=session.session_key,
    )

    receiver = AuthenticatedRecordLayer(receiver_session)

    received = receiver.receive(record)

    print("Authenticated payload:", received.decode())

    try:
        receiver.receive(record)
    except ReplayError as exc:
        print("Replay protection:", str(exc))

    print("Audit events:", len(server.audit.events))


class ProtocolTests(unittest.TestCase):

    def setUp(self):
        self.psk = b"P" * 32
        self.client = ProtocolClient("client-1", self.psk)
        self.server = ProtocolServer(
            "server-1",
            {"client-1": self.psk},
        )

    def establish(self):
        hello = self.client.create_hello()

        session, server_hello, _ = self.server.accept_client(hello)

        transcript = hello.serialize() + server_hello.serialize()

        key = self.client.derive_session_key(hello, server_hello)

        finished = self.client.create_finished(
            key,
            transcript,
            "client",
        )

        response = self.server.verify_client_finished(session, finished)

        expected = self.client.create_finished(
            key,
            transcript,
            "server",
        )

        self.assertTrue(hmac.compare_digest(response, expected))

        return session

    def test_handshake(self):
        session = self.establish()
        self.assertEqual(session.state, SessionState.ESTABLISHED)

    def test_record_integrity(self):
        session = self.establish()
        sender = AuthenticatedRecordLayer(session)

        record = sender.send(b"secure protocol practice")

        receiving_session = Session(
            session.session_id,
            session.client_id,
            session.server_id,
            SessionState.ESTABLISHED,
            session_key=session.session_key,
        )

        receiver = AuthenticatedRecordLayer(receiving_session)

        self.assertEqual(
            receiver.receive(record),
            b"secure protocol practice",
        )

    def test_replay_detection(self):
        hello = self.client.create_hello()
        self.server.accept_client(hello)

        with self.assertRaises(ReplayError):
            self.server.accept_client(hello)

    def test_modified_record(self):
        session = self.establish()
        sender = AuthenticatedRecordLayer(session)
        record = sender.send(b"original")

        record["payload"] = b"modified"

        receiver_session = Session(
            session.session_id,
            session.client_id,
            session.server_id,
            SessionState.ESTABLISHED,
            session_key=session.session_key,
        )

        receiver = AuthenticatedRecordLayer(receiver_session)

        with self.assertRaises(AuthenticationError):
            receiver.receive(record)

    def test_invalid_key(self):
        with self.assertRaises(ValidationError):
            ProtocolClient("client-1", b"short")

    def test_hkdf_determinism(self):
        first = hkdf_sha256(b"secret", b"salt", b"context")
        second = hkdf_sha256(b"secret", b"salt", b"context")
        self.assertEqual(first, second)


if __name__ == "__main__":
    run_demo()
    print("\nRunning protocol tests...")
    unittest.main(argv=["cryptographic_protocols.py"], exit=False)
