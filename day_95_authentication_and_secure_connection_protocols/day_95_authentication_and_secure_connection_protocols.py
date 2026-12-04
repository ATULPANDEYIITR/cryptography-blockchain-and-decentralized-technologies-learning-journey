#!/usr/bin/env python3
"""
Authentication and Secure Communication Protocols

Demonstrates:
- Password hashing using scrypt
- Secure password verification
- Multi-factor authentication using TOTP
- HMAC-based message authentication
- Replay protection
- Session lifecycle management
- Authentication rate limiting
- Authorization using role-based access control
- Secure communication message integrity
- Certificate and TLS configuration validation
- Audit logging
- Automated security tests

Uses Python standard-library components only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import struct
import time

from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

LOGGER = logging.getLogger("secure_authentication")


class AuthenticationError(Exception):
    """Raised when authentication fails."""


class AuthorizationError(Exception):
    """Raised when an identity lacks permission."""


class SecurityError(Exception):
    """Raised when a security invariant is violated."""


class AccountStatus(Enum):
    ACTIVE = "active"
    LOCKED = "locked"
    DISABLED = "disabled"


class Role(Enum):
    USER = "user"
    ADMIN = "admin"
    SERVICE = "service"


class SessionStatus(Enum):
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"


@dataclass
class User:
    user_id: str
    username: str
    password_salt: bytes
    password_hash: bytes
    role: Role
    totp_secret: bytes
    status: AccountStatus = AccountStatus.ACTIVE
    failed_attempts: int = 0
    created_at: float = field(default_factory=time.time)


@dataclass
class Session:
    session_id: str
    user_id: str
    created_at: float
    expires_at: float
    status: SessionStatus = SessionStatus.ACTIVE


@dataclass(frozen=True)
class AuthResult:
    user_id: str
    session_id: str
    role: str


class PasswordManager:
    """Password storage based on memory-hard scrypt."""

    N = 2**14
    R = 8
    P = 1
    KEY_LENGTH = 32

    @classmethod
    def validate_password(cls, password: str) -> None:
        if not isinstance(password, str):
            raise ValueError("Password must be a string.")

        if len(password) < 12:
            raise ValueError("Password must contain at least 12 characters.")

        if len(password) > 1024:
            raise ValueError("Password exceeds the permitted length.")

        if not any(c.islower() for c in password):
            raise ValueError("Password requires a lowercase character.")

        if not any(c.isupper() for c in password):
            raise ValueError("Password requires an uppercase character.")

        if not any(c.isdigit() for c in password):
            raise ValueError("Password requires a digit.")

        if not any(not c.isalnum() for c in password):
            raise ValueError("Password requires a special character.")

    @classmethod
    def hash_password(cls, password: str) -> tuple[bytes, bytes]:
        cls.validate_password(password)

        salt = secrets.token_bytes(16)

        password_hash = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=cls.N,
            r=cls.R,
            p=cls.P,
            dklen=cls.KEY_LENGTH
        )

        return salt, password_hash

    @classmethod
    def verify_password(
        cls,
        password: str,
        salt: bytes,
        expected_hash: bytes
    ) -> bool:
        if not isinstance(password, str):
            return False

        if len(password) > 1024:
            return False

        candidate = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=cls.N,
            r=cls.R,
            p=cls.P,
            dklen=cls.KEY_LENGTH
        )

        return hmac.compare_digest(candidate, expected_hash)


class TOTP:
    """RFC 6238-compatible TOTP using HMAC-SHA1."""

    PERIOD = 30
    DIGITS = 6

    @staticmethod
    def generate_secret() -> bytes:
        return secrets.token_bytes(20)

    @classmethod
    def generate(cls, secret: bytes, timestamp: float | None = None) -> str:
        timestamp = timestamp if timestamp is not None else time.time()

        counter = int(timestamp // cls.PERIOD)

        message = struct.pack(">Q", counter)

        digest = hmac.new(secret, message, hashlib.sha1).digest()

        offset = digest[-1] & 0x0F

        binary_code = struct.unpack(
            ">I",
            digest[offset:offset + 4]
        )[0] & 0x7FFFFFFF

        return str(binary_code % (10 ** cls.DIGITS)).zfill(cls.DIGITS)

    @classmethod
    def verify(
        cls,
        secret: bytes,
        supplied_code: str,
        timestamp: float | None = None,
        window: int = 1
    ) -> bool:
        if not isinstance(supplied_code, str):
            return False

        if len(supplied_code) != cls.DIGITS:
            return False

        if not supplied_code.isdigit():
            return False

        timestamp = timestamp if timestamp is not None else time.time()
        counter = int(timestamp // cls.PERIOD)

        for offset in range(-window, window + 1):
            expected = cls.generate(
                secret,
                (counter + offset) * cls.PERIOD
            )

            if hmac.compare_digest(expected, supplied_code):
                return True

        return False


class RateLimiter:
    """Sliding-window login rate limiter."""

    def __init__(self, maximum_attempts: int = 5, window: int = 60):
        if maximum_attempts < 1 or window < 1:
            raise ValueError("Invalid rate limiter configuration.")

        self.maximum_attempts = maximum_attempts
        self.window = window
        self.attempts: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, identity: str, now: float | None = None) -> bool:
        now = now if now is not None else time.time()

        queue = self.attempts[identity]

        while queue and now - queue[0] >= self.window:
            queue.popleft()

        if len(queue) >= self.maximum_attempts:
            return False

        queue.append(now)
        return True


class SessionManager:

    def __init__(self, lifetime: int = 1800):
        if lifetime <= 0:
            raise ValueError("Session lifetime must be positive.")

        self.lifetime = lifetime
        self.sessions: dict[str, Session] = {}

    def create(self, user_id: str) -> Session:
        session_id = secrets.token_urlsafe(32)
        now = time.time()

        session = Session(
            session_id=session_id,
            user_id=user_id,
            created_at=now,
            expires_at=now + self.lifetime
        )

        self.sessions[session_id] = session

        return session

    def validate(self, session_id: str) -> Session:
        session = self.sessions.get(session_id)

        if session is None:
            raise AuthenticationError("Invalid session.")

        if session.status != SessionStatus.ACTIVE:
            raise AuthenticationError("Session is not active.")

        if time.time() >= session.expires_at:
            session.status = SessionStatus.EXPIRED
            raise AuthenticationError("Session expired.")

        return session

    def revoke(self, session_id: str) -> None:
        session = self.sessions.get(session_id)

        if session is not None:
            session.status = SessionStatus.REVOKED


class AccessControl:
    """Role-based access control."""

    PERMISSIONS = {
        Role.USER: {"profile:read", "profile:update"},
        Role.ADMIN: {
            "profile:read",
            "profile:update",
            "user:read",
            "user:disable",
            "audit:read"
        },
        Role.SERVICE: {"api:read", "api:write"}
    }

    @classmethod
    def authorize(cls, role: Role, permission: str) -> None:
        if permission not in cls.PERMISSIONS.get(role, set()):
            raise AuthorizationError("Permission denied.")


class SecureChannel:
    """
    Demonstrates message authentication and replay prevention.

    HMAC provides integrity and authenticity when the secret is shared.
    It does not encrypt message contents.
    """

    def __init__(self, secret: bytes):
        if len(secret) < 32:
            raise ValueError("Channel secret must contain at least 32 bytes.")

        self.secret = secret
        self.received_nonces: set[str] = set()

    def sign(self, message: dict[str, Any], nonce: str) -> str:
        if not nonce or len(nonce) > 128:
            raise ValueError("Invalid nonce.")

        payload = json.dumps(
            {"nonce": nonce, "message": message},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False
        ).encode("utf-8")

        return hmac.new(
            self.secret,
            payload,
            hashlib.sha256
        ).hexdigest()

    def verify(
        self,
        message: dict[str, Any],
        nonce: str,
        signature: str
    ) -> bool:

        if not isinstance(nonce, str) or not nonce or len(nonce) > 128:
            raise SecurityError("Invalid nonce.")

        if nonce in self.received_nonces:
            raise SecurityError("Replay attack detected.")

        expected = self.sign(message, nonce)

        if not hmac.compare_digest(expected, signature):
            raise SecurityError("Message authentication failed.")

        self.received_nonces.add(nonce)

        return True


class TLSConfiguration:
    """Validates a minimum TLS deployment policy."""

    MINIMUM_VERSION = (1, 2)

    @classmethod
    def validate(
        cls,
        version: tuple[int, int],
        certificate_valid: bool,
        hostname_verified: bool,
        peer_verified: bool
    ) -> bool:

        if version < cls.MINIMUM_VERSION:
            raise SecurityError("TLS version is below the minimum.")

        if not certificate_valid:
            raise SecurityError("Invalid or expired certificate.")

        if not hostname_verified:
            raise SecurityError("Certificate hostname mismatch.")

        if not peer_verified:
            raise SecurityError("Peer authentication failed.")

        return True


class AuthenticationService:

    def __init__(self):
        self.users: dict[str, User] = {}
        self.sessions = SessionManager()
        self.rate_limiter = RateLimiter()
        self.audit_log: list[dict[str, Any]] = []

    def register(
        self,
        username: str,
        password: str,
        role: Role = Role.USER
    ) -> User:

        username = username.strip().lower()

        if not 3 <= len(username) <= 64:
            raise ValueError("Username must contain 3 to 64 characters.")

        if not username.replace("_", "").isalnum():
            raise ValueError("Username contains invalid characters.")

        if username in self.users:
            raise ValueError("Username already exists.")

        salt, password_hash = PasswordManager.hash_password(password)

        user = User(
            user_id=secrets.token_hex(16),
            username=username,
            password_salt=salt,
            password_hash=password_hash,
            role=role,
            totp_secret=TOTP.generate_secret()
        )

        self.users[username] = user

        self._audit("registration", user.user_id, "success")

        return user

    def authenticate(
        self,
        username: str,
        password: str,
        totp_code: str,
        source: str = "unknown"
    ) -> AuthResult:

        normalized = username.strip().lower()

        if not self.rate_limiter.allow(source):
            self._audit("login", normalized, "rate_limited")
            raise AuthenticationError("Too many authentication attempts.")

        user = self.users.get(normalized)

        if user is None:
            self._audit("login", normalized, "invalid_credentials")
            raise AuthenticationError("Invalid credentials.")

        if user.status != AccountStatus.ACTIVE:
            raise AuthenticationError("Account unavailable.")

        valid_password = PasswordManager.verify_password(
            password,
            user.password_salt,
            user.password_hash
        )

        if not valid_password:
            user.failed_attempts += 1

            if user.failed_attempts >= 5:
                user.status = AccountStatus.LOCKED

            self._audit("login", user.user_id, "failure")

            raise AuthenticationError("Invalid credentials.")

        if not TOTP.verify(user.totp_secret, totp_code):
            self._audit("login", user.user_id, "mfa_failure")
            raise AuthenticationError("Invalid credentials.")

        user.failed_attempts = 0

        session = self.sessions.create(user.user_id)

        self._audit("login", user.user_id, "success")

        return AuthResult(
            user_id=user.user_id,
            session_id=session.session_id,
            role=user.role.value
        )

    def authorize(self, session_id: str, permission: str) -> bool:
        session = self.sessions.validate(session_id)

        user = next(
            (
                item for item in self.users.values()
                if item.user_id == session.user_id
            ),
            None
        )

        if user is None or user.status != AccountStatus.ACTIVE:
            raise AuthenticationError("Account unavailable.")

        AccessControl.authorize(user.role, permission)

        self._audit("authorization", user.user_id, permission)

        return True

    def logout(self, session_id: str) -> None:
        session = self.sessions.validate(session_id)
        self.sessions.revoke(session_id)

        self._audit("logout", session.user_id, "success")

    def _audit(self, event: str, identity: str, outcome: str) -> None:
        self.audit_log.append({
            "timestamp": time.time(),
            "event": event,
            "identity": identity,
            "outcome": outcome
        })


def demonstrate():
    print("\nAUTHENTICATION AND SECURE COMMUNICATION")
    print("=" * 55)

    service = AuthenticationService()

    user = service.register(
        "secure_user",
        "StrongPassword#2026"
    )

    current_code = TOTP.generate(user.totp_secret)

    result = service.authenticate(
        "secure_user",
        "StrongPassword#2026",
        current_code,
        source="192.0.2.10"
    )

    print("Authentication successful.")
    print("Assigned role:", result.role)

    service.authorize(
        result.session_id,
        "profile:read"
    )

    print("Authorization successful.")

    try:
        service.authorize(
            result.session_id,
            "user:disable"
        )
    except AuthorizationError as error:
        print("Expected authorization denial:", error)

    channel = SecureChannel(secrets.token_bytes(32))

    message = {
        "transaction_id": "TX-1001",
        "operation": "account_status",
        "status": "active"
    }

    nonce = secrets.token_hex(16)

    signature = channel.sign(message, nonce)

    assert channel.verify(message, nonce, signature)

    print("Message integrity verified.")

    try:
        channel.verify(message, nonce, signature)
    except SecurityError as error:
        print("Expected replay rejection:", error)

    TLSConfiguration.validate(
        version=(1, 3),
        certificate_valid=True,
        hostname_verified=True,
        peer_verified=True
    )

    print("TLS security policy validated.")

    service.logout(result.session_id)

    try:
        service.sessions.validate(result.session_id)
    except AuthenticationError as error:
        print("Expected revoked-session rejection:", error)

    print("Audit events:", len(service.audit_log))

    # Verify password and MFA behavior independently.
    assert PasswordManager.verify_password(
        "StrongPassword#2026",
        user.password_salt,
        user.password_hash
    )

    assert not PasswordManager.verify_password(
        "IncorrectPassword#2026",
        user.password_salt,
        user.password_hash
    )

    assert TOTP.verify(
        user.totp_secret,
        current_code
    )

    print("All security assertions passed.")


if __name__ == "__main__":
    demonstrate()
