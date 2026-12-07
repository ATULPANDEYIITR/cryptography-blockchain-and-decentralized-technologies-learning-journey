#!/usr/bin/env python3
"""
Secure Multi-Party Computation (MPC)
Educational implementation of 2-of-3 Shamir secret sharing
and Beaver-triple-based secure multiplication.

Field: F_p, p = 2^31 - 1.
This is an educational protocol simulator, not production cryptography.
"""

from __future__ import annotations

import json
import secrets
import hashlib
import logging
from dataclasses import dataclass, asdict
from enum import Enum
from pathlib import Path
from typing import Sequence

PRIME = 2_147_483_647
PARTY_COUNT = 3
THRESHOLD = 2

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s"
)
logger = logging.getLogger("secure_mpc")


class MPCError(Exception):
    """Base exception for MPC protocol failures."""


class ValidationError(MPCError):
    """Invalid protocol input."""


class ProtocolError(MPCError):
    """Invalid protocol state or message."""


class SessionState(Enum):
    CREATED = "created"
    SHARING = "sharing"
    COMPUTING = "computing"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(frozen=True)
class Share:
    party_id: int
    x: int
    y: int

    def __post_init__(self):
        if self.party_id not in range(1, PARTY_COUNT + 1):
            raise ValidationError("Invalid party identifier")
        if not 1 <= self.x <= PARTY_COUNT:
            raise ValidationError("Invalid evaluation point")
        if not 0 <= self.y < PRIME:
            raise ValidationError("Share outside finite field")


@dataclass(frozen=True)
class BeaverTriple:
    a: tuple[Share, ...]
    b: tuple[Share, ...]
    c: tuple[Share, ...]


@dataclass
class Party:
    party_id: int
    shares: dict[str, Share]


class Field:
    """Arithmetic over a prime finite field."""

    @staticmethod
    def add(a: int, b: int) -> int:
        return (a + b) % PRIME

    @staticmethod
    def sub(a: int, b: int) -> int:
        return (a - b) % PRIME

    @staticmethod
    def mul(a: int, b: int) -> int:
        return (a * b) % PRIME

    @staticmethod
    def inv(a: int) -> int:
        if a % PRIME == 0:
            raise ValidationError("Zero has no multiplicative inverse")
        return pow(a, PRIME - 2, PRIME)


class ShamirSecretSharing:
    """Threshold secret sharing using degree-one polynomials."""

    @staticmethod
    def split(secret: int) -> tuple[Share, ...]:
        if not isinstance(secret, int) or isinstance(secret, bool):
            raise ValidationError("Secret must be an integer")

        if not 0 <= secret < PRIME:
            raise ValidationError("Secret must belong to the field")

        # f(x) = secret + coefficient*x
        coefficient = secrets.randbelow(PRIME)

        return tuple(
            Share(
                party_id=i,
                x=i,
                y=Field.add(
                    secret,
                    Field.mul(coefficient, i)
                )
            )
            for i in range(1, PARTY_COUNT + 1)
        )

    @staticmethod
    def reconstruct(shares: Sequence[Share]) -> int:
        if len(shares) < THRESHOLD:
            raise ValidationError("Insufficient shares")

        selected = list(shares[:THRESHOLD])

        if len({share.x for share in selected}) != THRESHOLD:
            raise ValidationError("Duplicate evaluation points")

        result = 0

        # Lagrange interpolation evaluated at zero.
        for i, share_i in enumerate(selected):
            numerator = 1
            denominator = 1

            for j, share_j in enumerate(selected):
                if i == j:
                    continue

                numerator = Field.mul(
                    numerator,
                    Field.sub(0, share_j.x)
                )

                denominator = Field.mul(
                    denominator,
                    Field.sub(share_i.x, share_j.x)
                )

            lagrange = Field.mul(
                numerator,
                Field.inv(denominator)
            )

            result = Field.add(
                result,
                Field.mul(share_i.y, lagrange)
            )

        return result


class BeaverTripleGenerator:
    """
    Trusted preprocessing component.

    Production MPC systems require secure distributed triple
    generation rather than trusting one central dealer.
    """

    @staticmethod
    def generate() -> BeaverTriple:
        a = secrets.randbelow(PRIME)
        b = secrets.randbelow(PRIME)
        c = Field.mul(a, b)

        return BeaverTriple(
            a=ShamirSecretSharing.split(a),
            b=ShamirSecretSharing.split(b),
            c=ShamirSecretSharing.split(c)
        )


class SecureMPC:
    def __init__(self, session_id: str):
        if not session_id or len(session_id) > 100:
            raise ValidationError("Invalid session identifier")

        self.session_id = session_id
        self.state = SessionState.CREATED

        self.parties = [
            Party(i, {})
            for i in range(1, PARTY_COUNT + 1)
        ]

        self.audit_events: list[dict] = []

    def record_event(self, event: str):
        self.audit_events.append({
            "session_id": self.session_id,
            "event": event,
            "state": self.state.value
        })

    def share_input(self, name: str, value: int):
        if self.state not in (
            SessionState.CREATED,
            SessionState.SHARING
        ):
            raise ProtocolError("Input sharing is not permitted")

        if not name or len(name) > 100:
            raise ValidationError("Invalid input name")

        if any(name in party.shares for party in self.parties):
            raise ValidationError("Duplicate input name")

        shares = ShamirSecretSharing.split(value)

        for party, share in zip(self.parties, shares):
            party.shares[name] = share

        self.state = SessionState.SHARING
        self.record_event(f"input_shared:{name}")

    def get_shares(self, name: str) -> tuple[Share, ...]:
        try:
            return tuple(
                party.shares[name]
                for party in self.parties
            )
        except KeyError as exc:
            raise ProtocolError(
                f"Unknown shared input: {name}"
            ) from exc

    def secure_add(
        self,
        input_a: str,
        input_b: str,
        output: str
    ):
        if output in self.parties[0].shares:
            raise ValidationError("Output already exists")

        a = self.get_shares(input_a)
        b = self.get_shares(input_b)

        for party, sa, sb in zip(self.parties, a, b):
            party.shares[output] = Share(
                party_id=party.party_id,
                x=sa.x,
                y=Field.add(sa.y, sb.y)
            )

        self.record_event(f"secure_add:{output}")

    def secure_multiply(
        self,
        input_a: str,
        input_b: str,
        output: str,
        triple: BeaverTriple | None = None
    ):
        if output in self.parties[0].shares:
            raise ValidationError("Output already exists")

        self.state = SessionState.COMPUTING

        x_shares = self.get_shares(input_a)
        y_shares = self.get_shares(input_b)

        triple = triple or BeaverTripleGenerator.generate()

        # Open only masked differences, never the original inputs.
        d_shares = [
            Field.sub(x.y, a.y)
            for x, a in zip(x_shares, triple.a)
        ]

        e_shares = [
            Field.sub(y.y, b.y)
            for y, b in zip(y_shares, triple.b)
        ]

        d = ShamirSecretSharing.reconstruct(
            [
                Share(i + 1, i + 1, value)
                for i, value in enumerate(d_shares[:2])
            ]
        )

        e = ShamirSecretSharing.reconstruct(
            [
                Share(i + 1, i + 1, value)
                for i, value in enumerate(e_shares[:2])
            ]
        )

        # z = c + d*b + e*a + d*e
        for index, party in enumerate(self.parties):
            z = Field.add(
                triple.c[index].y,
                Field.mul(d, triple.b[index].y)
            )

            z = Field.add(
                z,
                Field.mul(e, triple.a[index].y)
            )

            # Add the public constant to every polynomial evaluation.
            z = Field.add(z, Field.mul(d, e))

            party.shares[output] = Share(
                party_id=party.party_id,
                x=index + 1,
                y=z
            )

        self.record_event(f"secure_multiply:{output}")

    def reveal(self, name: str) -> int:
        if self.state not in (
            SessionState.SHARING,
            SessionState.COMPUTING,
            SessionState.COMPLETED
        ):
            raise ProtocolError("Session cannot reveal output")

        result = ShamirSecretSharing.reconstruct(
            self.get_shares(name)[:THRESHOLD]
        )

        self.record_event(f"output_revealed:{name}")
        return result

    def complete(self):
        self.state = SessionState.COMPLETED
        self.record_event("session_completed")

    def export_audit(self, filename: str):
        path = Path(filename)

        # Exclusive creation avoids accidentally overwriting an audit file.
        with path.open("x", encoding="utf-8") as file:
            json.dump(self.audit_events, file, indent=2)

    def audit_digest(self) -> str:
        canonical = json.dumps(
            self.audit_events,
            sort_keys=True
        ).encode("utf-8")

        return hashlib.sha256(canonical).hexdigest()


def run_tests():
    sharing = ShamirSecretSharing()

    # Fundamental: sharing and reconstruction.
    original = 123456
    shares = sharing.split(original)

    assert sharing.reconstruct(shares[:2]) == original
    assert sharing.reconstruct(shares[1:]) == original

    # Negative and out-of-field values are rejected.
    try:
        sharing.split(-1)
        raise AssertionError("Invalid secret accepted")
    except ValidationError:
        pass

    try:
        sharing.reconstruct(shares[:1])
        raise AssertionError("Insufficient shares accepted")
    except ValidationError:
        pass

    # Advanced: secure computation.
    mpc = SecureMPC("MPC-SESSION-001")

    mpc.share_input("salary_a", 1200)
    mpc.share_input("salary_b", 800)

    mpc.secure_add(
        "salary_a",
        "salary_b",
        "combined"
    )

    assert mpc.reveal("combined") == 2000

    mpc.secure_multiply(
        "salary_a",
        "salary_b",
        "product"
    )

    assert mpc.reveal("product") == 960000

    # Reusing a triple for a second multiplication is unsafe.
    triple = BeaverTripleGenerator.generate()

    mpc.share_input("factor_a", 25)
    mpc.share_input("factor_b", 40)

    mpc.secure_multiply(
        "factor_a",
        "factor_b",
        "factor_product",
        triple
    )

    assert mpc.reveal("factor_product") == 1000

    # Field arithmetic wraps modulo PRIME.
    assert Field.add(PRIME - 1, 2) == 1

    mpc.complete()

    assert mpc.state == SessionState.COMPLETED

    print("All MPC tests passed.")
    print("Combined value:", mpc.reveal("combined"))
    print("Secure product:", mpc.reveal("product"))
    print("Factor product:", mpc.reveal("factor_product"))
    print("Session state:", mpc.state.value)
    print("Audit SHA-256:", mpc.audit_digest())


if __name__ == "__main__":
    run_tests()
