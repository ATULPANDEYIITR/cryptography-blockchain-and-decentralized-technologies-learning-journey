#!/usr/bin/env python3
"""
Privacy-Preserving Protocols
Secure aggregation, differential privacy, consent management,
data minimization, pseudonymization, and privacy-budget enforcement.

Educational implementation. Cryptographic masking and noise generation
are simulations, not production cryptographic primitives.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import statistics
import unittest

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable


PRIME = 2**61 - 1


class ProtocolError(Exception):
    """Base exception for protocol failures."""


class ConsentError(ProtocolError):
    pass


class PrivacyBudgetExceeded(ProtocolError):
    pass


class InsufficientParticipants(ProtocolError):
    pass


class InvalidContribution(ProtocolError):
    pass


class SessionState(Enum):
    CREATED = "created"
    COLLECTING = "collecting"
    AGGREGATED = "aggregated"
    RELEASED = "released"
    ABORTED = "aborted"


@dataclass(frozen=True)
class PrivacyPolicy:
    minimum_participants: int = 3
    clipping_bound: float = 10.0
    epsilon: float = 1.0
    delta: float = 0.0
    maximum_budget: float = 3.0

    def __post_init__(self):
        if self.minimum_participants < 2:
            raise ValueError("Minimum cohort size must be at least 2.")
        if not math.isfinite(self.clipping_bound) or self.clipping_bound <= 0:
            raise ValueError("Clipping bound must be positive and finite.")
        if not math.isfinite(self.epsilon) or self.epsilon <= 0:
            raise ValueError("Epsilon must be positive and finite.")
        if not 0 <= self.delta < 1:
            raise ValueError("Delta must be in [0, 1).")
        if self.maximum_budget < self.epsilon:
            raise ValueError("Budget must cover at least one release.")


@dataclass
class Participant:
    pseudonym: str
    consented: bool
    contribution: float | None = None


@dataclass
class PrivacyLedger:
    maximum_budget: float
    spent: float = 0.0
    releases: list[dict] = field(default_factory=list)

    @property
    def remaining(self) -> float:
        return self.maximum_budget - self.spent

    def reserve(self, epsilon: float) -> None:
        if epsilon <= 0 or self.spent + epsilon > self.maximum_budget + 1e-12:
            raise PrivacyBudgetExceeded("Privacy budget exhausted.")
        self.spent += epsilon

    def record(self, release_id: str, epsilon: float, cohort_size: int):
        self.releases.append({
            "release_id": release_id,
            "epsilon": epsilon,
            "cohort_size": cohort_size,
        })


class Pseudonymizer:
    """HMAC-based identifier derivation using a secret key."""

    def __init__(self, secret: bytes):
        if len(secret) < 32:
            raise ValueError("Secret must contain at least 32 bytes.")
        self._secret = secret

    def identify(self, participant_id: str) -> str:
        if not participant_id or len(participant_id) > 256:
            raise ValueError("Invalid participant identifier.")
        return hmac.new(
            self._secret,
            participant_id.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()


class SecureAggregation:
    """
    Additive pairwise masking simulator over a prime field.

    For each pair, one participant adds a mask and the other subtracts it.
    Masks cancel when all participants contribute.

    This single-process demonstration does not protect inputs from the
    process operator. Production protocols require distributed key
    establishment, authenticated channels, dropout handling, and
    cryptographic security analysis.
    """

    @staticmethod
    def _encode(value: float, scale: int = 1000) -> int:
        if not math.isfinite(value):
            raise InvalidContribution("Contribution must be finite.")
        encoded = round(value * scale)
        if abs(encoded) >= PRIME // 4:
            raise InvalidContribution("Encoded value exceeds field range.")
        return encoded % PRIME

    @staticmethod
    def aggregate(values: list[float]) -> float:
        if len(values) < 2:
            raise InsufficientParticipants("At least two participants required.")

        masked = [
            SecureAggregation._encode(value)
            for value in values
        ]

        for i in range(len(masked)):
            for j in range(i + 1, len(masked)):
                mask = secrets.randbelow(PRIME)
                masked[i] = (masked[i] + mask) % PRIME
                masked[j] = (masked[j] - mask) % PRIME

        total = sum(masked) % PRIME

        # Recover the signed aggregate in the centered field.
        if total > PRIME // 2:
            total -= PRIME

        return total / 1000.0


class DifferentialPrivacy:
    """Laplace mechanism for a bounded sum."""

    @staticmethod
    def add_laplace_noise(
        value: float,
        sensitivity: float,
        epsilon: float,
    ) -> float:
        if sensitivity <= 0 or epsilon <= 0:
            raise ValueError("Sensitivity and epsilon must be positive.")

        # secrets provides unpredictable random bits for this demonstration.
        # A production deployment requires a reviewed DP implementation.
        u = secrets.randbelow(10**12) / 10**12 - 0.5

        noise = (
            -sensitivity / epsilon
            * math.copysign(math.log1p(-2 * abs(u)), u)
        )
        return value + noise


class PrivacySession:
    def __init__(self, policy: PrivacyPolicy, session_id: str):
        if not session_id:
            raise ValueError("Session ID cannot be empty.")

        self.policy = policy
        self.session_id = session_id
        self.state = SessionState.CREATED
        self.participants: dict[str, Participant] = {}
        self.ledger = PrivacyLedger(policy.maximum_budget)
        self._aggregate: float | None = None

    def register(self, pseudonym: str, consented: bool):
        if self.state not in (SessionState.CREATED, SessionState.COLLECTING):
            raise ProtocolError("Registration is closed.")
        if not pseudonym:
            raise ValueError("Pseudonym cannot be empty.")
        if not consented:
            raise ConsentError("Participant has not provided consent.")
        if pseudonym in self.participants:
            raise ProtocolError("Duplicate participant.")

        self.participants[pseudonym] = Participant(pseudonym, True)
        self.state = SessionState.COLLECTING

    def submit(self, pseudonym: str, value: float):
        if self.state != SessionState.COLLECTING:
            raise ProtocolError("Session is not collecting contributions.")

        participant = self.participants.get(pseudonym)

        if participant is None or not participant.consented:
            raise ConsentError("Unknown or non-consenting participant.")
        if participant.contribution is not None:
            raise ProtocolError("Duplicate contribution.")
        if not math.isfinite(value):
            raise InvalidContribution("Contribution must be finite.")

        bound = self.policy.clipping_bound
        participant.contribution = max(-bound, min(bound, value))

    def aggregate(self):
        if self.state != SessionState.COLLECTING:
            raise ProtocolError("Invalid aggregation state.")

        contributions = [
            p.contribution
            for p in self.participants.values()
            if p.contribution is not None
        ]

        if len(contributions) < self.policy.minimum_participants:
            self.abort()
            raise InsufficientParticipants("Minimum cohort not reached.")

        self._aggregate = SecureAggregation.aggregate(contributions)
        self.state = SessionState.AGGREGATED
        return self._aggregate

    def release(self) -> dict:
        if self.state != SessionState.AGGREGATED:
            raise ProtocolError("Aggregation must complete before release.")

        epsilon = self.policy.epsilon
        self.ledger.reserve(epsilon)

        try:
            # Each participant contributes a value clipped to [-C, C].
            # Sensitivity of the SUM under add/remove adjacency is 2C.
            sensitivity = 2 * self.policy.clipping_bound

            noisy_sum = DifferentialPrivacy.add_laplace_noise(
                self._aggregate,
                sensitivity,
                epsilon,
            )

            release_id = secrets.token_hex(16)
            result = {
                "release_id": release_id,
                "session_id": self.session_id,
                "noisy_sum": noisy_sum,
                "epsilon": epsilon,
                "delta": self.policy.delta,
                "cohort_size": sum(
                    p.contribution is not None
                    for p in self.participants.values()
                ),
                "privacy_budget_remaining": self.ledger.remaining,
            }

            self.ledger.record(
                release_id,
                epsilon,
                result["cohort_size"],
            )
            self.state = SessionState.RELEASED
            return result

        except Exception:
            self.ledger.spent -= epsilon
            self.state = SessionState.ABORTED
            raise

    def abort(self):
        if self.state == SessionState.RELEASED:
            raise ProtocolError("Released sessions cannot be aborted.")
        self._aggregate = None
        self.state = SessionState.ABORTED
        for participant in self.participants.values():
            participant.contribution = None


def demonstrate():
    print("PRIVACY-PRESERVING PROTOCOL DEMONSTRATION")
    print("=" * 48)

    secret = secrets.token_bytes(32)
    pseudonymizer = Pseudonymizer(secret)

    policy = PrivacyPolicy(
        minimum_participants=3,
        clipping_bound=10.0,
        epsilon=0.5,
        maximum_budget=1.5,
    )

    session = PrivacySession(policy, "analytics-2026-001")

    records = {
        "employee-101": 4.5,
        "employee-102": 8.2,
        "employee-103": 12.0,
        "employee-104": -3.0,
    }

    for identity, value in records.items():
        pseudonym = pseudonymizer.identify(identity)
        session.register(pseudonym, consented=True)
        session.submit(pseudonym, value)

    aggregate = session.aggregate()
    print(f"Secure aggregate before noise: {aggregate:.3f}")

    result = session.release()

    print(f"Released noisy sum: {result['noisy_sum']:.3f}")
    print(f"Participants: {result['cohort_size']}")
    print(f"Epsilon: {result['epsilon']}")
    print(f"Remaining budget: {result['privacy_budget_remaining']}")
    print(f"State: {session.state.value}")

    print("\nPRIVACY BUDGET TEST")
    try:
        session.ledger.reserve(2.0)
    except PrivacyBudgetExceeded as exc:
        print(f"Correctly rejected: {exc}")

    print("\nCONSENT TEST")
    try:
        session.register("unconsented-user", False)
    except ConsentError as exc:
        print(f"Correctly rejected: {exc}")

    print("\nPROTOCOL LIMITATIONS")
    print("- Pseudonymization does not provide anonymity.")
    print("- Aggregation is simulated inside one process.")
    print("- Differential privacy applies to the released sum.")
    print("- The cohort threshold alone does not prevent inference.")


class ProtocolTests(unittest.TestCase):

    def setUp(self):
        self.policy = PrivacyPolicy(
            minimum_participants=3,
            clipping_bound=5,
            epsilon=0.5,
            maximum_budget=1,
        )
        self.session = PrivacySession(self.policy, "test-session")

    def test_consent_enforcement(self):
        with self.assertRaises(ConsentError):
            self.session.register("user1", False)

    def test_clipping_and_aggregation(self):
        for i, value in enumerate([2.0, 20.0, -2.0]):
            self.session.register(f"user{i}", True)
            self.session.submit(f"user{i}", value)

        result = self.session.aggregate()
        self.assertAlmostEqual(result, 5.0, places=2)

    def test_duplicate_submission(self):
        self.session.register("user1", True)
        self.session.submit("user1", 2.0)

        with self.assertRaises(ProtocolError):
            self.session.submit("user1", 3.0)

    def test_minimum_cohort(self):
        self.session.register("user1", True)
        self.session.submit("user1", 1.0)

        with self.assertRaises(InsufficientParticipants):
            self.session.aggregate()

        self.assertEqual(self.session.state, SessionState.ABORTED)

    def test_budget_enforcement(self):
        self.session.ledger.reserve(0.5)
        with self.assertRaises(PrivacyBudgetExceeded):
            self.session.ledger.reserve(0.6)

    def test_masked_aggregation(self):
        result = SecureAggregation.aggregate([1.5, 2.5, -1.0])
        self.assertAlmostEqual(result, 3.0, places=2)


if __name__ == "__main__":
    demonstrate()
    print("\nRUNNING AUTOMATED TESTS")
    unittest.main(argv=["privacy_protocols.py"], exit=False)
