#!/usr/bin/env python3
"""
Shamir Secret Sharing
---------------------
A complete implementation of threshold-based secret sharing over
a finite prime field.

Features:
- Secret splitting using Shamir's Secret Sharing.
- Cryptographically secure coefficient generation.
- Lagrange interpolation for reconstruction.
- Threshold and share validation.
- Duplicate-share and corrupted-share detection.
- JSON file storage with restrictive permissions.
- Demonstrations and automated assertions.

Runtime: Python 3.10+
Dependencies: Python standard library only.
"""

from __future__ import annotations

import json
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


PRIME = 2_147_483_647


class SecretSharingError(Exception):
    """Base exception for secret-sharing failures."""


class InvalidSecretError(SecretSharingError):
    pass


class InvalidShareError(SecretSharingError):
    pass


class InsufficientSharesError(SecretSharingError):
    pass


class DuplicateShareError(SecretSharingError):
    pass


@dataclass(frozen=True, slots=True)
class Share:
    x: int
    y: int

    def validate(self) -> None:
        if not isinstance(self.x, int) or isinstance(self.x, bool):
            raise InvalidShareError("Share coordinate x must be an integer.")

        if not isinstance(self.y, int) or isinstance(self.y, bool):
            raise InvalidShareError("Share coordinate y must be an integer.")

        if not 1 <= self.x < PRIME:
            raise InvalidShareError("Share coordinate x is outside the field.")

        if not 0 <= self.y < PRIME:
            raise InvalidShareError("Share coordinate y is outside the field.")


@dataclass(frozen=True, slots=True)
class SharingConfiguration:
    threshold: int
    participants: int

    def validate(self) -> None:
        if not isinstance(self.threshold, int) or isinstance(
            self.threshold, bool
        ):
            raise ValueError("Threshold must be an integer.")

        if not isinstance(self.participants, int) or isinstance(
            self.participants, bool
        ):
            raise ValueError("Participant count must be an integer.")

        if not 2 <= self.threshold <= self.participants:
            raise ValueError(
                "Require 2 <= threshold <= participants."
            )

        if self.participants >= PRIME:
            raise ValueError("Participant count exceeds field capacity.")


class ShamirSecretSharing:
    """
    Implements a t-of-n Shamir threshold scheme.

    A secret is represented as the constant coefficient of a
    random polynomial of degree t-1.

    Each participant receives one point on that polynomial.
    """

    def __init__(self, prime: int = PRIME):
        if prime != PRIME:
            raise ValueError("This implementation uses the configured prime.")

        self.prime = prime

    def _evaluate_polynomial(
        self,
        coefficients: list[int],
        x: int
    ) -> int:
        """Evaluate using Horner's method in O(t) time."""

        result = 0

        for coefficient in reversed(coefficients):
            result = (result * x + coefficient) % self.prime

        return result

    def split(
        self,
        secret: int,
        threshold: int,
        participants: int
    ) -> list[Share]:
        config = SharingConfiguration(threshold, participants)
        config.validate()

        if not isinstance(secret, int) or isinstance(secret, bool):
            raise InvalidSecretError("Secret must be an integer.")

        if not 0 <= secret < self.prime:
            raise InvalidSecretError(
                f"Secret must satisfy 0 <= secret < {self.prime}."
            )

        # The constant coefficient is the original secret.
        # All remaining coefficients must be unpredictable.
        coefficients = [
            secret,
            *[
                secrets.randbelow(self.prime)
                for _ in range(threshold - 1)
            ]
        ]

        shares = [
            Share(
                x=index,
                y=self._evaluate_polynomial(coefficients, index)
            )
            for index in range(1, participants + 1)
        ]

        return shares

    def reconstruct(self, shares: Iterable[Share]) -> int:
        """
        Reconstruct the polynomial's constant coefficient.

        Lagrange interpolation at x=0:

        f(0) = sum(y_i * product((-x_j)/(x_i-x_j)))
        """

        selected = list(shares)

        if len(selected) == 0:
            raise InsufficientSharesError("No shares supplied.")

        if len(selected) >= self.prime:
            raise InvalidShareError("Too many shares supplied.")

        for share in selected:
            if not isinstance(share, Share):
                raise InvalidShareError("All inputs must be Share objects.")

            share.validate()

        coordinates = [share.x for share in selected]

        if len(coordinates) != len(set(coordinates)):
            raise DuplicateShareError("Duplicate x coordinates detected.")

        secret = 0

        for current in selected:
            numerator = 1
            denominator = 1

            for other in selected:
                if current.x == other.x:
                    continue

                numerator = (
                    numerator * (-other.x)
                ) % self.prime

                denominator = (
                    denominator * (current.x - other.x)
                ) % self.prime

            if denominator == 0:
                raise InvalidShareError(
                    "Interpolation denominator is zero."
                )

            inverse = pow(denominator, -1, self.prime)

            lagrange_coefficient = (
                numerator * inverse
            ) % self.prime

            secret = (
                secret + current.y * lagrange_coefficient
            ) % self.prime

        return secret

    def reconstruct_with_threshold(
        self,
        shares: Iterable[Share],
        threshold: int
    ) -> int:
        if not isinstance(threshold, int) or isinstance(threshold, bool):
            raise ValueError("Threshold must be an integer.")

        if threshold < 2:
            raise ValueError("Threshold must be at least two.")

        selected = list(shares)

        if len(selected) < threshold:
            raise InsufficientSharesError(
                f"Need {threshold} shares; received {len(selected)}."
            )

        if len(selected) != len({share.x for share in selected}):
            raise DuplicateShareError("Duplicate share coordinates.")

        return self.reconstruct(selected)

    @staticmethod
    def save_shares(
        shares: list[Share],
        destination: Path
    ) -> None:
        """
        Store shares as JSON.

        This is an illustrative storage mechanism. File permissions
        and access controls must be configured for the deployment.
        """

        data = [
            {"x": share.x, "y": share.y}
            for share in shares
        ]

        destination.parent.mkdir(parents=True, exist_ok=True)

        file_descriptor, temporary_name = tempfile.mkstemp(
            dir=destination.parent,
            prefix=".shares_",
            suffix=".tmp"
        )

        try:
            if os.name == "posix":
                os.fchmod(file_descriptor, 0o600)

            with os.fdopen(
                file_descriptor,
                "w",
                encoding="utf-8"
            ) as file:
                json.dump(data, file)
                file.flush()
                os.fsync(file.fileno())

            os.replace(temporary_name, destination)

        except Exception:
            try:
                os.close(file_descriptor)
            except OSError:
                pass

            Path(temporary_name).unlink(missing_ok=True)
            raise

    @staticmethod
    def load_shares(source: Path) -> list[Share]:
        try:
            with source.open("r", encoding="utf-8") as file:
                data = json.load(file)

            if not isinstance(data, list):
                raise InvalidShareError("Share file must contain a list.")

            shares = []

            for item in data:
                if not isinstance(item, dict):
                    raise InvalidShareError("Invalid share record.")

                if set(item) != {"x", "y"}:
                    raise InvalidShareError("Unexpected share fields.")

                share = Share(x=item["x"], y=item["y"])
                share.validate()
                shares.append(share)

            if len({share.x for share in shares}) != len(shares):
                raise DuplicateShareError(
                    "Share file contains duplicate coordinates."
                )

            return shares

        except (OSError, json.JSONDecodeError) as error:
            raise SecretSharingError(
                f"Unable to read share file: {error}"
            ) from error


def run_tests() -> None:
    engine = ShamirSecretSharing()

    secret = 123456789
    threshold = 3
    participants = 5

    shares = engine.split(
        secret,
        threshold,
        participants
    )

    assert len(shares) == participants

    # Every combination of threshold shares must recover the secret.
    import itertools

    for combination in itertools.combinations(shares, threshold):
        assert engine.reconstruct(combination) == secret

    # More than the threshold must also work.
    assert engine.reconstruct(shares) == secret

    # Two shares must not satisfy a three-share threshold.
    try:
        engine.reconstruct_with_threshold(shares[:2], threshold)
        raise AssertionError("Insufficient shares were accepted.")
    except InsufficientSharesError:
        pass

    # Duplicate coordinates must be rejected.
    try:
        engine.reconstruct([shares[0], shares[0], shares[1]])
        raise AssertionError("Duplicate shares were accepted.")
    except DuplicateShareError:
        pass

    # Invalid field values must be rejected.
    try:
        engine.split(PRIME, threshold, participants)
        raise AssertionError("Invalid secret was accepted.")
    except InvalidSecretError:
        pass

    print("All automated tests passed.")


def main() -> None:
    engine = ShamirSecretSharing()

    secret = 123456789
    threshold = 3
    participants = 5

    print("=" * 60)
    print("SHAMIR SECRET SHARING DEMONSTRATION")
    print("=" * 60)

    shares = engine.split(secret, threshold, participants)

    print(f"Threshold: {threshold}")
    print(f"Participants: {participants}")
    print(f"Prime field: {PRIME}")

    print("\nGenerated shares:")

    for share in shares:
        print(f"Participant {share.x}: ({share.x}, {share.y})")

    selected_shares = [shares[0], shares[2], shares[4]]

    recovered = engine.reconstruct_with_threshold(
        selected_shares,
        threshold
    )

    print("\nReconstruction:")
    print(f"Recovered secret: {recovered}")
    print(f"Verification: {recovered == secret}")

    run_tests()


if __name__ == "__main__":
    main()
