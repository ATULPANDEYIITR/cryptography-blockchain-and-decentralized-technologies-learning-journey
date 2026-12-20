#!/usr/bin/env python3
"""Day 117: educational stake-weighted validator selection and penalty model."""
from dataclasses import dataclass
import secrets
from typing import List


@dataclass
class Validator:
    validator_id: str
    stake: int
    active: bool = True


class ValidatorSet:
    def __init__(self, validators: List[Validator], minimum_stake: int):
        if minimum_stake <= 0:
            raise ValueError("Minimum stake must be positive.")
        ids = [v.validator_id for v in validators]
        if len(ids) != len(set(ids)) or any(v.stake < 0 for v in validators):
            raise ValueError("Duplicate validator or negative stake.")
        self.validators = validators
        self.minimum_stake = minimum_stake

    def eligible(self):
        return [v for v in self.validators
                if v.active and v.stake >= self.minimum_stake]

    def select_proposer(self) -> Validator:
        candidates = self.eligible()
        total = sum(v.stake for v in candidates)
        if total <= 0:
            raise RuntimeError("No eligible stake is available.")
        ticket = secrets.randbelow(total)
        cumulative = 0
        for validator in candidates:
            cumulative += validator.stake
            if ticket < cumulative:
                return validator
        raise AssertionError("Weighted selection invariant failed.")

    def reward(self, validator_id: str, amount: int):
        if amount < 0:
            raise ValueError("Reward cannot be negative.")
        self._find(validator_id).stake += amount

    def slash(self, validator_id: str, amount: int):
        if amount < 0:
            raise ValueError("Penalty cannot be negative.")
        validator = self._find(validator_id)
        validator.stake = max(0, validator.stake - amount)

    def _find(self, validator_id):
        for validator in self.validators:
            if validator.validator_id == validator_id:
                return validator
        raise KeyError("Unknown validator.")


def main():
    validators = ValidatorSet([
        Validator("validator-A", 60_000),
        Validator("validator-B", 30_000),
        Validator("validator-C", 5_000),
        Validator("validator-D", 90_000, active=False),
    ], minimum_stake=10_000)
    proposer = validators.select_proposer()
    print("eligible:", [v.validator_id for v in validators.eligible()])
    print("selected proposer:", proposer.validator_id)
    validators.reward(proposer.validator_id, 500)
    validators.slash("validator-B", 2_000)
    print("updated stakes:", {v.validator_id: v.stake for v in validators.validators})


if __name__ == "__main__":
    main()
