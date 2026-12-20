#!/usr/bin/env python3
"""Day 118: simplified fork choice constrained by a finality checkpoint."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Fork:
    branch_id: str
    common_ancestor_height: int
    tip_height: int
    cumulative_work: int


class ForkChoice:
    def __init__(self, finalized_height: int, current: Fork):
        if finalized_height < 0:
            raise ValueError("Finalized height cannot be negative.")
        self.finalized_height = finalized_height
        self.current = current

    def consider(self, candidate: Fork) -> tuple[bool, str]:
        if not candidate.branch_id or candidate.cumulative_work < 0:
            return False, "malformed candidate"
        if candidate.tip_height < candidate.common_ancestor_height:
            return False, "tip precedes common ancestor"
        if candidate.common_ancestor_height < self.finalized_height:
            return False, "candidate conflicts with finality checkpoint"
        if candidate.cumulative_work <= self.current.cumulative_work:
            return False, "candidate is not preferred by cumulative work"
        self.current = candidate
        return True, "candidate selected"


def main():
    current = Fork("branch-A", 5, 8, 100)
    choice = ForkChoice(finalized_height=5, current=current)
    preferred = Fork("branch-B", 5, 9, 125)
    conflicting = Fork("branch-C", 4, 12, 999)
    print("preferred branch:", choice.consider(preferred))
    print("deep conflicting fork:", choice.consider(conflicting))
    print("selected tip:", choice.current.branch_id, choice.current.tip_height)


if __name__ == "__main__":
    main()
