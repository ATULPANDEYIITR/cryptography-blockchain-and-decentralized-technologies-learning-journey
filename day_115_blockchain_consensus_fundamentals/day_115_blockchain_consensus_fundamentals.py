#!/usr/bin/env python3
"""Day 115: quorum arithmetic and a deliberately simplified committee vote."""
from collections import Counter
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class Committee:
    members: frozenset[str]
    max_byzantine: int

    def __post_init__(self):
        n = len(self.members)
        f = self.max_byzantine
        if n == 0 or f < 0 or n < 3 * f + 1:
            raise ValueError("Committee must satisfy n >= 3f + 1.")

    @property
    def quorum(self) -> int:
        return 2 * self.max_byzantine + 1

    def decide(self, votes: Iterable[tuple[str, str]]) -> str | None:
        accepted = {}
        for voter, proposal in votes:
            if voter not in self.members:
                raise ValueError(f"Unknown committee member: {voter}")
            if voter in accepted:
                raise ValueError(f"Duplicate vote from: {voter}")
            accepted[voter] = proposal
        counts = Counter(accepted.values())
        winners = [proposal for proposal, count in counts.items()
                   if count >= self.quorum]
        return winners[0] if len(winners) == 1 else None


def main():
    committee = Committee(frozenset({"V1", "V2", "V3", "V4"}), 1)
    votes = [("V1", "block-42"), ("V2", "block-42"),
             ("V3", "block-42"), ("V4", "block-41")]
    print("committee_size:", len(committee.members))
    print("assumed_fault_tolerance:", committee.max_byzantine)
    print("quorum:", committee.quorum)
    print("decision:", committee.decide(votes))
    print("two-vote decision:", committee.decide(votes[:2]))


if __name__ == "__main__":
    main()
