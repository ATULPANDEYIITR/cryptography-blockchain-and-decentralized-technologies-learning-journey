#!/usr/bin/env python3
"""Day 119: role-controlled escrow state machine and privacy-aware events."""
from dataclasses import dataclass, field
from enum import Enum


class State(str, Enum):
    CREATED = "CREATED"
    FUNDED = "FUNDED"
    RELEASED = "RELEASED"
    REFUNDED = "REFUNDED"


@dataclass
class Escrow:
    contract_id: str
    buyer: str
    seller: str
    arbiter: str
    amount: int
    state: State = State.CREATED
    events: list = field(default_factory=list)

    def __post_init__(self):
        if not self.contract_id or len({self.buyer, self.seller, self.arbiter}) < 3:
            raise ValueError("Contract ID and distinct roles are required.")
        if self.amount <= 0:
            raise ValueError("Escrow amount must be positive.")

    def _event(self, action: str):
        # Only pseudonymous identifiers and state are emitted.
        self.events.append({"contract_id": self.contract_id,
                            "action": action, "state": self.state.value})

    def fund(self, caller: str, amount: int):
        if caller != self.buyer or self.state != State.CREATED or amount != self.amount:
            raise PermissionError("Only buyer may fund the exact amount once.")
        self.state = State.FUNDED
        self._event("FUNDED")

    def release(self, caller: str):
        if caller not in {self.buyer, self.arbiter} or self.state != State.FUNDED:
            raise PermissionError("Release requires funded state and buyer/arbiter.")
        self.state = State.RELEASED
        self._event("RELEASED")

    def refund(self, caller: str):
        if caller != self.arbiter or self.state != State.FUNDED:
            raise PermissionError("Only arbiter may refund a funded escrow.")
        self.state = State.REFUNDED
        self._event("REFUNDED")


def main():
    escrow = Escrow("escrow-demo-01", "buyer-key-01",
                    "seller-key-01", "arbiter-key-01", 25_000)
    escrow.fund("buyer-key-01", 25_000)
    escrow.release("buyer-key-01")
    print("final state:", escrow.state.value)
    print("public events:", escrow.events)


if __name__ == "__main__":
    main()
