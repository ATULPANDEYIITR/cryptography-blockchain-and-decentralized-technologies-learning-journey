#!/usr/bin/env python3
"""
Blockchain Transaction Ledger
Python 3 implementation using SHA-256 hash chaining.

Input format:
sender,recipient,amount_minor,timestamp_epoch

Example:
alice,bob,10000,1765500000
bob,carol,2500,1765500100
"""

import hashlib
import re
import sys
import json
from dataclasses import dataclass, asdict
from typing import Dict, List

GENESIS_HASH = "0" * 64
ACCOUNT_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,31}$")

INITIAL_BALANCES = {
    "alice": 100000,
    "bob": 50000,
    "carol": 0,
}


@dataclass(frozen=True)
class Transaction:
    transaction_id: int
    sender: str
    recipient: str
    amount_minor: int
    timestamp: int
    previous_hash: str
    transaction_hash: str


class BlockchainLedger:
    def __init__(self, initial_balances: Dict[str, int]):
        if not initial_balances:
            raise ValueError("At least one account is required.")

        self.initial_balances = dict(initial_balances)
        self.balances = dict(initial_balances)
        self.transactions: List[Transaction] = []
        self.last_hash = GENESIS_HASH
        self.last_timestamp = 0

        for account, balance in self.initial_balances.items():
            if not ACCOUNT_PATTERN.fullmatch(account):
                raise ValueError(f"Invalid account: {account}")
            if not isinstance(balance, int) or isinstance(balance, bool):
                raise ValueError("Balances must be integers.")
            if balance < 0:
                raise ValueError("Initial balances cannot be negative.")

    @staticmethod
    def calculate_hash(
        transaction_id: int,
        sender: str,
        recipient: str,
        amount_minor: int,
        timestamp: int,
        previous_hash: str,
    ) -> str:
        payload = (
            f"{transaction_id}|{sender}|{recipient}|"
            f"{amount_minor}|{timestamp}|{previous_hash}"
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def transfer(
        self,
        sender: str,
        recipient: str,
        amount_minor: int,
        timestamp: int,
    ) -> Transaction:

        if not ACCOUNT_PATTERN.fullmatch(sender):
            raise ValueError("Invalid sender account.")

        if not ACCOUNT_PATTERN.fullmatch(recipient):
            raise ValueError("Invalid recipient account.")

        if sender not in self.balances or recipient not in self.balances:
            raise ValueError("Unknown account.")

        if sender == recipient:
            raise ValueError("Self-transfers are not permitted.")

        if not isinstance(amount_minor, int) or isinstance(amount_minor, bool):
            raise ValueError("Amount must be an integer in minor units.")

        if amount_minor <= 0:
            raise ValueError("Transaction amount must be positive.")

        if not isinstance(timestamp, int) or isinstance(timestamp, bool):
            raise ValueError("Timestamp must be an integer.")

        if timestamp <= 0 or timestamp < self.last_timestamp:
            raise ValueError("Invalid or out-of-order timestamp.")

        if self.balances[sender] < amount_minor:
            raise ValueError("Insufficient funds.")

        transaction_id = len(self.transactions) + 1
        previous_hash = self.last_hash

        transaction_hash = self.calculate_hash(
            transaction_id,
            sender,
            recipient,
            amount_minor,
            timestamp,
            previous_hash,
        )

        transaction = Transaction(
            transaction_id=transaction_id,
            sender=sender,
            recipient=recipient,
            amount_minor=amount_minor,
            timestamp=timestamp,
            previous_hash=previous_hash,
            transaction_hash=transaction_hash,
        )

        # Commit balance changes only after all validation succeeds.
        self.balances[sender] -= amount_minor
        self.balances[recipient] += amount_minor
        self.transactions.append(transaction)

        self.last_hash = transaction_hash
        self.last_timestamp = timestamp

        return transaction

    def verify_chain(self) -> bool:
        balances = dict(self.initial_balances)
        previous_hash = GENESIS_HASH
        previous_timestamp = 0

        for expected_id, tx in enumerate(self.transactions, start=1):
            if tx.transaction_id != expected_id:
                return False

            if tx.previous_hash != previous_hash:
                return False

            if tx.sender not in balances or tx.recipient not in balances:
                return False

            if tx.sender == tx.recipient:
                return False

            if tx.amount_minor <= 0:
                return False

            if tx.timestamp <= 0 or tx.timestamp < previous_timestamp:
                return False

            if balances[tx.sender] < tx.amount_minor:
                return False

            expected_hash = self.calculate_hash(
                tx.transaction_id,
                tx.sender,
                tx.recipient,
                tx.amount_minor,
                tx.timestamp,
                tx.previous_hash,
            )

            if expected_hash != tx.transaction_hash:
                return False

            balances[tx.sender] -= tx.amount_minor
            balances[tx.recipient] += tx.amount_minor

            previous_hash = tx.transaction_hash
            previous_timestamp = tx.timestamp

        return balances == self.balances and previous_hash == self.last_hash

    def export(self) -> dict:
        return {
            "chain_valid": self.verify_chain(),
            "transaction_count": len(self.transactions),
            "balances_minor_units": self.balances,
            "transactions": [
                asdict(tx) for tx in self.transactions
            ],
        }


def main():
    ledger = BlockchainLedger(INITIAL_BALANCES)

    lines = [line.strip() for line in sys.stdin if line.strip()]

    if not lines:
        lines = [
            "alice,bob,10000,1765500000",
            "bob,carol,2500,1765500100",
        ]

    for line_number, line in enumerate(lines, start=1):
        try:
            fields = line.split(",")

            if len(fields) != 4:
                raise ValueError(
                    "Expected sender,recipient,amount_minor,timestamp."
                )

            sender, recipient = fields[0].strip(), fields[1].strip()
            amount = int(fields[2].strip())
            timestamp = int(fields[3].strip())

            tx = ledger.transfer(sender, recipient, amount, timestamp)

            print(
                f"ACCEPTED: Transaction #{tx.transaction_id} "
                f"Hash={tx.transaction_hash}"
            )

        except (ValueError, OverflowError) as exc:
            print(f"REJECTED: Line {line_number}: {exc}")

    result = ledger.export()

    print("\nBLOCKCHAIN LEDGER")
    print(json.dumps(result, indent=2))

    if not result["chain_valid"]:
        print("SECURITY ERROR: Blockchain integrity verification failed.")
        sys.exit(1)


if __name__ == "__main__":
    main()
