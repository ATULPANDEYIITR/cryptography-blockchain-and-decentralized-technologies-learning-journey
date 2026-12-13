#!/usr/bin/env python3
"""
Blockchain Hash Demonstration
Python 3

Features:
- SHA-256 transaction hashing
- Block creation and hashing
- Previous-hash linking
- Blockchain integrity verification
- Tampering detection
- Merkle root calculation
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from dataclasses import dataclass
from typing import Any


GENESIS_PREVIOUS_HASH = "0" * 64


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(data: Any) -> bytes:
    """Produce deterministic JSON bytes for hashing."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    ).encode("utf-8")


def calculate_merkle_root(transactions: list[str]) -> str:
    """Calculate a binary SHA-256 Merkle root."""
    if not transactions:
        return sha256(b"")

    hashes = [
        sha256(transaction.encode("utf-8"))
        for transaction in transactions
    ]

    while len(hashes) > 1:
        if len(hashes) % 2:
            hashes.append(hashes[-1])

        hashes = [
            sha256(
                bytes.fromhex(hashes[i]) +
                bytes.fromhex(hashes[i + 1])
            )
            for i in range(0, len(hashes), 2)
        ]

    return hashes[0]


@dataclass
class Block:
    index: int
    timestamp: float
    transactions: list[str]
    previous_hash: str
    merkle_root: str = ""
    nonce: int = 0

    def __post_init__(self) -> None:
        self.merkle_root = calculate_merkle_root(self.transactions)

    def calculate_hash(self) -> str:
        payload = {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": self.transactions,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "nonce": self.nonce
        }
        return sha256(canonical_json(payload))


class Blockchain:
    def __init__(self) -> None:
        self.chain: list[Block] = []
        self.hashes: list[str] = []
        self.create_genesis_block()

    def create_genesis_block(self) -> None:
        genesis = Block(
            index=0,
            timestamp=time.time(),
            transactions=["Genesis Block"],
            previous_hash=GENESIS_PREVIOUS_HASH
        )
        self.chain.append(genesis)
        self.hashes.append(genesis.calculate_hash())

    def add_block(self, transactions: list[str]) -> Block:
        if not isinstance(transactions, list) or not transactions:
            raise ValueError("Transactions must be a non-empty list.")

        if any(
            not isinstance(tx, str) or not tx.strip()
            for tx in transactions
        ):
            raise ValueError("Every transaction must be a non-empty string.")

        if len(transactions) > 1000:
            raise ValueError("Maximum 1000 transactions per block.")

        previous_hash = self.hashes[-1]

        block = Block(
            index=len(self.chain),
            timestamp=time.time(),
            transactions=transactions.copy(),
            previous_hash=previous_hash
        )

        self.chain.append(block)
        self.hashes.append(block.calculate_hash())
        return block

    def verify_chain(self) -> tuple[bool, str]:
        if not self.chain:
            return False, "Blockchain is empty."

        for index, block in enumerate(self.chain):
            if block.index != index:
                return False, f"Invalid block index at position {index}."

            if index == 0:
                if block.previous_hash != GENESIS_PREVIOUS_HASH:
                    return False, "Invalid genesis previous hash."
            else:
                if block.previous_hash != self.hashes[index - 1]:
                    return False, f"Broken link at block {index}."

            if block.merkle_root != calculate_merkle_root(
                block.transactions
            ):
                return False, f"Invalid Merkle root at block {index}."

            if block.calculate_hash() != self.hashes[index]:
                return False, f"Block {index} has been modified."

            if not isinstance(block.timestamp, (int, float)):
                return False, f"Invalid timestamp at block {index}."

            if block.timestamp < 0:
                return False, f"Negative timestamp at block {index}."

        return True, "Blockchain integrity verified."

    def tamper_with_block(
        self,
        index: int,
        transaction: str
    ) -> None:
        if not 0 <= index < len(self.chain):
            raise IndexError("Block index does not exist.")

        if not isinstance(transaction, str) or not transaction.strip():
            raise ValueError("Transaction cannot be empty.")

        self.chain[index].transactions[0] = transaction
        self.chain[index].merkle_root = calculate_merkle_root(
            self.chain[index].transactions
        )

    def display(self) -> None:
        for block, stored_hash in zip(self.chain, self.hashes):
            print(json.dumps({
                "index": block.index,
                "timestamp": block.timestamp,
                "transactions": block.transactions,
                "merkle_root": block.merkle_root,
                "previous_hash": block.previous_hash,
                "hash": stored_hash
            }, indent=2))


def main() -> int:
    blockchain = Blockchain()

    blockchain.add_block([
        "Alice sends 10 coins to Bob",
        "Bob sends 3 coins to Charlie"
    ])

    blockchain.add_block([
        "Charlie sends 2 coins to David",
        "David sends 1 coin to Eve"
    ])

    print("\nBLOCKCHAIN")
    blockchain.display()

    valid, message = blockchain.verify_chain()
    print(f"\nVerification: {message}")

    print("\nTAMPERING WITH BLOCK 1")
    blockchain.tamper_with_block(
        1,
        "Alice sends 1000 coins to Mallory"
    )

    valid, message = blockchain.verify_chain()
    print(f"Verification: {message}")

    return 0 if not valid else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, IndexError, TypeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)
