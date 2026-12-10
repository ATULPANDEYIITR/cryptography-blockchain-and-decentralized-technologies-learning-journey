#!/usr/bin/env python3
"""
Introduction to Blockchain
A self-contained educational blockchain implementation.

Features:
- Cryptographic hashing with SHA-256
- Transaction creation and validation
- Blocks and linked-chain structure
- Proof-of-Work mining
- Mining rewards
- Merkle roots
- Chain validation
- Tamper detection
- Transaction signatures using HMAC for educational authentication
- JSON persistence
- Blockchain statistics
- Unit-style assertions
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
from dataclasses import dataclass, field, asdict
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Optional, Any


logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s"
)

LOGGER = logging.getLogger("blockchain")

DIFFICULTY = 3
MIN_TRANSACTION_AMOUNT = Decimal("0.00000001")
MAX_TRANSACTION_AMOUNT = Decimal("1000000000")
MINING_REWARD = Decimal("10")
MAX_TRANSACTIONS_PER_BLOCK = 1000


def sha256(data: str) -> str:
    """Return the SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def normalize_amount(value: Decimal | str | int | float) -> Decimal:
    """Convert an amount into a validated decimal representation."""
    if isinstance(value, bool):
        raise ValueError("Boolean values are not valid amounts")

    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError("Invalid transaction amount")

    if not amount.is_finite():
        raise ValueError("Amount must be finite")

    if amount < MIN_TRANSACTION_AMOUNT:
        raise ValueError("Transaction amount must be positive")

    if amount > MAX_TRANSACTION_AMOUNT:
        raise ValueError("Transaction amount exceeds the limit")

    return amount.quantize(Decimal("0.00000001"))


def canonical_json(data: Any) -> str:
    """Produce deterministic JSON for cryptographic hashing."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )


def merkle_root(transaction_ids: list[str]) -> str:
    """
    Calculate a Merkle root.

    Each level combines adjacent hashes. An odd final hash is
    duplicated to maintain a complete binary hashing structure.
    """
    if not transaction_ids:
        return sha256("EMPTY_MERKLE_TREE")

    level = list(transaction_ids)

    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])

        level = [
            sha256(level[i] + level[i + 1])
            for i in range(0, len(level), 2)
        ]

    return level[0]


@dataclass
class Transaction:
    sender: str
    recipient: str
    amount: Decimal
    timestamp: float = field(default_factory=time.time)
    nonce: str = ""
    signature: str = ""
    transaction_id: str = ""

    def __post_init__(self) -> None:
        self.sender = self.sender.strip()
        self.recipient = self.recipient.strip()
        self.amount = normalize_amount(self.amount)

        if not self.sender or not self.recipient:
            raise ValueError("Sender and recipient are required")

        if len(self.sender) > 128 or len(self.recipient) > 128:
            raise ValueError("Account identifier is too long")

        if self.sender == self.recipient:
            raise ValueError("Self-transfers are not permitted")

        if not isinstance(self.timestamp, (int, float)):
            raise ValueError("Invalid transaction timestamp")

        if not 0 < self.timestamp < time.time() + 300:
            raise ValueError("Transaction timestamp is outside the allowed range")

        if not self.nonce:
            self.nonce = os.urandom(16).hex()

        if not self.transaction_id:
            self.transaction_id = sha256(
                canonical_json(self.unsigned_data())
            )

    def unsigned_data(self) -> dict[str, Any]:
        return {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": format(self.amount, "f"),
            "timestamp": self.timestamp,
            "nonce": self.nonce
        }

    def sign(self, secret: bytes) -> None:
        """Sign a transaction using an educational HMAC mechanism."""
        if not secret:
            raise ValueError("Signing secret cannot be empty")

        message = canonical_json(self.unsigned_data()).encode("utf-8")

        self.signature = hmac.new(
            secret,
            message,
            hashlib.sha256
        ).hexdigest()

    def verify_signature(self, secret: bytes) -> bool:
        if not self.signature:
            return False

        expected = hmac.new(
            secret,
            canonical_json(self.unsigned_data()).encode("utf-8"),
            hashlib.sha256
        ).hexdigest()

        return hmac.compare_digest(self.signature, expected)

    def calculate_id(self) -> str:
        return sha256(canonical_json(self.unsigned_data()))

    def to_dict(self) -> dict[str, Any]:
        result = self.unsigned_data()
        result["signature"] = self.signature
        result["transaction_id"] = self.transaction_id
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Transaction:
        return cls(
            sender=data["sender"],
            recipient=data["recipient"],
            amount=data["amount"],
            timestamp=data["timestamp"],
            nonce=data["nonce"],
            signature=data.get("signature", ""),
            transaction_id=data["transaction_id"]
        )


@dataclass
class Block:
    index: int
    timestamp: float
    transactions: list[Transaction]
    previous_hash: str
    difficulty: int
    nonce: int = 0
    hash: str = ""

    def header(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "difficulty": self.difficulty,
            "nonce": self.nonce,
            "merkle_root": merkle_root(
                [tx.transaction_id for tx in self.transactions]
            )
        }

    def calculate_hash(self) -> str:
        return sha256(canonical_json(self.header()))

    def mine(self) -> None:
        """Perform Proof-of-Work until the target is satisfied."""
        target = "0" * self.difficulty

        while True:
            candidate = self.calculate_hash()

            if candidate.startswith(target):
                self.hash = candidate
                break

            self.nonce += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.header(),
            "transactions": [
                tx.to_dict() for tx in self.transactions
            ],
            "hash": self.hash
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Block:
        transactions = [
            Transaction.from_dict(item)
            for item in data["transactions"]
        ]

        return cls(
            index=data["index"],
            timestamp=data["timestamp"],
            transactions=transactions,
            previous_hash=data["previous_hash"],
            difficulty=data["difficulty"],
            nonce=data["nonce"],
            hash=data["hash"]
        )


class Blockchain:
    def __init__(
        self,
        difficulty: int = DIFFICULTY,
        mining_reward: Decimal = MINING_REWARD
    ) -> None:
        if not 1 <= difficulty <= 6:
            raise ValueError("Difficulty must be between 1 and 6")

        self.difficulty = difficulty
        self.mining_reward = normalize_amount(mining_reward)
        self.chain: list[Block] = []
        self.pending_transactions: list[Transaction] = []
        self.confirmed_transaction_ids: set[str] = set()

        self._create_genesis_block()

    def _create_genesis_block(self) -> None:
        genesis = Block(
            index=0,
            timestamp=1700000000.0,
            transactions=[],
            previous_hash="0" * 64,
            difficulty=self.difficulty
        )

        genesis.mine()
        self.chain.append(genesis)

    @property
    def latest_block(self) -> Block:
        return self.chain[-1]

    def add_transaction(self, transaction: Transaction) -> None:
        if transaction.calculate_id() != transaction.transaction_id:
            raise ValueError("Transaction identifier mismatch")

        if transaction.transaction_id in self.confirmed_transaction_ids:
            raise ValueError("Transaction already confirmed")

        if any(
            tx.transaction_id == transaction.transaction_id
            for tx in self.pending_transactions
        ):
            raise ValueError("Duplicate pending transaction")

        if len(self.pending_transactions) >= MAX_TRANSACTIONS_PER_BLOCK:
            raise ValueError("Pending transaction limit reached")

        self.pending_transactions.append(transaction)

    def mine_pending_transactions(self, miner_address: str) -> Block:
        """Create a block and reward the miner."""
        miner_address = miner_address.strip()

        if not miner_address or len(miner_address) > 128:
            raise ValueError("Invalid miner address")

        if not self.pending_transactions:
            raise ValueError("No pending transactions to mine")

        reward = Transaction(
            sender="NETWORK",
            recipient=miner_address,
            amount=self.mining_reward
        )

        transactions = self.pending_transactions + [reward]

        block = Block(
            index=len(self.chain),
            timestamp=time.time(),
            transactions=transactions,
            previous_hash=self.latest_block.hash,
            difficulty=self.difficulty
        )

        LOGGER.info("Mining block %s", block.index)

        block.mine()

        self.chain.append(block)

        for transaction in self.pending_transactions:
            self.confirmed_transaction_ids.add(
                transaction.transaction_id
            )

        self.confirmed_transaction_ids.add(reward.transaction_id)
        self.pending_transactions = []

        LOGGER.info("Block mined: %s", block.hash)

        return block

    def get_balance(self, address: str) -> Decimal:
        balance = Decimal("0")

        for block in self.chain:
            for transaction in block.transactions:
                if transaction.sender == address:
                    balance -= transaction.amount

                if transaction.recipient == address:
                    balance += transaction.amount

        return balance

    def validate_chain(self) -> tuple[bool, str]:
        """Validate hashes, linkage, transaction IDs and Merkle roots."""
        if not self.chain:
            return False, "Blockchain is empty"

        genesis = self.chain[0]

        if genesis.index != 0:
            return False, "Invalid genesis index"

        if genesis.previous_hash != "0" * 64:
            return False, "Invalid genesis previous hash"

        if genesis.hash != genesis.calculate_hash():
            return False, "Genesis hash mismatch"

        seen_ids: set[str] = set()

        for index in range(1, len(self.chain)):
            current = self.chain[index]
            previous = self.chain[index - 1]

            if current.index != index:
                return False, f"Invalid block index: {index}"

            if current.previous_hash != previous.hash:
                return False, f"Broken chain linkage at block {index}"

            if current.hash != current.calculate_hash():
                return False, f"Block hash mismatch at block {index}"

            if not current.hash.startswith(
                "0" * current.difficulty
            ):
                return False, f"Invalid proof-of-work at block {index}"

            if current.timestamp < previous.timestamp:
                return False, f"Invalid timestamp at block {index}"

            for transaction in current.transactions:
                if transaction.calculate_id() != transaction.transaction_id:
                    return False, "Invalid transaction identifier"

                if transaction.transaction_id in seen_ids:
                    return False, "Duplicate confirmed transaction"

                seen_ids.add(transaction.transaction_id)

        return True, "Blockchain is valid"

    def statistics(self) -> dict[str, Any]:
        transaction_count = sum(
            len(block.transactions)
            for block in self.chain
        )

        return {
            "blocks": len(self.chain),
            "transactions": transaction_count,
            "pending_transactions": len(self.pending_transactions),
            "difficulty": self.difficulty,
            "latest_hash": self.latest_block.hash,
            "valid": self.validate_chain()[0]
        }

    def save(self, filepath: str) -> None:
        """Persist blockchain data using an atomic file replacement."""
        path = Path(filepath)

        payload = {
            "difficulty": self.difficulty,
            "mining_reward": format(self.mining_reward, "f"),
            "chain": [block.to_dict() for block in self.chain],
            "pending_transactions": [
                tx.to_dict() for tx in self.pending_transactions
            ]
        }

        temporary_path = path.with_suffix(path.suffix + ".tmp")

        try:
            path.parent.mkdir(parents=True, exist_ok=True)

            temporary_path.write_text(
                json.dumps(payload, indent=2),
                encoding="utf-8"
            )

            temporary_path.replace(path)

        except OSError as exc:
            temporary_path.unlink(missing_ok=True)
            raise RuntimeError("Blockchain persistence failed") from exc

    @classmethod
    def load(cls, filepath: str) -> Blockchain:
        path = Path(filepath)

        try:
            payload = json.loads(path.read_text(encoding="utf-8"))

            blockchain = cls(
                difficulty=payload["difficulty"],
                mining_reward=Decimal(payload["mining_reward"])
            )

            blockchain.chain = [
                Block.from_dict(item)
                for item in payload["chain"]
            ]

            blockchain.pending_transactions = [
                Transaction.from_dict(item)
                for item in payload["pending_transactions"]
            ]

            valid, message = blockchain.validate_chain()

            if not valid:
                raise ValueError(f"Invalid saved blockchain: {message}")

            blockchain.confirmed_transaction_ids = {
                tx.transaction_id
                for block in blockchain.chain
                for tx in block.transactions
            }

            return blockchain

        except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise RuntimeError("Unable to load blockchain") from exc


def demonstrate_blockchain() -> None:
    print("\n=== BLOCKCHAIN INTRODUCTION ===")

    blockchain = Blockchain(difficulty=3)

    secret_alice = b"alice-educational-secret"
    secret_bob = b"bob-educational-secret"

    transaction_one = Transaction(
        sender="Alice",
        recipient="Bob",
        amount="25.50"
    )
    transaction_one.sign(secret_alice)

    assert transaction_one.verify_signature(secret_alice)
    assert not transaction_one.verify_signature(secret_bob)

    transaction_two = Transaction(
        sender="Bob",
        recipient="Charlie",
        amount="5.25"
    )

    blockchain.add_transaction(transaction_one)
    blockchain.add_transaction(transaction_two)

    block = blockchain.mine_pending_transactions("Miner-01")

    print("\nMined block:")
    print(json.dumps(block.to_dict(), indent=2))

    print("\nBalances:")

    for account in ("Alice", "Bob", "Charlie", "Miner-01"):
        print(f"{account}: {blockchain.get_balance(account)}")

    valid, message = blockchain.validate_chain()

    print("\nChain validation:", message)

    print("\nBlockchain statistics:")
    print(json.dumps(blockchain.statistics(), indent=2))

    blockchain.save("blockchain_data.json")

    restored = Blockchain.load("blockchain_data.json")

    assert restored.validate_chain()[0]
    assert restored.latest_block.hash == blockchain.latest_block.hash

    print("\nPersistence test: PASSED")

    # Demonstrate tamper detection.
    original = blockchain.chain[1].transactions[0].amount

    blockchain.chain[1].transactions[0].amount = Decimal("99.99")

    valid, message = blockchain.validate_chain()

    print("Tamper detection:", message)

    assert not valid

    blockchain.chain[1].transactions[0].amount = original

    assert blockchain.validate_chain()[0]

    # Demonstrate Merkle root calculation.
    root = merkle_root([
        sha256("transaction-a"),
        sha256("transaction-b"),
        sha256("transaction-c")
    ])

    print("\nSample Merkle root:", root)


if __name__ == "__main__":
    demonstrate_blockchain()
