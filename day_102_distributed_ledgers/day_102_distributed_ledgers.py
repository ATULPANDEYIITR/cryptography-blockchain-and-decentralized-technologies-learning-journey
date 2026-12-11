#!/usr/bin/env python3
"""
Distributed Ledger Simulation
==============================

Implements:
- Cryptographically linked blocks using SHA-256.
- Digitally authenticated transactions using HMAC-SHA256.
- Transaction validation and pending transaction management.
- Proof-of-work mining.
- Chain integrity verification.
- Multiple independent ledger nodes.
- Longest-valid-chain consensus.
- Fork detection and chain synchronization.
- Atomic JSON persistence.
- Unit-style assertions and failure handling.

Educational permissioned-ledger simulation.
HMAC keys are shared secrets, not public-key signatures.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import tempfile
import time
import uuid

from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path
from typing import Any


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
logger = logging.getLogger("distributed-ledger")


class LedgerError(Exception):
    """Base exception for ledger operations."""


class ValidationError(LedgerError):
    """Invalid transaction or block."""


class ConsensusError(LedgerError):
    """Consensus operation failed."""


class TransactionStatus(str, Enum):
    PENDING = "PENDING"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class Transaction:
    transaction_id: str
    sender: str
    receiver: str
    amount: int
    timestamp: float
    nonce: int
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id,
            "sender": self.sender,
            "receiver": self.receiver,
            "amount": self.amount,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
        }

    def to_dict(self) -> dict[str, Any]:
        result = self.payload()
        result["signature"] = self.signature
        return result

    @staticmethod
    def from_dict(data: dict[str, Any]) -> Transaction:
        return Transaction(**data)


@dataclass
class Block:
    index: int
    timestamp: float
    transactions: list[Transaction]
    previous_hash: str
    nonce: int
    block_hash: str

    def calculate_hash(self) -> str:
        content = {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": [
                tx.to_dict() for tx in self.transactions
            ],
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
        }

        encoded = json.dumps(
            content,
            sort_keys=True,
            separators=(",", ":")
        ).encode("utf-8")

        return hashlib.sha256(encoded).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": [
                tx.to_dict() for tx in self.transactions
            ],
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
            "block_hash": self.block_hash,
        }

    @staticmethod
    def from_dict(data: dict[str, Any]) -> Block:
        return Block(
            index=data["index"],
            timestamp=data["timestamp"],
            transactions=[
                Transaction.from_dict(tx)
                for tx in data["transactions"]
            ],
            previous_hash=data["previous_hash"],
            nonce=data["nonce"],
            block_hash=data["block_hash"],
        )


class IdentityRegistry:
    """Manages participant credentials for the demonstration."""

    def __init__(self):
        self.keys: dict[str, bytes] = {}

    def register(self, identity: str, secret: bytes) -> None:
        if not identity or len(identity) > 100:
            raise ValidationError("Invalid identity")

        if len(secret) < 16:
            raise ValidationError("Secret must contain at least 16 bytes")

        if identity in self.keys:
            raise ValidationError("Identity already registered")

        self.keys[identity] = secret

    def sign(self, identity: str, payload: dict[str, Any]) -> str:
        key = self.keys.get(identity)

        if key is None:
            raise ValidationError("Unknown identity")

        message = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":")
        ).encode()

        return hmac.new(
            key,
            message,
            hashlib.sha256
        ).hexdigest()

    def verify(self, transaction: Transaction) -> bool:
        key = self.keys.get(transaction.sender)

        if key is None:
            return False

        expected = self.sign(
            transaction.sender,
            transaction.payload()
        )

        return hmac.compare_digest(expected, transaction.signature)


class Ledger:
    """Maintains an append-only chain of verified blocks."""

    def __init__(
        self,
        registry: IdentityRegistry,
        difficulty: int = 3,
        max_transactions: int = 100
    ):
        if not 1 <= difficulty <= 5:
            raise ValueError("Difficulty must be between 1 and 5")

        if max_transactions < 1:
            raise ValueError("Invalid transaction capacity")

        self.registry = registry
        self.difficulty = difficulty
        self.max_transactions = max_transactions
        self.chain: list[Block] = []
        self.pending: dict[str, Transaction] = {}
        self.confirmed_ids: set[str] = set()
        self.balances: dict[str, int] = {}

        self._create_genesis()

    def _create_genesis(self) -> None:
        genesis = Block(
            index=0,
            timestamp=0.0,
            transactions=[],
            previous_hash="0" * 64,
            nonce=0,
            block_hash=""
        )
        genesis.block_hash = genesis.calculate_hash()
        self.chain.append(genesis)

    @property
    def last_block(self) -> Block:
        return self.chain[-1]

    def create_transaction(
        self,
        sender: str,
        receiver: str,
        amount: int,
        nonce: int
    ) -> Transaction:

        if not isinstance(amount, int) or isinstance(amount, bool):
            raise ValidationError("Amount must be an integer")

        if amount <= 0:
            raise ValidationError("Amount must be positive")

        if not sender or not receiver or sender == receiver:
            raise ValidationError("Invalid transaction participants")

        if not isinstance(nonce, int) or nonce < 0:
            raise ValidationError("Invalid nonce")

        payload = {
            "transaction_id": str(uuid.uuid4()),
            "sender": sender,
            "receiver": receiver,
            "amount": amount,
            "timestamp": time.time(),
            "nonce": nonce,
        }

        signature = self.registry.sign(sender, payload)

        return Transaction(
            **payload,
            signature=signature
        )

    def submit_transaction(self, tx: Transaction) -> None:
        if tx.transaction_id in self.confirmed_ids:
            raise ValidationError("Transaction already confirmed")

        if tx.transaction_id in self.pending:
            raise ValidationError("Duplicate pending transaction")

        if not self.registry.verify(tx):
            raise ValidationError("Invalid transaction signature")

        if tx.amount <= 0:
            raise ValidationError("Invalid amount")

        if tx.sender == tx.receiver:
            raise ValidationError("Self-transfer is not permitted")

        if tx.timestamp > time.time() + 60:
            raise ValidationError("Transaction timestamp is in the future")

        expected_nonce = sum(
            1 for pending in self.pending.values()
            if pending.sender == tx.sender
        )

        confirmed_nonce = self._confirmed_nonce(tx.sender)

        if tx.nonce != confirmed_nonce + expected_nonce:
            raise ValidationError("Unexpected transaction nonce")

        available = self.balances.get(tx.sender, 0)

        reserved = sum(
            pending.amount
            for pending in self.pending.values()
            if pending.sender == tx.sender
        )

        if available - reserved < tx.amount:
            raise ValidationError("Insufficient available balance")

        self.pending[tx.transaction_id] = tx
        logger.info("Accepted transaction %s", tx.transaction_id)

    def _confirmed_nonce(self, identity: str) -> int:
        return sum(
            1
            for block in self.chain
            for tx in block.transactions
            if tx.sender == identity
        )

    def _validate_transaction_sequence(
        self,
        transactions: list[Transaction],
        initial_balances: dict[str, int],
        initial_nonces: dict[str, int]
    ) -> tuple[dict[str, int], dict[str, int]]:

        balances = dict(initial_balances)
        nonces = dict(initial_nonces)
        seen: set[str] = set()

        for tx in transactions:
            if tx.transaction_id in seen:
                raise ValidationError("Duplicate transaction in block")

            seen.add(tx.transaction_id)

            if not self.registry.verify(tx):
                raise ValidationError("Invalid transaction signature")

            if tx.amount <= 0 or tx.sender == tx.receiver:
                raise ValidationError("Invalid transaction")

            expected_nonce = nonces.get(tx.sender, 0)

            if tx.nonce != expected_nonce:
                raise ValidationError("Invalid transaction nonce")

            if balances.get(tx.sender, 0) < tx.amount:
                raise ValidationError("Insufficient funds")

            balances[tx.sender] = (
                balances.get(tx.sender, 0) - tx.amount
            )
            balances[tx.receiver] = (
                balances.get(tx.receiver, 0) + tx.amount
            )
            nonces[tx.sender] = expected_nonce + 1

        return balances, nonces

    def mine_block(self, miner: str) -> Block:
        if not self.pending:
            raise LedgerError("No pending transactions")

        if not miner:
            raise ValidationError("Miner identity is required")

        transactions = list(self.pending.values())[
            :self.max_transactions
        ]

        balances, _ = self._validate_transaction_sequence(
            transactions,
            self.balances,
            self._current_nonces()
        )

        block = Block(
            index=len(self.chain),
            timestamp=time.time(),
            transactions=transactions,
            previous_hash=self.last_block.block_hash,
            nonce=0,
            block_hash=""
        )

        target = "0" * self.difficulty

        # Proof of work searches for a hash with the required prefix.
        while True:
            block.block_hash = block.calculate_hash()

            if block.block_hash.startswith(target):
                break

            block.nonce += 1

        if block.calculate_hash() != block.block_hash:
            raise LedgerError("Mining integrity failure")

        self.chain.append(block)
        self.balances = balances

        for tx in transactions:
            self.confirmed_ids.add(tx.transaction_id)
            self.pending.pop(tx.transaction_id, None)

        logger.info(
            "Block %s mined by %s with %s transactions",
            block.index,
            miner,
            len(transactions)
        )

        return block

    def _current_nonces(self) -> dict[str, int]:
        result: dict[str, int] = {}

        for block in self.chain:
            for tx in block.transactions:
                result[tx.sender] = result.get(tx.sender, 0) + 1

        return result

    def validate_chain(self) -> bool:
        if not self.chain:
            return False

        balances: dict[str, int] = {}
        nonces: dict[str, int] = {}
        transaction_ids: set[str] = set()

        for index, block in enumerate(self.chain):
            if block.index != index:
                return False

            if block.calculate_hash() != block.block_hash:
                return False

            if index == 0:
                if (
                    block.previous_hash != "0" * 64
                    or block.transactions
                    or block.timestamp != 0.0
                ):
                    return False
                continue

            previous = self.chain[index - 1]

            if block.previous_hash != previous.block_hash:
                return False

            if not block.block_hash.startswith(
                "0" * self.difficulty
            ):
                return False

            if len(block.transactions) > self.max_transactions:
                return False

            try:
                for tx in block.transactions:
                    if tx.transaction_id in transaction_ids:
                        return False

                balances, nonces = self._validate_transaction_sequence(
                    block.transactions,
                    balances,
                    nonces
                )

                transaction_ids.update(
                    tx.transaction_id for tx in block.transactions
                )

            except ValidationError:
                return False

        return True

    def export_chain(self) -> list[dict[str, Any]]:
        return [block.to_dict() for block in self.chain]

    def replace_chain(self, candidate: list[Block]) -> bool:
        if len(candidate) <= len(self.chain):
            return False

        original_chain = self.chain
        original_balances = self.balances
        original_ids = self.confirmed_ids

        try:
            self.chain = candidate

            if not self.validate_chain():
                raise ConsensusError("Candidate chain is invalid")

            balances: dict[str, int] = {}

            for block in candidate[1:]:
                for tx in block.transactions:
                    balances[tx.sender] = (
                        balances.get(tx.sender, 0) - tx.amount
                    )
                    balances[tx.receiver] = (
                        balances.get(tx.receiver, 0) + tx.amount
                    )

            self.balances = balances
            self.confirmed_ids = {
                tx.transaction_id
                for block in candidate
                for tx in block.transactions
            }

            confirmed = self.confirmed_ids

            self.pending = {
                tx_id: tx
                for tx_id, tx in self.pending.items()
                if tx_id not in confirmed
            }

            logger.info("Ledger synchronized with longer valid chain")
            return True

        except Exception:
            self.chain = original_chain
            self.balances = original_balances
            self.confirmed_ids = original_ids
            raise

    def save(self, filepath: str) -> None:
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)

        payload = {
            "difficulty": self.difficulty,
            "max_transactions": self.max_transactions,
            "chain": self.export_chain(),
        }

        temporary = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=path.parent,
                delete=False
            ) as file:
                temporary = file.name
                json.dump(payload, file, separators=(",", ":"))
                file.flush()
                os.fsync(file.fileno())

            os.replace(temporary, path)

        except OSError:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)
            raise

    @classmethod
    def load(
        cls,
        filepath: str,
        registry: IdentityRegistry
    ) -> Ledger:

        with open(filepath, encoding="utf-8") as file:
            data = json.load(file)

        ledger = cls(
            registry,
            difficulty=data["difficulty"],
            max_transactions=data["max_transactions"]
        )

        candidate = [
            Block.from_dict(block)
            for block in data["chain"]
        ]

        if not ledger.replace_chain(candidate):
            if len(candidate) != 1 or not ledger.validate_chain():
                raise ValidationError("Persisted ledger is invalid")

        return ledger


class Network:
    """Coordinates independent nodes using longest-valid-chain selection."""

    def __init__(self, nodes: list[Ledger]):
        if not nodes:
            raise ValueError("Network requires at least one node")

        self.nodes = nodes

    def synchronize(self) -> int:
        candidates = [
            node for node in self.nodes
            if node.validate_chain()
        ]

        if not candidates:
            raise ConsensusError("No valid ledger available")

        # A deterministic tie-breaker is used for this simulation.
        best = max(
            candidates,
            key=lambda node: (
                len(node.chain),
                node.last_block.block_hash
            )
        )

        updated = 0

        for node in self.nodes:
            if node is best:
                continue

            if node.replace_chain(best.chain):
                updated += 1

        return updated


def run_demo() -> None:
    registry = IdentityRegistry()

    registry.register("BANK_A", b"bank-a-secret-key-2026")
    registry.register("BANK_B", b"bank-b-secret-key-2026")
    registry.register("BANK_C", b"bank-c-secret-key-2026")

    primary = Ledger(registry, difficulty=2)
    secondary = Ledger(registry, difficulty=2)

    # Initial funding is represented by a controlled genesis allocation.
    primary.balances = {
        "BANK_A": 1000,
        "BANK_B": 500,
        "BANK_C": 100,
    }

    secondary.balances = dict(primary.balances)

    tx1 = primary.create_transaction(
        "BANK_A", "BANK_B", 150, 0
    )
    primary.submit_transaction(tx1)

    tx2 = primary.create_transaction(
        "BANK_B", "BANK_C", 50, 0
    )
    primary.submit_transaction(tx2)

    primary.mine_block("VALIDATOR_01")

    assert primary.validate_chain()
    assert primary.balances["BANK_A"] == 850
    assert primary.balances["BANK_B"] == 600
    assert primary.balances["BANK_C"] == 150

    network = Network([primary, secondary])

    updated = network.synchronize()

    assert updated == 1
    assert secondary.validate_chain()
    assert len(secondary.chain) == len(primary.chain)

    # Invalid signatures must be rejected.
    forged = Transaction(
        transaction_id=str(uuid.uuid4()),
        sender="BANK_A",
        receiver="BANK_C",
        amount=100,
        timestamp=time.time(),
        nonce=1,
        signature="invalid"
    )

    try:
        primary.submit_transaction(forged)
    except ValidationError as exc:
        logger.info("Expected security rejection: %s", exc)

    # Demonstrate persistence and reload.
    with tempfile.TemporaryDirectory() as directory:
        filename = str(Path(directory) / "ledger.json")
        primary.save(filename)

        restored = Ledger.load(filename, registry)

        assert restored.validate_chain()
        assert len(restored.chain) == len(primary.chain)

    print("\nDISTRIBUTED LEDGER REPORT")
    print("=" * 45)
    print("Blocks:", len(primary.chain))
    print("Transactions:", len(primary.confirmed_ids))
    print("Chain valid:", primary.validate_chain())
    print("Nodes synchronized:", updated)
    print("Balances:", primary.balances)
    print("Persistence verified: True")


if __name__ == "__main__":
    try:
        run_demo()
    except (LedgerError, OSError, ValueError, KeyError) as exc:
        logger.exception("Ledger execution failed: %s", exc)
        raise SystemExit(1)
