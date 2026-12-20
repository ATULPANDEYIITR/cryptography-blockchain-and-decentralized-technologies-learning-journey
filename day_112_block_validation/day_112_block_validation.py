#!/usr/bin/env python3
"""Day 112: validate block linkage, transaction commitment, time, and toy work."""
from dataclasses import dataclass
import hashlib
import json
import time
from typing import List


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def merkle_root(transactions: List[str]) -> str:
    if not transactions:
        return sha256("EMPTY")
    level = [sha256("LEAF|" + tx) for tx in transactions]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256("NODE|" + level[i] + level[i + 1])
                 for i in range(0, len(level), 2)]
    return level[0]


@dataclass(frozen=True)
class Block:
    height: int
    previous_hash: str
    timestamp: int
    transactions: List[str]
    root: str
    nonce: int
    block_hash: str

    @staticmethod
    def header_hash(height, previous_hash, timestamp, root, nonce) -> str:
        header = json.dumps(
            [height, previous_hash, timestamp, root, nonce],
            separators=(",", ":")
        )
        return sha256(header)

    @classmethod
    def build(cls, parent, transactions, difficulty=1):
        root = merkle_root(transactions)
        timestamp = max(int(time.time()), parent.timestamp + 1)
        nonce = 0
        while True:
            candidate_hash = cls.header_hash(
                parent.height + 1, parent.block_hash, timestamp, root, nonce
            )
            if candidate_hash.startswith("0" * difficulty):
                return cls(parent.height + 1, parent.block_hash, timestamp,
                           transactions, root, nonce, candidate_hash)
            nonce += 1


def validate_block(parent: Block, block: Block, difficulty=1,
                   maximum_transactions=100) -> bool:
    if block.height != parent.height + 1:
        return False
    if block.previous_hash != parent.block_hash:
        return False
    if block.timestamp <= parent.timestamp or block.timestamp > int(time.time()) + 7200:
        return False
    if not 1 <= len(block.transactions) <= maximum_transactions:
        return False
    if block.root != merkle_root(block.transactions):
        return False
    expected = Block.header_hash(
        block.height, block.previous_hash, block.timestamp, block.root, block.nonce
    )
    return expected == block.block_hash and expected.startswith("0" * difficulty)


def main():
    genesis = Block(0, "0" * 64, int(time.time()) - 10, ["genesis"],
                    merkle_root(["genesis"]), 0, "genesis-placeholder")
    # The genesis parent is a trusted fixture; only the candidate is validated.
    candidate = Block.build(genesis, ["tx-001", "tx-002"], difficulty=1)
    print("valid block:", validate_block(genesis, candidate, difficulty=1))
    tampered = Block(candidate.height, candidate.previous_hash, candidate.timestamp,
                     ["tx-001", "tx-altered"], candidate.root, candidate.nonce,
                     candidate.block_hash)
    print("tampered body rejected:", not validate_block(genesis, tampered, difficulty=1))


if __name__ == "__main__":
    main()
