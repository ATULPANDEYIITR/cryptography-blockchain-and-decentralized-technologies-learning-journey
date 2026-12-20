#!/usr/bin/env python3
"""Day 114: a small append-only blockchain with a toy proof-of-work target."""
from dataclasses import dataclass, asdict
import hashlib
import json
import time
from typing import List


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class Block:
    index: int
    timestamp: int
    transactions: List[str]
    previous_hash: str
    nonce: int
    block_hash: str = ""

    def calculate_hash(self) -> str:
        header = json.dumps(
            [self.index, self.timestamp, self.transactions,
             self.previous_hash, self.nonce],
            separators=(",", ":")
        )
        return sha256(header)

    def mine(self, difficulty: int) -> None:
        if not 0 <= difficulty <= 4:
            raise ValueError("Teaching difficulty must be between 0 and 4.")
        target = "0" * difficulty
        self.nonce = 0
        while True:
            candidate = self.calculate_hash()
            if candidate.startswith(target):
                self.block_hash = candidate
                return
            self.nonce += 1


class Blockchain:
    def __init__(self, difficulty: int = 2):
        self.difficulty = difficulty
        genesis = Block(0, int(time.time()), ["genesis"],
                        "0" * 64, 0)
        genesis.mine(0)
        self.chain = [genesis]

    def add_block(self, transactions: List[str]) -> Block:
        if not transactions or any(not isinstance(tx, str) or not tx for tx in transactions):
            raise ValueError("Transactions must be non-empty strings.")
        parent = self.chain[-1]
        block = Block(len(self.chain), int(time.time()), transactions,
                      parent.block_hash, 0)
        block.mine(self.difficulty)
        self.chain.append(block)
        return block

    def is_valid(self) -> bool:
        for index, block in enumerate(self.chain):
            if block.index != index or block.calculate_hash() != block.block_hash:
                return False
            if index == 0:
                if block.previous_hash != "0" * 64:
                    return False
            else:
                parent = self.chain[index - 1]
                if block.previous_hash != parent.block_hash:
                    return False
                if not block.block_hash.startswith("0" * self.difficulty):
                    return False
        return True


def main():
    chain = Blockchain(difficulty=2)
    chain.add_block(["Alice pays Bob 10 units", "Carol pays Dan 4 units"])
    chain.add_block(["Bob pays Erin 3 units"])
    print("block_count:", len(chain.chain))
    print("chain_valid:", chain.is_valid())
    chain.chain[1].transactions[0] = "tampered transaction"
    print("tampering_detected:", not chain.is_valid())


if __name__ == "__main__":
    main()
