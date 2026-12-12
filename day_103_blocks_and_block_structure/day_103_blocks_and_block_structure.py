import hashlib
import json
import time
from dataclasses import dataclass, asdict
from typing import Any, List


@dataclass
class Block:
    index: int
    timestamp: float
    data: Any
    previous_hash: str
    nonce: int = 0
    hash: str = ""

    def calculate_hash(self) -> str:
        payload = {
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce
        }

        serialized = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False
        )

        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def mine(self, difficulty: int) -> None:
        target = "0" * difficulty

        while True:
            self.hash = self.calculate_hash()

            if self.hash.startswith(target):
                return

            self.nonce += 1


class Blockchain:
    def __init__(self, difficulty: int = 3):
        if not isinstance(difficulty, int) or not 1 <= difficulty <= 5:
            raise ValueError("Difficulty must be between 1 and 5.")

        self.difficulty = difficulty
        self.chain: List[Block] = []
        self.chain.append(self.create_genesis_block())

    def create_genesis_block(self) -> Block:
        block = Block(
            index=0,
            timestamp=time.time(),
            data={"message": "Genesis Block"},
            previous_hash="0"
        )

        block.mine(self.difficulty)
        return block

    def add_block(self, data: Any) -> Block:
        if data is None:
            raise ValueError("Block data cannot be None.")

        previous = self.chain[-1]

        block = Block(
            index=previous.index + 1,
            timestamp=time.time(),
            data=data,
            previous_hash=previous.hash
        )

        block.mine(self.difficulty)
        self.chain.append(block)

        return block

    def validate(self) -> bool:
        if not self.chain:
            return False

        for index, block in enumerate(self.chain):
            if block.index != index:
                return False

            if block.hash != block.calculate_hash():
                return False

            if not block.hash.startswith("0" * self.difficulty):
                return False

            if index == 0:
                if block.previous_hash != "0":
                    return False
            else:
                previous = self.chain[index - 1]

                if block.previous_hash != previous.hash:
                    return False

                if block.timestamp < previous.timestamp:
                    return False

        return True

    def display(self) -> None:
        for block in self.chain:
            print(json.dumps(asdict(block), indent=2, ensure_ascii=False))


def main():
    blockchain = Blockchain(difficulty=3)

    blockchain.add_block({
        "sender": "Alice",
        "receiver": "Bob",
        "amount": 100
    })

    blockchain.add_block({
        "sender": "Bob",
        "receiver": "Charlie",
        "amount": 40
    })

    blockchain.add_block({
        "sender": "Charlie",
        "receiver": "David",
        "amount": 15
    })

    print("BLOCKCHAIN STRUCTURE")
    print("====================")
    blockchain.display()

    print("\nCHAIN VALIDATION")
    print("================")
    print("Valid:", blockchain.validate())

    print("\nTAMPERING TEST")
    print("==============")
    blockchain.chain[1].data["amount"] = 9999

    print("Valid after modification:", blockchain.validate())


if __name__ == "__main__":
    main()
