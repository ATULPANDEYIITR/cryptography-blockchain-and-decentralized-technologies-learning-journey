#!/usr/bin/env python3
"""Merkle Tree implementation with SHA-256, inclusion proofs and verification."""

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from typing import List


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash_leaf(data: str) -> bytes:
    """Hash a leaf using domain separation."""
    return sha256(b"\x00" + data.encode("utf-8"))


def hash_node(left: bytes, right: bytes) -> bytes:
    """Hash two child nodes using domain separation."""
    if len(left) != 32 or len(right) != 32:
        raise ValueError("Child hashes must be exactly 32 bytes.")
    return sha256(b"\x01" + left + right)


@dataclass
class ProofStep:
    sibling: str
    sibling_is_left: bool


class MerkleTree:
    def __init__(self, data: List[str]):
        if not isinstance(data, list):
            raise TypeError("Input must be a list.")

        if any(not isinstance(item, str) for item in data):
            raise TypeError("All leaves must be strings.")

        self.leaves = data
        self.levels: List[List[bytes]] = []

        if not data:
            self.root = sha256(b"\x02")
            return

        self.levels.append([hash_leaf(item) for item in data])

        while len(self.levels[-1]) > 1:
            current = self.levels[-1]
            next_level = []

            for i in range(0, len(current), 2):
                left = current[i]
                right = current[i + 1] if i + 1 < len(current) else left
                next_level.append(hash_node(left, right))

            self.levels.append(next_level)

        self.root = self.levels[-1][0]

    @property
    def root_hex(self) -> str:
        return self.root.hex()

    def get_proof(self, index: int) -> List[ProofStep]:
        if not 0 <= index < len(self.leaves):
            raise IndexError("Leaf index out of range.")

        proof = []
        position = index

        for level in self.levels[:-1]:
            sibling_index = position ^ 1

            if sibling_index >= len(level):
                sibling_index = position

            proof.append(
                ProofStep(
                    sibling=level[sibling_index].hex(),
                    sibling_is_left=sibling_index < position
                )
            )

            position //= 2

        return proof

    @staticmethod
    def verify(data: str, proof: List[ProofStep], root: str) -> bool:
        try:
            if len(root) != 64:
                return False

            current = hash_leaf(data)

            for step in proof:
                sibling = bytes.fromhex(step.sibling)

                if len(sibling) != 32:
                    return False

                if step.sibling_is_left:
                    current = hash_node(sibling, current)
                else:
                    current = hash_node(current, sibling)

            return current.hex() == root.lower()

        except (ValueError, TypeError, AttributeError):
            return False


def main():
    parser = argparse.ArgumentParser(
        description="Build and verify a SHA-256 Merkle tree."
    )

    parser.add_argument(
        "leaves",
        nargs="*",
        help="Leaf data supplied as individual strings."
    )

    parser.add_argument(
        "--proof",
        type=int,
        help="Generate an inclusion proof for the specified zero-based index."
    )

    args = parser.parse_args()

    try:
        leaves = args.leaves

        if not leaves:
            leaves = [line.rstrip("\n") for line in sys.stdin]

        tree = MerkleTree(leaves)

        result = {
            "leaf_count": len(leaves),
            "root": tree.root_hex,
            "empty": len(leaves) == 0
        }

        if args.proof is not None:
            proof = tree.get_proof(args.proof)

            result["proof_index"] = args.proof
            result["leaf"] = leaves[args.proof]
            result["proof"] = [
                {
                    "sibling": step.sibling,
                    "sibling_is_left": step.sibling_is_left
                }
                for step in proof
            ]

            result["verified"] = MerkleTree.verify(
                leaves[args.proof], proof, tree.root_hex
            )

        result["all_leaves_verified"] = all(
            MerkleTree.verify(
                leaf,
                tree.get_proof(index),
                tree.root_hex
            )
            for index, leaf in enumerate(leaves)
        )

        print(json.dumps(result, indent=2))

    except (ValueError, IndexError, TypeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
