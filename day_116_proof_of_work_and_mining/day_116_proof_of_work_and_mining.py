#!/usr/bin/env python3
"""Day 116: bounded proof-of-work search and independent verification."""
import hashlib
from dataclasses import dataclass


def candidate_hash(header: str, nonce: int) -> str:
    if not isinstance(header, str) or not header:
        raise ValueError("Header must be a non-empty string.")
    if not 0 <= nonce <= 2**64 - 1:
        raise ValueError("Nonce is outside the supported range.")
    return hashlib.sha256(f"{header}|{nonce}".encode()).hexdigest()


@dataclass(frozen=True)
class WorkProof:
    nonce: int
    digest: str
    attempts: int


def valid_proof(header: str, proof: WorkProof, difficulty: int) -> bool:
    if not 0 <= difficulty <= 5 or proof.nonce < 0:
        return False
    expected = candidate_hash(header, proof.nonce)
    return expected == proof.digest and expected.startswith("0" * difficulty)


def mine(header: str, difficulty: int, max_nonce: int = 2_000_000) -> WorkProof:
    if not 0 <= difficulty <= 5:
        raise ValueError("Difficulty must be between 0 and 5.")
    if max_nonce <= 0:
        raise ValueError("Search limit must be positive.")
    target = "0" * difficulty
    for nonce in range(max_nonce):
        digest = candidate_hash(header, nonce)
        if digest.startswith(target):
            return WorkProof(nonce, digest, nonce + 1)
    raise RuntimeError("No proof found within the configured search limit.")


def main():
    header = "previous=000abc|merkle=123def|timestamp=1700000000"
    proof = mine(header, difficulty=3)
    print("nonce:", proof.nonce)
    print("digest:", proof.digest)
    print("attempts:", proof.attempts)
    print("proof valid:", valid_proof(header, proof, difficulty=3))
    print("tampered header rejected:",
          not valid_proof(header + "|altered", proof, difficulty=3))


if __name__ == "__main__":
    main()
