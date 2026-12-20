#!/usr/bin/env python3
"""Day 120: tiny Schnorr-style proof verification and PQC role inventory.

WARNING: p=23 and q=11 are intentionally insecure classroom parameters.
Never use this code for real zero-knowledge proofs, signatures, or assets.
"""
import secrets
from dataclasses import dataclass

P = 23
Q = 11
G = 2


def mod_pow(base: int, exponent: int, modulus: int) -> int:
    if modulus <= 1 or exponent < 0:
        raise ValueError("Invalid modular exponentiation parameters.")
    return pow(base, exponent, modulus)


@dataclass(frozen=True)
class SchnorrProof:
    public_value: int
    commitment: int
    challenge: int
    response: int


def create_toy_proof(secret: int) -> SchnorrProof:
    if not 1 <= secret < Q:
        raise ValueError("Secret must be in the subgroup scalar range.")
    if mod_pow(G, Q, P) != 1:
        raise ValueError("Public parameters do not have the expected subgroup order.")
    public_value = mod_pow(G, secret, P)
    nonce = secrets.randbelow(Q - 1) + 1
    commitment = mod_pow(G, nonce, P)
    # In an interactive protocol, the verifier chooses this fresh challenge.
    challenge = secrets.randbelow(Q)
    response = (nonce + challenge * secret) % Q
    return SchnorrProof(public_value, commitment, challenge, response)


def verify_toy_proof(proof: SchnorrProof) -> bool:
    if not (1 <= proof.public_value < P and 1 <= proof.commitment < P):
        return False
    if not (0 <= proof.challenge < Q and 0 <= proof.response < Q):
        return False
    left = mod_pow(G, proof.response, P)
    right = (proof.commitment * mod_pow(
        proof.public_value, proof.challenge, P
    )) % P
    return left == right


def pqc_inventory():
    return [
        {"standard": "FIPS 203", "algorithm": "ML-KEM",
         "role": "key encapsulation / shared-secret establishment"},
        {"standard": "FIPS 204", "algorithm": "ML-DSA",
         "role": "digital signatures"},
        {"standard": "FIPS 205", "algorithm": "SLH-DSA",
         "role": "stateless hash-based digital signatures"},
    ]


def main():
    secret_witness = 7
    proof = create_toy_proof(secret_witness)
    print("toy proof:", proof)
    print("proof verifies:", verify_toy_proof(proof))
    altered = SchnorrProof(
        proof.public_value, proof.commitment,
        proof.challenge, (proof.response + 1) % Q
    )
    print("altered response rejected:", not verify_toy_proof(altered))
    print("PQC algorithm roles:")
    for item in pqc_inventory():
        print(f"- {item['standard']} {item['algorithm']}: {item['role']}")
    print("security warning: tiny parameters are not secure")


if __name__ == "__main__":
    main()
