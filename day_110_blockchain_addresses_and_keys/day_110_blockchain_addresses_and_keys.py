#!/usr/bin/env python3
"""Day 110: Base58Check-style address encoding and checksum verification."""

import hashlib

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def checksum(data: bytes) -> bytes:
    return sha256(sha256(data))[:4]


def b58encode(raw: bytes) -> str:
    if not raw:
        raise ValueError("Cannot encode an empty byte sequence.")
    zeros = len(raw) - len(raw.lstrip(b"\x00"))
    number = int.from_bytes(raw, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = ALPHABET[remainder] + encoded
    return "1" * zeros + (encoded or ("" if zeros else "1"))


def b58decode(text: str) -> bytes:
    if not text:
        raise ValueError("Address cannot be empty.")
    number = 0
    for character in text:
        if character not in ALPHABET:
            raise ValueError(f"Invalid Base58 character: {character}")
        number = number * 58 + ALPHABET.index(character)
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    zeros = len(text) - len(text.lstrip("1"))
    return b"\x00" * zeros + body


def encode_address(version: int, payload: bytes) -> str:
    if not 0 <= version <= 255 or len(payload) != 20:
        raise ValueError("Version must be one byte and payload exactly 20 bytes.")
    body = bytes([version]) + payload
    return b58encode(body + checksum(body))


def decode_address(address: str) -> tuple[int, bytes]:
    decoded = b58decode(address)
    if len(decoded) != 25:
        raise ValueError("Decoded address must contain 25 bytes.")
    body, supplied = decoded[:-4], decoded[-4:]
    if checksum(body) != supplied:
        raise ValueError("Address checksum mismatch.")
    return body[0], body[1:]


def main() -> None:
    payload = bytes.fromhex("00112233445566778899aabbccddeeff00112233")
    address = encode_address(0x6F, payload)  # illustrative test-network version
    version, recovered = decode_address(address)
    print("Address:", address)
    print("Version:", hex(version))
    print("Payload round trip:", recovered == payload)


if __name__ == "__main__":
    main()
