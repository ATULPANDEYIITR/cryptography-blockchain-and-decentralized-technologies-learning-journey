#!/usr/bin/env python3
"""Day 109: safe watch-only wallet metadata model.

Private keys are intentionally not accepted or stored by this program.
The public key must come from a protocol-approved external wallet library.
"""
from dataclasses import dataclass
import hashlib
import re


@dataclass(frozen=True)
class WatchOnlyWallet:
    wallet_id: str
    network: str
    public_key_hex: str
    public_key_fingerprint: str
    can_sign: bool = False


def create_watch_only_wallet(wallet_id: str, network: str,
                             public_key_hex: str) -> WatchOnlyWallet:
    if not wallet_id or not wallet_id.strip():
        raise ValueError("Wallet identifier is required.")
    if network not in {"mainnet", "testnet", "regtest"}:
        raise ValueError("Unsupported network label.")
    if not isinstance(public_key_hex, str) or not re.fullmatch(
        r"[0-9a-fA-F]{64,}", public_key_hex
    ) or len(public_key_hex) % 2:
        raise ValueError("Public key must be valid even-length hexadecimal.")
    public_key = bytes.fromhex(public_key_hex)
    fingerprint = hashlib.sha256(public_key).hexdigest()[:24]
    return WatchOnlyWallet(wallet_id, network, public_key_hex.lower(), fingerprint)


def main() -> None:
    # Fixed demonstration bytes, not a generated or usable wallet key.
    demo_public_key = "04" + "11" * 32
    wallet = create_watch_only_wallet("wallet-demo-01", "testnet", demo_public_key)
    print("Wallet ID:", wallet.wallet_id)
    print("Network:", wallet.network)
    print("Public-key fingerprint:", wallet.public_key_fingerprint)
    print("Can sign:", wallet.can_sign)
    print("Private key stored: no")


if __name__ == "__main__":
    main()
