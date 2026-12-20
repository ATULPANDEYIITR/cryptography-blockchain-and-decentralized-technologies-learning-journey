#!/usr/bin/env python3
"""Day 111: UTXO transaction validation with atomic state updates."""
from dataclasses import dataclass
from typing import Dict, List, Tuple

OutPoint = Tuple[str, int]


@dataclass(frozen=True)
class TxOutput:
    owner: str
    amount: int


@dataclass(frozen=True)
class Transaction:
    tx_id: str
    inputs: List[OutPoint]
    outputs: List[TxOutput]
    fee: int


class UTXOLedger:
    def __init__(self, initial: Dict[OutPoint, TxOutput]):
        self.utxos = dict(initial)
        self.spent = set()

    def validate_and_apply(self, tx: Transaction) -> bool:
        if not tx.tx_id or not tx.inputs or not tx.outputs or tx.fee < 0:
            return False
        if len(set(tx.inputs)) != len(tx.inputs):
            return False
        if any(not output.owner or output.amount <= 0 for output in tx.outputs):
            return False
        if any(outpoint not in self.utxos or outpoint in self.spent
               for outpoint in tx.inputs):
            return False

        total_in = sum(self.utxos[item].amount for item in tx.inputs)
        total_out = sum(output.amount for output in tx.outputs)
        if total_in != total_out + tx.fee:
            return False

        # Commit state changes only after every validation check passes.
        for outpoint in tx.inputs:
            self.spent.add(outpoint)
            del self.utxos[outpoint]
        for index, output in enumerate(tx.outputs):
            self.utxos[(tx.tx_id, index)] = output
        return True


def main() -> None:
    ledger = UTXOLedger({
        ("funding-tx", 0): TxOutput("Alice", 100_000),
        ("funding-tx", 1): TxOutput("Alice", 50_000),
    })
    payment = Transaction(
        "payment-001",
        [("funding-tx", 0)],
        [TxOutput("Bob", 60_000), TxOutput("Alice-change", 39_000)],
        fee=1_000,
    )
    print("valid transaction accepted:", ledger.validate_and_apply(payment))
    print("remaining UTXOs:", {
        f"{txid}:{index}": output.amount
        for (txid, index), output in ledger.utxos.items()
    })
    print("replay rejected:", not ledger.validate_and_apply(payment))


if __name__ == "__main__":
    main()
