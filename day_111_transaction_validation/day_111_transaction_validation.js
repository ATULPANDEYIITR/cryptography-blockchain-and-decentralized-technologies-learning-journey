"use strict";

/** Day 111: UTXO transaction validation with state changes after all checks. */
class UTXOLedger {
    constructor(initialOutputs) {
        this.utxos = new Map(Object.entries(initialOutputs));
        this.spent = new Set();
    }

    validateAndApply(transaction) {
        if (!transaction || !transaction.id || !Array.isArray(transaction.inputs) ||
            !Array.isArray(transaction.outputs) || transaction.inputs.length === 0 ||
            transaction.outputs.length === 0 || !Number.isSafeInteger(transaction.fee) ||
            transaction.fee < 0) return false;

        const inputs = transaction.inputs;
        if (new Set(inputs).size !== inputs.length) return false;
        if (transaction.outputs.some(output =>
            !output.owner || !Number.isSafeInteger(output.amount) || output.amount <= 0
        )) return false;

        let totalIn = 0;
        for (const outpoint of inputs) {
            if (this.spent.has(outpoint) || !this.utxos.has(outpoint)) return false;
            totalIn += this.utxos.get(outpoint).amount;
            if (!Number.isSafeInteger(totalIn)) return false;
        }
        const totalOut = transaction.outputs.reduce((sum, output) => sum + output.amount, 0);
        if (!Number.isSafeInteger(totalOut) ||
            totalIn !== totalOut + transaction.fee) return false;

        // Mutate the ledger only after validation succeeds.
        for (const outpoint of inputs) {
            this.spent.add(outpoint);
            this.utxos.delete(outpoint);
        }
        transaction.outputs.forEach((output, index) => {
            this.utxos.set(`${transaction.id}:${index}`, output);
        });
        return true;
    }
}

const ledger = new UTXOLedger({
    "funding-tx:0": { owner: "Alice", amount: 100000 },
    "funding-tx:1": { owner: "Alice", amount: 50000 }
});
const payment = {
    id: "payment-001",
    inputs: ["funding-tx:0"],
    outputs: [{ owner: "Bob", amount: 60000 }, { owner: "Alice-change", amount: 39000 }],
    fee: 1000
};
console.log("accepted:", ledger.validateAndApply(payment));
console.log("replay rejected:", !ledger.validateAndApply(payment));
console.log("remaining UTXOs:", Object.fromEntries(ledger.utxos));
