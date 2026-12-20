# Transaction validation

## Project overview

A transaction requests a change to blockchain state. In a UTXO-style model, inputs reference previously created outputs and new outputs allocate value to recipients. This project validates that inputs exist, are not repeated, have not already been spent, outputs are positive, and total input value covers total output value plus the declared fee.

The examples are educational models, not replacements for the consensus rules of a named blockchain.

## Learning objectives

- Describe the role of transaction validation before block inclusion.
- Explain the unspent transaction output (UTXO) model.
- Verify that referenced outputs exist and remain unspent.
- Reject duplicate inputs and invalid output values.
- Check input/output value conservation and fee calculation.
- Understand why signatures, scripts, nonces, and protocol rules are also required in real systems.

## Core concepts

A UTXO is an output created by an earlier transaction that has not yet been spent. A transaction input points to an earlier transaction ID and output index. A transaction consumes inputs and creates new outputs. The difference between input and output value is the fee in this simplified model.

A transaction is not valid merely because it has well-formed JSON. A mempool performs preliminary checks, while block connection rechecks transactions against the state at that block position. A transaction can become invalid after another transaction spends one of its referenced outputs.

## Validation workflow

1. Create a UTXO set with transaction IDs, output indexes, owners, and integer amounts.
2. Accept a candidate transaction with input references, outputs, and a fee.
3. Reject missing or already-spent inputs.
4. Reject repeated input references.
5. Reject zero, negative, or invalid output amounts.
6. Sum input and output values using integer base units.
7. Require total inputs to equal outputs plus the fee.
8. Update state only after every validation check succeeds.

## Implementation files

| File | Purpose |
|---|---|
| `day_111_transaction_validation.py` | Python UTXO ledger and atomic transaction application. |
| `day_111_transaction_validation.js` | JavaScript UTXO ledger with safe-integer checks. |
| `day_111_transaction_validation.cpp` | C++17 input/output accounting and duplicate-input rejection. |
| `day_111_transaction_validation.java` | Java 17 validation with overflow-safe arithmetic. |
| `day_111_transaction_validation.sql` | PostgreSQL UTXO, input, output tables and value-validation function. |

## Execution

```bash
python day_111_transaction_validation.py
node day_111_transaction_validation.js
g++ -std=c++17 -O2 day_111_transaction_validation.cpp -o tx_validation
./tx_validation
javac day_111_transaction_validation.java
java day_111_transaction_validation
psql -U postgres -d learning_db -f day_111_transaction_validation.sql
```

## Security and limitations

This lab omits public-key signature verification, script execution, lock-time rules, transaction-size policy, coinbase rules, fee policy, replacement rules, and protocol-specific integer bounds. It uses integer base units rather than floating-point currency. A production validator must execute the exact consensus rules and apply state changes atomically.

The database validation function checks availability and value conservation. A production state transition should run in a transaction with appropriate row locks or serializable isolation so concurrent transactions cannot spend the same output.

## Test plan

| Test | Expected result |
|---|---|
| Inputs available and value conserved | Accepted |
| Input reference missing | Rejected |
| Same outpoint repeated | Rejected |
| Output amount is zero or negative | Rejected |
| Outputs plus fee exceed inputs | Rejected |
| Input already spent | Rejected |
| Same transaction replayed | Rejected |

## Applications

Transaction validation is used in mempool admission, block transaction execution, double-spend prevention, UTXO database design, payment processing, and settlement systems.

## Complexity

With hash-map or indexed UTXO lookups, validation is expected (O(i+o)), where (i) is the number of inputs and (o) is the number of outputs. State storage is (O(u)) for (u) unspent outputs. Ordered database indexes add logarithmic lookup costs.

## Project outcome

The project shows why validation and state mutation must be separated. A transaction should be applied only after every input, output, and conservation check passes.
