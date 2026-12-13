# Blockchain Transactions

## 1. Project Overview

This project implements a blockchain-based transaction ledger using five technologies:

1. Python 3
2. JavaScript (Node.js)
3. C++17
4. Java 17
5. PostgreSQL

Each implementation independently performs the same transaction-processing operations.

The project demonstrates how blockchain systems use cryptographic hashing, transaction validation, account balances, hash chaining, and integrity verification to maintain a transaction ledger.

### Core Problem

Build a secure transaction ledger that:

- Maintains account balances.
- Processes transfers between accounts.
- Rejects invalid transactions.
- Prevents unauthorized overdrafts.
- Generates SHA-256 transaction hashes.
- Links each transaction to its predecessor.
- Detects transaction modification.
- Verifies the integrity of the complete ledger.

## 2. System Architecture

The system follows this transaction-processing workflow:

1. Receive a transaction request.
2. Validate sender and recipient accounts.
3. Validate the transaction amount.
4. Check account balances.
5. Validate the transaction timestamp.
6. Generate a unique sequential transaction ID.
7. Retrieve the previous transaction hash.
8. Generate the current SHA-256 hash.
9. Update account balances.
10. Append the transaction to the ledger.
11. Verify the blockchain when requested.

### Transaction Structure

Each transaction contains:

| Field | Description |
|---|---|
| transaction_id | Sequential transaction identifier |
| sender | Source account |
| recipient | Destination account |
| amount_minor | Transfer amount in minor currency units |
| timestamp | Unix timestamp in seconds |
| previous_hash | Hash of the previous transaction |
| transaction_hash | SHA-256 hash of the current transaction |

### Example Transaction

- Sender: alice
- Recipient: bob
- Amount: 10000
- Timestamp: 1765500000

The transaction payload is constructed using this exact format:

transaction_id|sender|recipient|amount_minor|timestamp|previous_hash

The first transaction uses a genesis hash consisting of 64 zero characters.

All implementations use UTF-8 encoding and SHA-256 hashing.

This provides consistent transaction hashes across Python, JavaScript, C++17, and Java 17 when the transaction inputs and ledger history are identical.

## 3. Initial Account Configuration

The demonstration uses three accounts.

| Account | Initial Balance |
|---|---:|
| alice | 100000 |
| bob | 50000 |
| carol | 0 |

All monetary values are represented as integers in minor currency units.

For a currency using two decimal places:

- 100 minor units = 1.00 currency unit.
- 10000 minor units = 100.00 currency units.

Integer arithmetic avoids floating-point precision errors.

## 4. Implementation Details

### Python

Libraries:

- hashlib
- re
- json
- dataclasses

Features:

- SHA-256 transaction hashing.
- Dataclass-based transaction representation.
- Account validation.
- Balance management.
- Transaction verification.
- JSON ledger export.
- Exception handling.

Run:

python blockchain.py

### JavaScript

Runtime: Node.js.

Built-in modules:

- crypto
- readline

Features:

- Cryptographic hashing.
- Immutable transaction records.
- Safe integer validation.
- Asynchronous standard-input processing.
- Transaction validation.
- Ledger integrity verification.

Run:

node blockchain.js

### C++17

Standard: C++17.

Dependency: OpenSSL libcrypto.

Features:

- Strongly typed transaction records.
- STL-based account management.
- SHA-256 cryptographic hashing.
- Integer overflow protection.
- Exception-based validation.
- Ledger reconstruction and verification.

Compile:

g++ -std=c++17 -O2 main.cpp -o blockchain -lcrypto

Run:

./blockchain

On Windows with an OpenSSL installation and configured compiler:

g++ -std=c++17 -O2 main.cpp -o blockchain.exe -lcrypto

Run:

.\blockchain.exe

### Java 17

Standard: Java 17.

Built-in APIs:

- MessageDigest
- HexFormat
- BufferedReader
- TreeMap
- ArrayList

Features:

- SHA-256 hashing.
- Java record-based transaction representation.
- Synchronized transaction processing.
- Safe arithmetic checks.
- Account validation.
- Transaction reconstruction.
- Integrity verification.

Compile:

javac BlockchainLedger.java

Run:

java BlockchainLedger

### PostgreSQL

Requirements:

- PostgreSQL 14 or newer.
- pgcrypto extension.
- Permission to create the blockchain schema and extension.

Database features:

- Relational account storage.
- Transaction persistence.
- SHA-256 hashing.
- Atomic transaction processing.
- Foreign-key constraints.
- Append-only transaction records.
- Indexed transaction searches.
- Concurrent transaction serialization.
- Ledger integrity verification.

Execute the SQL script using:

psql -U postgres -d blockchain_db -f blockchain.sql

The SQL implementation creates its schema, initializes demonstration accounts, executes sample transfers, and checks ledger integrity.

## 5. Input Format

All four programming-language implementations accept transaction input through standard input.

Each transaction must contain four comma-separated fields:

sender,recipient,amount_minor,timestamp_epoch

Example:

alice,bob,10000,1765500000

bob,carol,2500,1765500100

### Input Validation

The implementations enforce:

1. Account names must begin with a letter.
2. Account names can contain letters, digits, and underscores.
3. Account names cannot exceed 32 characters.
4. Both accounts must exist.
5. Sender and recipient cannot be identical.
6. Transaction amounts must be positive integers.
7. Sender balances must cover the transfer.
8. Timestamps must be positive.
9. Timestamps cannot move backward.
10. Integer overflow must be prevented.

Invalid transactions are rejected without changing account balances.

If standard input is empty, each programming-language implementation executes two demonstration transactions.

## 6. Blockchain Hashing

SHA-256 generates a 256-bit cryptographic digest.

The hexadecimal representation contains 64 characters.

For transaction number 1:

Previous hash = Genesis hash.

For transaction number 2:

Previous hash = Transaction 1 hash.

For transaction number 3:

Previous hash = Transaction 2 hash.

This creates a hash-linked transaction history.

### Hash Chain

Genesis → Transaction 1 → Transaction 2 → Transaction 3

Changing an earlier transaction changes its calculated hash.

The following transaction then contains an incorrect previous hash.

The integrity verification process detects this inconsistency.

### Important Security Consideration

SHA-256 provides data integrity checking, not transaction authorization.

A production blockchain must also implement:

- Digital signatures.
- Public/private key management.
- Cryptographic transaction authentication.
- Consensus protocols.
- Distributed transaction validation.
- Replay protection.
- Network security.
- Persistent and independently verifiable state.

The demonstration ledger uses trusted account initialization and does not implement real cryptocurrency ownership or network consensus.

## 7. Database Design

The PostgreSQL implementation contains four principal tables.

### accounts

Stores account identifiers and current balances.

Important constraints:

- Primary key on account ID.
- Nonnegative balance.
- Account-name validation.

### account_openings

Stores the original account balances.

These values allow the verification function to reconstruct balances independently.

### transactions

Stores committed transaction records.

Important constraints:

- Unique transaction identifier.
- Unique transaction hash.
- Foreign keys to accounts.
- Positive transaction amount.
- Different sender and recipient.
- Positive timestamp.

### ledger_head

Stores the latest committed transaction identifier, hash, and timestamp.

A row-level lock on this table serializes transaction submissions.

This prevents concurrent transactions from generating the same transaction identifier or using an outdated previous hash.

### Transaction Atomicity

The PostgreSQL transaction function performs the following operations within one database transaction:

1. Locks the ledger head.
2. Locks the involved account rows.
3. Validates account balances.
4. Calculates the transaction hash.
5. Updates balances.
6. Inserts the transaction.
7. Updates the ledger head.

If an operation fails, PostgreSQL rolls back the complete transaction.

## 8. Integrity Verification

The verification algorithm reconstructs the ledger from its initial state.

For every transaction, it checks:

- Sequential transaction numbering.
- Previous hash consistency.
- Sender and recipient validity.
- Positive transaction amount.
- Sufficient sender balance.
- Timestamp ordering.
- Recalculated SHA-256 hash.
- Reconstructed account balances.

The final reconstructed balances must match the actual account balances.

The final calculated hash must also match the current ledger-head hash.

A successful verification returns TRUE.

A failed verification returns FALSE.

## 9. Complexity Analysis

Let:

- N = number of transactions.
- A = number of accounts.
- H = SHA-256 hashing cost for one transaction.

| Operation | Expected Complexity |
|---|---|
| Account lookup | O(1) average with hash maps |
| Account lookup using ordered maps | O(log A) |
| Transaction validation | O(1) average |
| SHA-256 calculation | O(H) |
| Transaction insertion | O(1) amortized for an array-backed ledger |
| Complete chain verification | O(N × H + N + A) |
| Balance reconstruction | O(N + A) |
| Ledger storage | O(N + A) |

The complete verification process is linear in the number of transactions, excluding the cost of hashing their payloads.

The PostgreSQL implementation uses indexes for account and transaction lookups.

## 10. Security Considerations

### Hash Integrity

SHA-256 detects modifications to transaction data when the expected hash chain is independently trusted.

### Account Validation

Only registered accounts can participate in transfers.

### Insufficient Funds

Transactions exceeding available balances are rejected.

### Integer Precision

Monetary amounts use integer minor units instead of floating-point arithmetic.

### Overflow Protection

The implementations check recipient balance limits before performing additions.

### Append-Only Storage

The PostgreSQL implementation rejects direct updates and deletions of committed transactions.

### Concurrent Processing

The database serializes transaction submissions through the ledger-head row lock.

### Remaining Limitations

This project is an educational transaction-ledger implementation, not a production-ready public blockchain.

In particular:

- Account ownership is not authenticated through digital signatures.
- There is no proof-of-work or proof-of-stake mechanism.
- There is no peer-to-peer networking.
- There is no distributed consensus.
- There is no smart-contract execution.
- There is no external key-management system.
- Hash chaining alone does not prevent an administrator from rewriting an entire ledger and recalculating its hashes.

Production deployment requires additional security architecture and independent validation.

## 11. Testing Scenarios

The following cases should be tested across implementations.

| Test Case | Expected Result |
|---|---|
| Valid transfer | Accepted |
| Unknown sender | Rejected |
| Unknown recipient | Rejected |
| Negative amount | Rejected |
| Zero amount | Rejected |
| Insufficient funds | Rejected |
| Self-transfer | Rejected |
| Invalid account name | Rejected |
| Invalid timestamp | Rejected |
| Out-of-order timestamp | Rejected |
| Recipient balance overflow | Rejected |
| Modified transaction hash | Integrity verification fails |
| Modified previous hash | Integrity verification fails |
| Empty transaction input | Demonstration transactions execute |

## 12. Expected Demonstration Results

Transaction 1:

alice → bob: 10000

Transaction 2:

bob → carol: 2500

Final balances:

| Account | Final Balance |
|---|---:|
| alice | 90000 |
| bob | 57500 |
| carol | 2500 |

Total initial balance: 150000.

Total final balance: 150000.

The total balance remains unchanged because the demonstration does not introduce transaction fees, rewards, or new currency issuance.

Expected verification result:

CHAIN VALID: TRUE

## 13. Learning Outcomes

After completing this project, learners should understand:

1. Blockchain transaction architecture.
2. Cryptographic hash functions.
3. SHA-256 implementation.
4. Genesis block concepts.
5. Hash chaining.
6. Transaction validation.
7. Account balance management.
8. Atomic database operations.
9. Relational database constraints.
10. Concurrency control.
11. Ledger reconstruction.
12. Blockchain integrity verification.
13. Differences between a transaction ledger and a distributed blockchain.

## 14. Future Enhancements

Potential extensions include:

- RSA and ECDSA digital signatures.
- Elliptic Curve Cryptography.
- Merkle trees.
- Block-based transaction grouping.
- Proof-of-Work consensus.
- Proof-of-Stake consensus.
- Peer-to-peer blockchain networking.
- Smart contracts.
- Transaction fees.
- REST API integration.
- FastAPI transaction services.
- PostgreSQL persistence with transaction auditing.
- Docker-based deployment.
- Blockchain monitoring dashboards.
- Automated security and performance testing.

## 15. Conclusion

This project provides five independent implementations of a cryptographically linked transaction ledger.

It combines transaction processing, account management, SHA-256 hashing, atomic database operations, and integrity verification.

The common transaction format allows the four programming-language implementations to produce matching transaction hashes when supplied with identical transaction histories.

The project provides a practical foundation for studying blockchain engineering, secure transaction processing, database consistency, and distributed-ledger architecture.
