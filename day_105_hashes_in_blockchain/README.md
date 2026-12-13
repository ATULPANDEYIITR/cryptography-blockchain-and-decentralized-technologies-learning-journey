# HASHES IN BLOCKCHAIN

## 1. Project Overview

This project demonstrates how cryptographic hashes maintain data integrity in a blockchain.

A blockchain is a sequence of connected data blocks. Each block contains transactions, a timestamp, a previous block hash, and its own calculated hash.

The project implements the same underlying blockchain hashing concepts independently in:

1. Python 3
2. JavaScript (Node.js)
3. C++17
4. Java 17
5. PostgreSQL

Each implementation demonstrates SHA-256 hashing, Merkle trees, block creation, hash chaining, integrity verification, and tampering detection.

## 2. Problem Statement

Blockchain systems require a reliable way to detect unauthorized changes to stored data.

If someone changes a transaction in an existing block, its cryptographic hash changes. Since subsequent blocks contain the previous block's hash, the change also breaks the chain of references.

The objective is to implement a blockchain hashing demonstration that:

- Generates SHA-256 hashes.
- Creates transaction hashes.
- Calculates Merkle roots.
- Creates blocks containing transaction data.
- Links blocks using previous hashes.
- Validates blockchain integrity.
- Detects modified transactions.
- Handles invalid input safely.

## 3. Core Technical Concepts

### 3.1 Cryptographic Hashing

SHA-256 is a cryptographic hash function that produces a fixed-length 256-bit digest.

Its hexadecimal representation contains 64 characters.

Important properties:

- Deterministic: Identical input produces identical output.
- Fixed-length: Output length remains constant.
- Preimage resistance: Recovering the original input from its hash is computationally infeasible.
- Collision resistance: Finding two different inputs with the same hash is computationally infeasible.
- Avalanche effect: A small input change produces a significantly different digest.

### 3.2 Block Hashing

A block hash is calculated using its identifying and content fields.

The implementations use the following conceptual structure:

- Block index
- Timestamp
- Transaction data
- Previous block hash
- Merkle root
- Nonce

Changing any hashed field changes the calculated block hash.

### 3.3 Hash Chaining

Every block stores the hash of its preceding block.

The first block is called the genesis block. It uses a predefined zero hash as its previous hash.

<LearningViz type_id="BLOCKCHAIN_HASH_CHAIN"/>

If a transaction changes, the block hash changes. The following block still contains the original hash, so the chain becomes invalid.

### 3.4 Merkle Trees

A Merkle tree organizes transaction hashes into a binary tree.

Process:

1. Hash every transaction.
2. Combine adjacent hashes.
3. Hash the combined binary values.
4. Duplicate the final hash when a level contains an odd number of hashes.
5. Repeat until one hash remains.

The final hash is the Merkle root.

Merkle trees allow efficient verification of transaction inclusion without processing every transaction.

### 3.5 SHA-256 versus Mining

SHA-256 hashing alone does not implement blockchain mining.

Mining generally involves repeatedly changing a nonce and calculating block hashes until a network-specific difficulty requirement is satisfied.

This project demonstrates hashing and integrity verification, not a complete proof-of-work consensus protocol.

## 4. Project Architecture

The implementations follow this logical architecture:

- Hashing layer: Generates SHA-256 digests.
- Transaction layer: Validates and hashes transaction data.
- Merkle layer: Calculates the Merkle root.
- Block layer: Stores block information and calculates block hashes.
- Blockchain layer: Creates and links blocks.
- Verification layer: Checks hashes, Merkle roots, and previous-hash references.
- Tampering layer: Demonstrates unauthorized transaction modification.

The Python, JavaScript, C++17, and Java implementations use in-memory data structures.

The PostgreSQL implementation uses relational storage, database functions, and triggers.

## 5. Implementation Details

### Python

Technologies:

- hashlib
- json
- dataclasses
- time
- typing

Implementation characteristics:

- Uses Python's native SHA-256 implementation.
- Uses deterministic JSON serialization.
- Stores blocks in lists.
- Separates block hashing from blockchain validation.
- Demonstrates transaction modification.

### JavaScript

Technologies:

- Node.js
- node:crypto
- Buffer
- Classes

Implementation characteristics:

- Uses Node.js native cryptographic functionality.
- Uses recursive canonical JSON serialization.
- Uses Buffer for binary hash concatenation.
- Uses classes for block and blockchain management.
- Handles invalid input using exceptions.

### C++17

Technologies:

- C++17
- OpenSSL EVP API
- STL vectors
- Standard exception handling

Implementation characteristics:

- Uses OpenSSL for SHA-256.
- Uses RAII-compatible resource cleanup for digest contexts.
- Uses binary data for Merkle parent hashing.
- Uses vectors for blockchain storage.
- Validates indexes and transaction contents.

### Java 17

Technologies:

- Java 17
- MessageDigest
- ArrayList
- StandardCharsets

Implementation characteristics:

- Uses Java's SHA-256 cryptographic provider.
- Uses byte arrays for binary digest concatenation.
- Uses immutable block metadata where practical.
- Uses classes to separate block and blockchain operations.
- Validates transaction lists and indexes.

### PostgreSQL

Technologies:

- PostgreSQL
- PL/pgSQL
- JSONB
- pgcrypto
- Database triggers
- Advisory transaction locks

Implementation characteristics:

- Uses pgcrypto for SHA-256.
- Stores transactions in JSONB.
- Calculates Merkle roots using PL/pgSQL.
- Creates blocks using database functions.
- Serializes block creation using advisory transaction locks.
- Uses a trigger to prevent ordinary updates and deletes.
- Provides a blockchain verification function.

The database trigger is an application-level protection, not protection against privileged database administrators or attackers who can modify database objects.

## 6. Execution Instructions

### Python 3

Save the first implementation as:

blockchain_hash.py

Execute:

python blockchain_hash.py

No third-party packages are required.

### JavaScript

Save the second implementation as:

blockchain_hash.js

Requirements:

- Node.js 18 or newer.

Execute:

node blockchain_hash.js

No external npm packages are required.

### C++17

Save the third implementation as:

blockchain_hash.cpp

Requirements:

- C++17-compatible compiler.
- OpenSSL development libraries.

Linux compilation:

g++ -std=c++17 -O2 blockchain_hash.cpp -o blockchain_hash -lcrypto

Execution:

./blockchain_hash

Windows compilation with a correctly configured OpenSSL installation:

g++ -std=c++17 -O2 blockchain_hash.cpp -o blockchain_hash.exe -lcrypto

Execution:

.\blockchain_hash.exe

### Java 17

Save the fourth implementation as:

BlockchainHashDemo.java

Requirements:

- JDK 17 or newer.

Compile:

javac BlockchainHashDemo.java

Execute:

java BlockchainHashDemo

### PostgreSQL

Save the fifth implementation as:

blockchain_hash.sql

Requirements:

- PostgreSQL 14 or newer.
- Permission to create the pgcrypto extension.
- Permission to create schemas, tables, functions, and triggers.

Execute using psql:

psql -U postgres -d postgres -f blockchain_hash.sql

The script creates a dedicated blockchain_demo schema and recreates it when executed.

## 7. Expected Demonstration

Each application performs the following operations:

1. Creates the genesis block.
2. Creates a second block containing two transactions.
3. Creates a third block containing two transactions.
4. Calculates transaction hashes and Merkle roots.
5. Calculates block hashes.
6. Links each block to its predecessor.
7. Verifies the blockchain.
8. Modifies a transaction in block 1.
9. Runs verification again.

Expected verification results:

Initial verification:

Blockchain integrity verified.

Verification after tampering:

A hash mismatch, Merkle root mismatch, or broken chain link is detected.

The exact error message depends on the implementation and validation order.

## 8. Validation and Security

The implementations include:

- Empty transaction rejection.
- Invalid transaction type rejection.
- Transaction count limits.
- Invalid block index detection.
- Previous-hash consistency checks.
- Merkle root verification.
- Recalculated block hash verification.
- Empty blockchain handling.
- SHA-256 digest error handling.

Security considerations:

1. SHA-256 provides integrity-related hashing, not encryption.
2. Hashing does not authenticate the identity of a transaction sender.
3. A hash alone does not prove that a transaction is authorized.
4. A blockchain can be reconstructed by an attacker who controls all stored blocks and verification references.
5. Distributed consensus and independent copies help protect against unauthorized rewriting.
6. Digital signatures are required for transaction authentication.
7. Production blockchain systems need consensus, access control, key management, network security, and transaction validation.
8. The example does not implement a complete cryptocurrency or distributed blockchain network.
9. The C++ implementation requires OpenSSL.
10. The JavaScript and Python implementations use native cryptographic libraries rather than custom cryptographic algorithms.

For production applications, use standardized serialization, domain separation, authenticated transactions, and independently verified consensus rules.

## 9. Complexity Analysis

Let:

- N = Number of transactions in a block.
- B = Number of blocks in the blockchain.
- S = Average transaction size in bytes.

| Operation | Time Complexity |
|---|---|
| SHA-256 transaction hashing | O(S) |
| Hashing all transactions | O(N × S) |
| Merkle root calculation | O(N × S) |
| Creating a block | O(N × S) |
| Verifying one block | O(N × S) |
| Verifying the blockchain | O(B × N × S) |
| Tampering with a transaction | O(S) for the modified transaction, excluding Merkle recalculation |

Merkle tree storage requires O(N) space.

Blockchain storage requires O(B × N × S) space for transaction data, excluding object and index overhead.

Merkle root computation uses O(N) hash storage in these implementations.

The verification operation recalculates transaction hashes and block hashes to identify modifications.

## 10. Important Technical Considerations

### Canonical Serialization

Different programming languages can serialize the same logical data differently.

Differences can occur in:

- Property ordering.
- Number formatting.
- Timestamp precision.
- Unicode handling.
- Whitespace.
- String escaping.

Therefore, independently generated hashes are not guaranteed to match across all five implementations.

For production interoperability, use one standardized serialization format and identical field definitions, timestamp precision, encoding, and hash construction rules across every implementation.

### Merkle Tree Construction

All implementations use SHA-256 for transaction hashing and binary concatenation of adjacent digest bytes for parent nodes.

Odd-sized levels duplicate their last hash.

Empty transaction lists use the SHA-256 digest of empty input.

### Timestamp Handling

The timestamp is part of each block hash.

Changing the timestamp invalidates the stored hash.

The implementations use different timestamp representations, so their block hashes should not be compared directly.

### Database Integrity

PostgreSQL uses JSONB for transaction storage and pgcrypto for hashing.

The advisory lock serializes block creation among cooperating transactions.

The trigger prevents ordinary block updates and deletes. It does not provide tamper-proof storage against privileged users.

## 11. Testing Scenarios

Recommended test scenarios:

| Test | Expected Result |
|---|---|
| Create genesis block | Successful |
| Add valid transactions | Successful |
| Add empty transaction list | Rejected |
| Add blank transaction | Rejected |
| Exceed transaction limit | Rejected |
| Verify unchanged blockchain | Valid |
| Modify a transaction | Invalid |
| Modify previous hash | Invalid |
| Modify Merkle root | Invalid |
| Modify block timestamp | Invalid |
| Verify empty blockchain | Invalid |
| Calculate Merkle root for one transaction | Valid |
| Calculate Merkle root for odd transaction count | Valid |

## 12. Real-World Applications

Blockchain hashing is used in:

- Bitcoin transaction and block verification.
- Ethereum data integrity mechanisms.
- Distributed ledger systems.
- Digital document verification.
- Supply chain traceability.
- Software artifact integrity.
- Secure audit trails.
- Merkle-based data structures.
- Distributed storage systems.
- Cryptographic proof systems.

## 13. Learning Outcomes

After implementing this project, the learner should understand:

1. How SHA-256 generates cryptographic digests.
2. Why blockchain blocks contain previous hashes.
3. How changing transaction data affects block hashes.
4. How Merkle trees organize transaction hashes.
5. How blockchain integrity verification works.
6. How different programming languages implement cryptographic hashing.
7. How PostgreSQL can support blockchain-style data structures.
8. Why hashing alone does not establish consensus or transaction authenticity.
9. Why standardized serialization matters in multi-language systems.
10. How to identify unauthorized changes through cryptographic verification.

## 14. Project Scope

This project is an educational blockchain hashing implementation.

It does not claim to implement:

- A production cryptocurrency.
- Distributed peer-to-peer networking.
- Proof-of-work mining.
- Proof-of-stake consensus.
- Digital wallet functionality.
- Public/private key management.
- Digital transaction signatures.
- Smart contract execution.
- Production-grade immutable storage.

The five implementations independently demonstrate the same fundamental concepts of cryptographic hashing, Merkle trees, block linking, and integrity verification.
