# Blocks and Block Structure

## 1. Project Overview

This project demonstrates blockchain blocks and their internal structure through six independent implementations:

1. Python 3
2. JavaScript (Node.js)
3. C++17
4. Java 17
5. PostgreSQL

The sixth deliverable is this documentation file.

Each implementation constructs a blockchain containing multiple blocks, calculates SHA-256 hashes, performs proof-of-work mining, links blocks through previous hashes, and validates the complete chain.

The implementations demonstrate how blockchain structure provides tamper detection through cryptographic hash linking.

## 2. Problem Definition

A blockchain is an ordered sequence of blocks connected through cryptographic hashes.

Each block contains:

- Block index
- Creation timestamp
- Transaction or application data
- Previous block hash
- Nonce
- Current block hash

The first block is called the Genesis Block.

Every subsequent block stores the hash of its predecessor.

The blockchain must satisfy these conditions:

1. The first block must have index zero.
2. The Genesis Block must reference the initial hash value.
3. Every subsequent block must reference the preceding block's hash.
4. Block indices must be sequential.
5. Block timestamps must not move backwards.
6. Every stored hash must match its calculated hash.
7. Every mined hash must satisfy the configured difficulty.

Any unauthorized modification should cause blockchain validation to fail.

## 3. Block Structure

A typical block has the following structure:

    Block
    |
    +-- Index
    |
    +-- Timestamp
    |
    +-- Data
    |
    +-- Previous Hash
    |
    +-- Nonce
    |
    +-- Current Hash

Example:

    Block 0
    Previous Hash: 0
    Current Hash: HASH_0

    Block 1
    Previous Hash: HASH_0
    Current Hash: HASH_1

    Block 2
    Previous Hash: HASH_1
    Current Hash: HASH_2

The current hash of each block becomes the previous hash of the next block.

## 4. Technical Approach

### 4.1 SHA-256 Hashing

SHA-256 generates a 256-bit cryptographic digest represented by 64 hexadecimal characters.

The implementations calculate the hash from the block's identifying fields, timestamp, data, previous hash, and nonce.

Changing any of these values changes the resulting hash.

Python uses hashlib.

JavaScript uses Node.js crypto.

C++17 uses OpenSSL EVP.

Java 17 uses MessageDigest.

PostgreSQL uses pgcrypto.

### 4.2 Proof of Work

Proof of work requires finding a nonce that produces a hash satisfying a difficulty condition.

For example, difficulty 3 requires the resulting hash to begin with:

    000

The mining process is:

1. Set the initial nonce to zero.
2. Calculate the block hash.
3. Check the required leading zeros.
4. Increase the nonce if the condition fails.
5. Repeat until a valid hash is generated.

Higher difficulty increases the expected mining effort.

### 4.3 Hash Linking

Every new block references the hash of the preceding block.

This creates a dependency between blocks.

If an earlier block changes, its calculated hash changes. The next block then contains an incorrect previous hash.

Consequently, validation identifies the modification.

### 4.4 Blockchain Validation

Validation checks:

- Nonempty chain.
- Correct block ordering.
- Sequential block indices.
- Correct previous-hash references.
- Correct SHA-256 calculations.
- Valid proof-of-work conditions.
- Nondecreasing timestamps.

The complete chain must satisfy every condition.

## 5. Implementation Details

### Python

Features:

- Dataclasses for block representation.
- hashlib for SHA-256.
- JSON serialization.
- Type annotations.
- Exception handling.
- Block mining and validation.
- Tampering demonstration.

Execution:

    python blockchain.py

### JavaScript

Features:

- ES6 classes.
- Node.js crypto module.
- Native SHA-256 support.
- Object-based block representation.
- Runtime validation.
- Error handling.

Execution:

    node blockchain.js

No external npm packages are required.

### C++17

Features:

- Object-oriented block representation.
- STL vector for blockchain storage.
- OpenSSL EVP interface.
- SHA-256 hashing.
- Unsigned nonce management.
- Exception handling.

Compile:

    g++ -std=c++17 -O2 blockchain.cpp -o blockchain -lcrypto

Run:

    ./blockchain

On Windows with a configured OpenSSL installation:

    g++ -std=c++17 -O2 blockchain.cpp -o blockchain.exe -lcrypto

    .\blockchain.exe

OpenSSL development headers and libraries must be installed.

### Java 17

Features:

- Object-oriented design.
- Encapsulation.
- ArrayList-based chain storage.
- MessageDigest.
- HexFormat.
- Exception handling.
- Block modification testing.

Save the source file as:

    Main.java

Compile:

    javac Main.java

Run:

    java Main

### PostgreSQL

Features:

- Relational block storage.
- JSONB transaction data.
- SHA-256 through pgcrypto.
- Mining function.
- Block insertion function.
- Complete-chain validation.
- Table locking during block insertion.
- Tampering demonstration.

Execute the SQL file using:

    psql -U postgres -d blockchain_db -f blockchain.sql

The PostgreSQL database must exist before execution.

The script creates the pgcrypto extension and its own demonstration schema.

## 6. Input Validation and Security

The implementations enforce important structural checks.

### Block Index

Block indices cannot be negative.

The chain must contain sequential indices beginning at zero.

### Block Data

Block data cannot be null.

The implementations accept structured data or textual transaction information.

### Previous Hash

Every non-genesis block must reference an existing preceding block hash.

### Mining Difficulty

Difficulty must be between 1 and 5.

This range keeps demonstration mining practical.

### Nonce

The nonce is incremented until the proof-of-work condition is satisfied.

Integer overflow is handled in C++ and Java.

### Tampering Detection

The demonstration modifies an existing block after mining.

Validation recalculates its hash and detects the discrepancy.

### Production Security Considerations

These implementations are educational blockchain demonstrations, not production cryptocurrency systems.

A production implementation would also require:

- Digital signatures.
- Transaction authentication.
- Private-key management.
- Distributed consensus.
- Peer-to-peer networking.
- Transaction validation.
- Replay protection.
- Merkle trees.
- Chain selection rules.
- Persistent and atomic block storage.
- Access control.
- Network-level denial-of-service protection.
- Secure configuration and monitoring.

A valid proof-of-work hash alone does not establish that transactions are authorized or legitimate.

The demonstration does not provide distributed consensus or protect against an attacker who can rebuild and replace the entire chain.

## 7. Complexity Analysis

Let:

- N = Number of blocks.
- D = Number of required leading hexadecimal zeros.
- H = Cost of calculating one SHA-256 hash.
- S = Average block data size.

### Block Hash Calculation

Each hash calculation processes the block's serialized content.

Time complexity:

    O(S)

### Mining

The expected number of attempts for D leading hexadecimal zeros is approximately:

    16^D

Expected mining time per block:

    O(16^D * H)

This is a probabilistic expectation, not a guaranteed upper bound.

### Adding a Block

Mining dominates the block insertion operation.

Expected time complexity:

    O(16^D * H)

### Blockchain Validation

Every block must be examined and its hash recalculated.

Time complexity:

    O(N * S)

### Blockchain Storage

Each block stores its metadata, data, nonce, and hashes.

Space complexity:

    O(N * S)

The blockchain also retains the complete ordered sequence of blocks in memory or database storage.

## 8. Test Scenarios

The demonstration includes the following test cases:

| Test | Expected Result |
|---|---|
| Create Genesis Block | Success |
| Add first block | Success |
| Add subsequent blocks | Success |
| Calculate SHA-256 | 64-character hash |
| Mine a block | Required leading zeros |
| Validate original chain | True |
| Modify transaction data | False |
| Break previous-hash reference | False |
| Change block index | False |
| Remove Genesis Block | False |
| Use invalid difficulty | Error |

## 9. Important Technical Considerations

### Timestamp Consistency

Timestamps are used as block metadata.

The implementations check that timestamps do not decrease across the chain.

Timestamps are not trusted proof of transaction order in a distributed production blockchain.

### Deterministic Serialization

Hash calculations require consistent serialization.

Different languages can produce different hashes when they serialize the same logical data differently.

The Python and JavaScript implementations use their respective JSON serialization formats.

The C++ and Java implementations use a documented delimiter-based representation with data-length prefixes.

The PostgreSQL implementation uses PostgreSQL JSONB serialization.

Therefore, these implementations demonstrate the same blockchain structure and validation rules but are not designed to exchange block hashes directly across languages.

A production multi-language blockchain must define one canonical serialization format, including:

- Field ordering.
- Character encoding.
- Numeric representation.
- Timestamp precision.
- Null handling.
- String escaping.
- Data normalization.

### Mining Difficulty

The demonstration limits difficulty to five leading hexadecimal zeros.

Increasing difficulty substantially increases computational requirements.

### Database Integrity

The PostgreSQL implementation uses an exclusive table lock during block insertion to serialize concurrent additions.

Database constraints protect basic block structure, while the validation function checks chain-wide consistency.

The demonstration SQL does not implement immutable storage or a complete database permission model.

## 10. Expected Output

A successful execution should display:

- Blockchain structure.
- Block indices.
- Timestamps.
- Transaction data.
- Previous hashes.
- Nonces.
- Calculated hashes.
- Initial blockchain validation result.
- Tampering validation result.

Expected validation behavior:

    Original blockchain: True

    Blockchain after tampering: False

The PostgreSQL equivalent returns:

    blockchain_valid = true

After unauthorized modification:

    valid_after_tampering = false

## 11. Learning Outcomes

After completing this project, learners should understand:

1. What a blockchain block represents.
2. How blocks are internally structured.
3. How Genesis Blocks are initialized.
4. How SHA-256 generates cryptographic hashes.
5. How previous hashes connect blocks.
6. How proof-of-work mining operates.
7. How nonces contribute to mining.
8. How blockchain validation works.
9. How unauthorized modifications are detected.
10. How blockchain structures can be implemented across programming languages.
11. How relational databases can represent blockchain data.
12. Why canonical serialization matters for cross-language interoperability.

## 12. Final Project Objective

The project provides five independent implementations of a common educational blockchain model.

Each implementation demonstrates block creation, cryptographic hashing, hash linking, proof-of-work mining, structural validation, and tampering detection.

The objective is to understand the internal organization of blockchain blocks and the relationship between cryptographic hashes and chain integrity.
