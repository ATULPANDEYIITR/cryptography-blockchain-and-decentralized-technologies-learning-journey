# Building a simple blockchain in Python

## 1. Project overview

This project builds a small append-only chain of blocks and transactions. Each block commits to its contents and the previous block hash. A deliberately low proof-of-work target makes it possible to observe nonce search, chain extension, and tamper detection. Equivalent educational demonstrations are provided in JavaScript, C++17, Java 17, and PostgreSQL.

The examples are independent educational implementations. They share the learning objective but are not claimed to be byte-for-byte interoperable protocol clients.

## 2. Learning objectives

- Represent a block header and block body.
- Calculate deterministic block hashes.
- Link each block to its predecessor.
- Implement a bounded proof-of-work demonstration.
- Validate a complete chain from genesis to tip.
- Detect modified block data and broken previous-hash references.

## 3. Key concepts

### A blockchain is an ordered sequence of blocks connected by cryptographic references

A blockchain is an ordered sequence of blocks connected by cryptographic references.

### The genesis block is the initial block and has no ordinary predecessor

The genesis block is the initial block and has no ordinary predecessor.

### A block hash commits to selected header fields and indirectly to its transaction content

A block hash commits to selected header fields and indirectly to its transaction content.

### Proof of work requires a hash satisfying a target condition, and a nonce is varied to search for a qualifying hash

Proof of work requires a hash satisfying a target condition, and a nonce is varied to search for a qualifying hash.

### A hash chain makes changes detectable but does not, by itself, establish consensus or prevent a rewritten chain from being presented as a replacement

A hash chain makes changes detectable but does not, by itself, establish consensus or prevent a rewritten chain from being presented as a replacement.

### A real node validates transaction state transitions and fork-choice rules as well as hash linkage

A real node validates transaction state transitions and fork-choice rules as well as hash linkage.

## 4. Algorithm

1. Create a genesis block using a fixed previous-hash marker.
2. For each new block, include an index, timestamp, transaction list, previous hash, and nonce.
3. Serialize the header fields deterministically.
4. Increment the nonce until the hash meets the teaching difficulty target.
5. Append the block only after it is fully constructed.
6. Validate every block's index, predecessor, recomputed hash, and proof-of-work condition.
7. Modify a stored transaction and confirm that chain validation fails.

## 5. Files and responsibilities

| File | Description |
|---|---|
| `day_114_building_a_simple_blockchain_in_python.py` | Python 3 implementation. |
| `day_114_building_a_simple_blockchain_in_python.js` | JavaScript implementation for Node.js. |
| `day_114_building_a_simple_blockchain_in_python.cpp` | C++17 implementation. |
| `day_114_building_a_simple_blockchain_in_python.java` | Java 17 implementation. |
| `day_114_building_a_simple_blockchain_in_python.sql` | PostgreSQL representation and integrity queries. |

## 6. Execution instructions

```bash
python day_114_building_a_simple_blockchain_in_python.py
node day_114_building_a_simple_blockchain_in_python.js
g++ -std=c++17 -O2 day_114_building_a_simple_blockchain_in_python.cpp -lcrypto -o day_114_lab
./day_114_lab
javac day_114_building_a_simple_blockchain_in_python.java
java day_114_building_a_simple_blockchain_in_python
psql -U postgres -d learning_db -f day_114_building_a_simple_blockchain_in_python.sql
```

The C++ implementation uses OpenSSL SHA-256. Run database scripts in a dedicated learning database.

## 7. Security and protocol limitations

The target is intentionally weak for quick local execution and must not be treated as a security parameter. This project is not a production cryptocurrency, has no peer-to-peer network or economic consensus, and does not verify transaction signatures or balances. Never use this code to manage funds. Real blockchain implementations require protocol-specific validation, difficulty adjustment, resource limits, and reviewed consensus rules.

Hashing and data structures are only parts of a blockchain implementation. A complete client also needs a precise network protocol, transaction state rules, consensus, persistence, resource controls, and a safe upgrade process.

## 8. Test cases

| Input or condition | Expected result |
|---|---|
| Append a correctly mined block | Chain remains valid |
| Change transaction data | Validation fails |
| Change previous hash | Validation fails |
| Reorder block indexes | Validation fails |
| Difficulty target not met | Block rejected |
| Empty transaction list | Rejected by this demonstration |

## 9. Real-world applications

- Learning block and chain data structures
- Prototype audit trails
- Understanding hash linkage
- Local blockchain demonstrations
- Teaching proof-of-work mechanics

## 10. Complexity and operational considerations

Chain validation visits each block and is (O(n)) in the number of blocks, excluding the cost of hashing block contents. Quorum counting is (O(v)) for (v) received votes when a hash map is used. Production systems must also account for disk I/O, signature verification, network delays, concurrency, and resource exhaustion.

## 11. Extension exercises

1. Add automated tests for invalid inputs and boundary values.
2. Persist state and test rollback on failed validation.
3. Add structured metrics for processing time and rejected data.
4. Compare the educational model with one named protocol.
5. Document the trust assumptions and failure model before adding features.

## 12. Project outcome

The exercises demonstrate building a simple blockchain in python as a concrete data-processing problem and identify the additional protocol guarantees that a production blockchain requires.
