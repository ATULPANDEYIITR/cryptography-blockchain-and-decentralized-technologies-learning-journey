# Block validation

## 1. Project overview

Block validation determines whether a proposed block may extend a node's local chain. This exercise checks the parent reference, height, timestamp ordering, transaction commitment, header hash, and a small proof-of-work condition. These checks illustrate validation layers but do not reproduce any one chain's consensus rules.

This day includes runnable educational examples in Python, JavaScript, C++17, Java 17, and PostgreSQL. The implementations focus on the same topic while using language-appropriate libraries.

## 2. Learning objectives

- Explain the fields in a block header and body.
- Recompute a block hash instead of trusting a supplied hash.
- Check height and previous-block linkage.
- Calculate a simple transaction Merkle root.
- Reject invalid timestamps and oversized block bodies.
- Distinguish structural validation from full consensus and state-transition validation.

## 3. Concepts and design

### A block header commits to metadata used for identification and consensus

A block header commits to metadata used for identification and consensus.

### The previous hash links the block to its parent and makes tampering detectable

The previous hash links the block to its parent and makes tampering detectable.

### A Merkle root commits to the ordered transaction list

A Merkle root commits to the ordered transaction list.

### A timestamp is checked against protocol-specific limits; clocks are not perfectly reliable

A timestamp is checked against protocol-specific limits; clocks are not perfectly reliable.

### Proof of work is a consensus rule, not merely a formatting check

Proof of work is a consensus rule, not merely a formatting check.

### Real validation also executes transactions against the exact parent state and checks protocol-specific limits

Real validation also executes transactions against the exact parent state and checks protocol-specific limits.

## 4. Algorithm

1. Require a candidate block and the current parent block.
2. Check candidate height equals parent height plus one.
3. Check previous_hash equals the parent's computed hash.
4. Require timestamp to be greater than the parent's timestamp and within an allowed future window.
5. Recompute the Merkle root from ordered transaction identifiers.
6. Recompute the header digest and compare it with the claimed block hash.
7. Check the configured toy difficulty condition.
8. Accept only if every check succeeds.

## 5. Files

| File | Purpose |
|---|---|
| `day_112_block_validation.py` | Python 3 implementation and runnable example. |
| `day_112_block_validation.js` | Node.js implementation using built-in APIs. |
| `day_112_block_validation.cpp` | C++17 implementation using STL and OpenSSL where required. |
| `day_112_block_validation.java` | Java 17 implementation using standard APIs. |
| `day_112_block_validation.sql` | PostgreSQL tables, constraints, and validation functions. |

## 6. Run

```bash
python day_112_block_validation.py
node day_112_block_validation.js
g++ -std=c++17 -O2 day_112_block_validation.cpp -lcrypto -o day_112_lab
./day_112_lab
javac day_112_block_validation.java
java day_112_block_validation
psql -U postgres -d learning_db -f day_112_block_validation.sql
```

The C++ build requires OpenSSL development headers and libraries. Run the SQL in a disposable learning database and inspect the `learning` schema before rerunning scripts.

## 7. Security and protocol boundaries

The toy difficulty uses a leading-zero hexadecimal prefix and is not a production mining target. The example does not implement block-weight rules, state execution, signature checks, difficulty retargeting, median-time-past, fork choice, or a protocol's exact future-time bound. Production nodes must validate against their consensus specification and parent state.

A blockchain node must treat peer-provided values as untrusted. Keep validation deterministic and separate from state mutation. Use the rules of the target network, not the simplified teaching checks, when implementing a real client.

## 8. Test plan

| Scenario | Expected result |
|---|---|
| Correct parent and transactions | Accepted when all checks pass |
| Wrong previous hash | Rejected |
| Wrong height | Rejected |
| Modified transaction list | Merkle-root mismatch |
| Claimed hash differs from recomputed hash | Rejected |
| Timestamp not later than parent | Rejected |

Add tests for malformed fields, duplicate identifiers, maximum input sizes, invalid references, and state changes that must be rolled back.

## 9. Applications

- Full-node block processing
- Blockchain synchronization
- Consensus rule enforcement
- Tamper detection
- Block explorer and audit data validation

## 10. Complexity and operational notes

Hashing takes time proportional to the number of bytes processed. Validation generally scales with the number of transactions or references being examined. Network relay grows with the number of connected peers and messages. A production implementation needs limits on block sizes, queues, message rates, storage growth, and CPU-intensive work.

## 11. Limitations and extension work

These examples are intentionally simplified and do not replace a protocol specification or a reviewed node implementation. Extend the examples with property-based tests, persistent state, concurrency tests, authenticated communication, and a comparison against one selected blockchain's validation rules.

## 12. Project outcome

After completing this day, the learner should understand block validation, reproduce its essential data flow, and identify which checks are illustrative versus mandatory in a production blockchain.
