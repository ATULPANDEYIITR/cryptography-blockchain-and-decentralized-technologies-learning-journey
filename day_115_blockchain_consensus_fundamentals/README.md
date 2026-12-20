# Blockchain consensus fundamentals

## 1. Project overview

Consensus is the set of rules and message exchanges by which distributed participants agree on an accepted history or state. This project models a committee decision using a quorum threshold, distinct voter identities, and a simplified Byzantine fault-tolerance sizing rule. It is a teaching model, not a complete consensus protocol.

The examples are independent educational implementations. They share the learning objective but are not claimed to be byte-for-byte interoperable protocol clients.

## 2. Learning objectives

- Explain why distributed nodes need consensus rules.
- Distinguish safety from liveness.
- Understand the idea of a quorum.
- Calculate the common committee sizing condition n >= 3f + 1 for classical Byzantine fault-tolerant settings.
- Reject duplicate and unknown voter identities.
- Recognise the difference between a voting example and a complete protocol.

## 3. Key concepts

### Consensus helps replicas agree on an ordered history despite faults or network delays

Consensus helps replicas agree on an ordered history despite faults or network delays.

### Safety means that conflicting decisions are not both committed under the protocol assumptions

Safety means that conflicting decisions are not both committed under the protocol assumptions.

### Liveness means that the system can make progress when its timing and fault assumptions are satisfied

Liveness means that the system can make progress when its timing and fault assumptions are satisfied.

### A quorum is a sufficient set of participants whose responses allow a decision

A quorum is a sufficient set of participants whose responses allow a decision.

### Classical BFT protocols often use a committee size of at least 3f+1 to tolerate f Byzantine participants, with commit quorums commonly requiring 2f+1 votes

Classical BFT protocols often use a committee size of at least 3f+1 to tolerate f Byzantine participants, with commit quorums commonly requiring 2f+1 votes.

### Proof of Work and Proof of Stake use different resource and protocol assumptions; a simple majority vote is not a universal blockchain consensus mechanism

Proof of Work and Proof of Stake use different resource and protocol assumptions; a simple majority vote is not a universal blockchain consensus mechanism.

## 4. Algorithm

1. Choose the committee size n and the assumed maximum Byzantine fault count f.
2. Check that n is positive, f is non-negative, and n >= 3f+1.
3. Calculate the example commit quorum as 2f+1.
4. Accept votes only from committee members and reject duplicate voter IDs.
5. Count votes for each proposal.
6. Return a decision only when a proposal reaches the configured quorum.
7. Report the safety/liveness assumptions that this toy model does not implement.

## 5. Files and responsibilities

| File | Description |
|---|---|
| `day_115_blockchain_consensus_fundamentals.py` | Python 3 implementation. |
| `day_115_blockchain_consensus_fundamentals.js` | JavaScript implementation for Node.js. |
| `day_115_blockchain_consensus_fundamentals.cpp` | C++17 implementation. |
| `day_115_blockchain_consensus_fundamentals.java` | Java 17 implementation. |
| `day_115_blockchain_consensus_fundamentals.sql` | PostgreSQL representation and integrity queries. |

## 6. Execution instructions

```bash
python day_115_blockchain_consensus_fundamentals.py
node day_115_blockchain_consensus_fundamentals.js
g++ -std=c++17 -O2 day_115_blockchain_consensus_fundamentals.cpp -lcrypto -o day_115_lab
./day_115_lab
javac day_115_blockchain_consensus_fundamentals.java
java day_115_blockchain_consensus_fundamentals
psql -U postgres -d learning_db -f day_115_blockchain_consensus_fundamentals.sql
```

The C++ implementation uses OpenSSL SHA-256. Run database scripts in a dedicated learning database.

## 7. Security and protocol limitations

The threshold formula is associated with specific BFT protocol assumptions and is not a generic rule for every blockchain. This example has no rounds, signed messages, leader rotation, view changes, network synchrony model, equivocation evidence, or durable commit certificates. A real consensus implementation must be studied and implemented from its protocol specification.

Hashing and data structures are only parts of a blockchain implementation. A complete client also needs a precise network protocol, transaction state rules, consensus, persistence, resource controls, and a safe upgrade process.

## 8. Test cases

| Input or condition | Expected result |
|---|---|
| n=4 and f=1 | Quorum is 3 |
| Three valid approvals | Decision reached |
| Only two approvals | No decision |
| Same voter submitted twice | Duplicate rejected |
| Unknown voter | Rejected |
| n < 3f+1 | Committee configuration rejected |

## 9. Real-world applications

- Validator committee design
- Distributed database replication
- Permissioned ledger agreement
- Fault-tolerance capacity planning
- Consensus protocol education

## 10. Complexity and operational considerations

Chain validation visits each block and is (O(n)) in the number of blocks, excluding the cost of hashing block contents. Quorum counting is (O(v)) for (v) received votes when a hash map is used. Production systems must also account for disk I/O, signature verification, network delays, concurrency, and resource exhaustion.

## 11. Extension exercises

1. Add automated tests for invalid inputs and boundary values.
2. Persist state and test rollback on failed validation.
3. Add structured metrics for processing time and rejected data.
4. Compare the educational model with one named protocol.
5. Document the trust assumptions and failure model before adding features.

## 12. Project outcome

The exercises demonstrate blockchain consensus fundamentals as a concrete data-processing problem and identify the additional protocol guarantees that a production blockchain requires.
