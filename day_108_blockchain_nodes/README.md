# Blockchain Nodes

## 1. Project overview

A blockchain node is a computer process that participates in a blockchain network. Depending on the protocol and its configuration, a node can store blockchain data, receive transactions, validate blocks, relay messages, or help produce new blocks.

This project models a small permissioned teaching network. It creates three nodes, connects them through peer relationships, appends a block to one node, validates the block against the receiving node's local chain, and relays the accepted block to connected peers.

The implementation is an educational simulation. It is not a production blockchain client and does not implement a real network transport, cryptographic identity, consensus protocol, or protocol-specific fork-choice rule.

## 2. Learning objectives

By completing this project, the learner should be able to:

- Explain the role of a node in a distributed ledger.
- Distinguish a full node, light client, validator, miner, and archive node at a conceptual level.
- Understand why nodes maintain local blockchain state.
- Represent peer connections and network membership.
- Validate a block's height and previous-block reference.
- Reject an invalid block without changing local state.
- Relay accepted data while preventing duplicate processing.
- Understand why independent validation matters even when data comes from a peer.

## 3. Core concepts

### Node

A node is an independently operated participant. It maintains local state and applies protocol rules to data it receives. A peer is another node with which it exchanges information.

### Local chain

Each node keeps its own view of the chain. Nodes may temporarily disagree because messages can be delayed, lost, or received in a different order. A node should not blindly copy a peer's state.

### Peer discovery and connectivity

A real network uses discovery mechanisms and authenticated transport to find and connect peers. This project uses an explicit peer registry so that the topology is easy to inspect.

### Block validation

A receiver checks that a candidate block extends its current tip. This simplified exercise checks the expected height and previous hash. Real clients also check transaction validity, state transitions, timestamps, proof-of-work or validator signatures, limits, and consensus rules.

### Relay and duplicate handling

After a node accepts a block, it may announce it to peers. A production protocol needs message identifiers, bounded queues, retry policies, rate limits, and duplicate suppression.

## 4. Data model

A block contains:

- height: its position in this teaching chain;
- previous_hash: the hash of the preceding block;
- data: an example payload;
- block_hash: a SHA-256 digest over the canonical block fields.

A node contains:

- a node identifier;
- a local ordered list of blocks;
- a set of connected peer identifiers.

The genesis block is shared as the initial trust anchor for this simulation.

## 5. Processing workflow

1. Create a genesis block.
2. Create independent nodes with the same genesis block.
3. Connect peers.
4. Construct a candidate block referencing a node's current tip.
5. Recompute the candidate hash.
6. Check height continuity and the previous-hash reference.
7. Append only after all checks pass.
8. Relay the accepted block to peers.
9. Have each receiving peer validate against its own local tip.
10. Compare node heights and hashes to confirm convergence in this simple scenario.

## 6. Implementations

| File | Purpose |
|---|---|
| `day_108_blockchain_nodes.py` | Python node and network simulation using dataclasses and SHA-256. |
| `day_108_blockchain_nodes.js` | Node.js implementation using the built-in crypto module. |
| `day_108_blockchain_nodes.cpp` | C++17 implementation using OpenSSL SHA-256 and STL containers. |
| `day_108_blockchain_nodes.java` | Java 17 implementation using MessageDigest and collections. |
| `day_108_blockchain_nodes.sql` | PostgreSQL tables, constraints, and functions for nodes, peers, and accepted blocks. |

## 7. Run the examples

### Python

```bash
python day_108_blockchain_nodes.py
```

### JavaScript

```bash
node day_108_blockchain_nodes.js
```

### C++17

```bash
g++ -std=c++17 -O2 day_108_blockchain_nodes.cpp -lcrypto -o blockchain_nodes
./blockchain_nodes
```

OpenSSL development headers and libraries are required for the C++ example.

### Java 17

```bash
javac day_108_blockchain_nodes.java
java day_108_blockchain_nodes
```

### PostgreSQL

Run the script in a disposable learning database:

```bash
psql -U postgres -d learning_db -f day_108_blockchain_nodes.sql
```

The SQL script creates its own `learning` schema and demonstrates node registration, peer connection, and block insertion.

## 8. Validation and security checks

The example validates:

- non-empty node identifiers;
- unique node identifiers;
- valid peer references;
- no self-peer connection;
- block height continuity;
- correct previous-hash linkage;
- recomputation of the supplied block hash;
- rejection of duplicate block heights;
- rejection of invalid blocks before state mutation.

A hash link does not prove that a block is valid under a real blockchain protocol. It only detects a mismatch between the candidate's contents and its digest.

## 9. Test scenarios

| Scenario | Expected result |
|---|---|
| Register a new node | Node is added once |
| Register the same node twice | Duplicate is rejected |
| Connect two known nodes | Peer relationship is recorded |
| Connect a node to itself | Rejected |
| Append the correct next block | Accepted |
| Submit a block with the wrong parent | Rejected |
| Change payload without recalculating hash | Rejected |
| Relay an accepted block to a peer | Peer validates and accepts it |
| Relay the same block again | Duplicate is ignored or rejected |

## 10. Complexity analysis

Let (n) be the number of blocks in a node's local chain and (p) the number of peers.

- Hashing one candidate block is (O(1)) for a fixed-size example payload, or (O(m)) for payload length (m).
- Checking the current tip is (O(1)).
- Broadcasting to all direct peers is (O(p)).
- Storing the chain requires (O(n)) space.
- Storing peer identifiers requires (O(p)) space.

A production node also needs bounded storage, pruning or archival policy, indexing, asynchronous networking, and resource limits.

## 11. Real-world relevance

Nodes are the operational foundation of public and permissioned blockchains. Full nodes independently verify protocol rules. Validator nodes participate in proof-of-stake consensus. Mining nodes search for proof-of-work solutions. Light clients request compact proofs instead of storing the full chain. Archive nodes preserve historical state that ordinary pruned nodes may discard.

The exact responsibilities and terminology differ by protocol. Running a node does not automatically make an operator a miner or validator.

## 12. Limitations and safe use

This project uses a central in-memory registry to simplify topology management. It does not provide decentralised peer discovery, TLS, peer authentication, denial-of-service protection, durable storage, block signatures, transaction execution, or consensus.

Do not use this simulation to store private keys, handle assets, or connect to a public network. A real implementation must follow a specific protocol specification and undergo security review.

## 13. Extension exercises

1. Add a message identifier and duplicate-message cache.
2. Simulate a peer that is temporarily offline.
3. Add a maximum peer count and a rate limit.
4. Add block timestamps and a protocol-specific timestamp rule.
5. Exchange a chain summary before requesting missing blocks.
6. Add a test for a peer sending a block from a different fork.

## 14. Project outcome

The project demonstrates that every node keeps and validates its own local view, and that peer communication is separate from block acceptance. This distinction is central to understanding how distributed ledgers operate without asking every participant to trust a single server.
