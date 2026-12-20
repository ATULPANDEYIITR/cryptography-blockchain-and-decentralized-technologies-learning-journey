# Peer-to-peer blockchain networks

## 1. Project overview

Peer-to-peer (P2P) networks let blockchain nodes exchange transactions, blocks, and control messages directly rather than relying on one central server. This project simulates a small gossip network with peer links, message identifiers, a time-to-live (TTL) counter, and duplicate suppression.

This day includes runnable educational examples in Python, JavaScript, C++17, Java 17, and PostgreSQL. The implementations focus on the same topic while using language-appropriate libraries.

## 2. Learning objectives

- Explain peer-to-peer topology and gossip dissemination.
- Represent peers as an adjacency structure.
- Create deterministic message identifiers for duplicate detection.
- Use TTL to bound relay propagation.
- Prevent repeated delivery to the same node.
- Recognise the need for authenticated transport, rate limits, and peer scoring.

## 3. Concepts and design

### In a P2P network, each participant can act as both client and server for protocol messages

In a P2P network, each participant can act as both client and server for protocol messages.

### Gossip sends information to selected peers, which may relay it further

Gossip sends information to selected peers, which may relay it further.

### A message ID allows a node to remember previously processed messages

A message ID allows a node to remember previously processed messages.

### TTL limits how many relay hops a message can travel

TTL limits how many relay hops a message can travel.

### Network partitions and delayed delivery can create temporarily different views

Network partitions and delayed delivery can create temporarily different views.

### Real P2P protocols require peer authentication, framing, resource limits, and denial-of-service controls

Real P2P protocols require peer authentication, framing, resource limits, and denial-of-service controls.

## 4. Algorithm

1. Create several nodes and connect them using an undirected peer graph.
2. Create a message with sender, payload, and TTL.
3. Calculate a stable message ID from canonical message fields.
4. When a node receives a message, reject invalid fields, exhausted TTL, or an already-seen ID.
5. Record the ID before relaying so cycles do not cause endless forwarding.
6. Forward a reduced-TTL message to peers other than the immediate sender.
7. Report which nodes received the message.

## 5. Files

| File | Purpose |
|---|---|
| `day_113_peer_to_peer_blockchain_networks.py` | Python 3 implementation and runnable example. |
| `day_113_peer_to_peer_blockchain_networks.js` | Node.js implementation using built-in APIs. |
| `day_113_peer_to_peer_blockchain_networks.cpp` | C++17 implementation using STL and OpenSSL where required. |
| `day_113_peer_to_peer_blockchain_networks.java` | Java 17 implementation using standard APIs. |
| `day_113_peer_to_peer_blockchain_networks.sql` | PostgreSQL tables, constraints, and validation functions. |

## 6. Run

```bash
python day_113_peer_to_peer_blockchain_networks.py
node day_113_peer_to_peer_blockchain_networks.js
g++ -std=c++17 -O2 day_113_peer_to_peer_blockchain_networks.cpp -lcrypto -o day_113_lab
./day_113_lab
javac day_113_peer_to_peer_blockchain_networks.java
java day_113_peer_to_peer_blockchain_networks
psql -U postgres -d learning_db -f day_113_peer_to_peer_blockchain_networks.sql
```

The C++ build requires OpenSSL development headers and libraries. Run the SQL in a disposable learning database and inspect the `learning` schema before rerunning scripts.

## 7. Security and protocol boundaries

This is an in-memory topology simulator. It does not open sockets, encrypt traffic, authenticate peers, validate block consensus, or implement a production wire protocol. TTL is not a substitute for rate limiting or message-size bounds. Real nodes should use authenticated encrypted channels, strict parsers, message quotas, and peer reputation controls.

A blockchain node must treat peer-provided values as untrusted. Keep validation deterministic and separate from state mutation. Use the rules of the target network, not the simplified teaching checks, when implementing a real client.

## 8. Test plan

| Scenario | Expected result |
|---|---|
| Message delivered to a connected peer | Received and recorded |
| Same message delivered again | Duplicate suppressed |
| TTL reaches zero | No further relay |
| Unknown peer | Rejected |
| Empty payload | Rejected |
| Cycle in peer graph | Terminates through duplicate suppression |

Add tests for malformed fields, duplicate identifiers, maximum input sizes, invalid references, and state changes that must be rolled back.

## 9. Applications

- Block and transaction propagation
- Distributed service discovery
- Peer synchronization
- Gossip-based membership
- Resilient decentralised communication

## 10. Complexity and operational notes

Hashing takes time proportional to the number of bytes processed. Validation generally scales with the number of transactions or references being examined. Network relay grows with the number of connected peers and messages. A production implementation needs limits on block sizes, queues, message rates, storage growth, and CPU-intensive work.

## 11. Limitations and extension work

These examples are intentionally simplified and do not replace a protocol specification or a reviewed node implementation. Extend the examples with property-based tests, persistent state, concurrency tests, authenticated communication, and a comparison against one selected blockchain's validation rules.

## 12. Project outcome

After completing this day, the learner should understand peer-to-peer blockchain networks, reproduce its essential data flow, and identify which checks are illustrative versus mandatory in a production blockchain.
