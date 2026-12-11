# Distributed Ledger Systems

## 1. Distributed Ledger Fundamentals

A distributed ledger is a replicated record system maintained by multiple participating computers. Each participant, commonly called a node, stores or maintains access to ledger data and participates in validating or recording transactions according to an agreed protocol.

Unlike a conventional centralized database, a distributed ledger coordinates updates across independent participants. Its correctness depends on transaction validation, cryptographic integrity, participant authentication, and a consensus mechanism.

A distributed ledger is not necessarily a blockchain. Blockchain is one specific distributed-ledger architecture in which records are organized into cryptographically linked blocks.

### Core terminology

| Term | Meaning |
|---|---|
| Distributed ledger | Shared transaction or state record maintained across multiple participants |
| Node | Computer participating in the ledger network |
| Validator | Participant responsible for checking or approving proposed records |
| Transaction | An operation requesting a change in ledger state |
| Block | A collection of transactions and associated metadata |
| Genesis block | Initial block of a blockchain |
| Hash | Fixed-length output derived from input data |
| Hash chain | Sequence of records linked through cryptographic hashes |
| Nonce | Number used to distinguish transaction or mining attempts |
| Mempool | Temporary collection of unconfirmed transactions |
| Consensus | Protocol for agreeing on valid ledger updates |
| Fork | Competing versions of ledger history |
| Finality | Point at which a committed transaction is considered irreversible under the protocol |
| Replication | Distribution of ledger information among participating nodes |

## 2. Distributed Ledger Architecture

The implementations use a permissioned financial settlement scenario involving three participating banks and multiple validator nodes.

The domain relationship is:

Repository of identities and participants
→ Transaction creation
→ Authentication
→ Transaction validation
→ Pending transaction pool
→ Block construction
→ Cryptographic hashing
→ Validator processing
→ Consensus or chain selection
→ Ledger replication
→ Balance reconstruction

The principal components have distinct responsibilities.

### Participants

Participants represent organizations or identities permitted to submit transactions.

Each participant has:
- A unique identity.
- Authentication credentials.
- An operational status.
- An account balance or associated ledger state.

The examples use BANK_A, BANK_B, and BANK_C.

### Transactions

A transaction contains:

- Unique transaction identifier.
- Sender.
- Receiver.
- Transfer amount.
- Transaction nonce.
- Creation timestamp.
- Authentication signature.

The nonce establishes an ordering constraint for transactions originating from the same sender.

For example, if BANK_A has already confirmed nonce `0`, its next valid transaction uses nonce `1`.

The nonce prevents replay and duplicate sequencing within the modeled account workflow. It does not independently prevent all replay attacks without identity authentication and transaction-history validation.

### Transaction lifecycle

The implementations distinguish three transaction states:

| State | Meaning |
|---|---|
| PENDING | Accepted into the temporary transaction pool |
| CONFIRMED | Included in a committed block |
| REJECTED | Failed authentication or validation |

A pending transaction is not equivalent to a committed transaction. It may still be excluded from a block.

## 3. Cryptographic Integrity

### Hash functions

A cryptographic hash function maps input data to a fixed-length digest.

The Python, JavaScript, Java, and PostgreSQL implementations use SHA-256.

The hash of a block depends on:

- Block height.
- Timestamp.
- Transactions.
- Previous block hash.
- Mining nonce.

Conceptually:

`Block Hash = SHA256(Block Header + Transactions)`

The exact serialized representation must remain consistent between block creation and verification.

Changing a transaction, timestamp, previous hash, or nonce changes the calculated block hash.

### Hash chaining

Each block contains the hash of its predecessor.

`Genesis → Block 1 → Block 2 → Block 3`

Each block references the preceding block through `previous_hash`.

Consequently, changing an earlier block invalidates the hashes of subsequent blocks unless the affected history is reconstructed.

Hash chaining provides tamper evidence. It does not independently prevent a malicious participant from constructing a competing chain.

### Digital signatures and authentication

The Python, JavaScript, and Java implementations use HMAC-SHA256 to authenticate transaction contents.

HMAC uses a shared secret between trusted participants.

It provides:
- Message authentication.
- Detection of unauthorized modifications.
- Verification that a transaction was created using an authorized shared credential.

HMAC is not a public-key digital signature. Participants sharing a secret can potentially create messages attributed to one another.

Production distributed ledgers commonly use asymmetric cryptography, with private keys for signing and public keys for verification.

The C++ implementation uses FNV-1a as a lightweight deterministic fingerprint. It is not cryptographically secure and must not be used for real authentication, digital signatures, or financial settlement.

## 4. Transaction Processing

The transaction processing workflow consists of validation, temporary storage, block construction, and confirmation.

### Transaction validation

A transaction must satisfy:

- Sender and receiver exist.
- Sender and receiver are different.
- Amount is positive.
- Transaction identifier is unique.
- Authentication is valid.
- Nonce is sequential.
- Sender has sufficient available balance.
- Timestamp satisfies the configured validation rules.

Pending transactions reserve funds so that multiple unconfirmed transfers cannot collectively exceed the available balance.

For example, an account holding 1,000 units cannot submit two pending transactions of 700 units each.

### Mempool management

The mempool stores validated but unconfirmed transactions.

The Python implementation uses a dictionary, JavaScript uses a `Map`, and C++ uses an STL vector.

The Java implementation uses a map with explicit transaction-state tracking.

A transaction remains pending until included in a committed block.

Mempool capacity and expiration policies are important operational controls. Without them, an attacker can consume memory by submitting excessive transactions.

### Block construction

A block groups transactions into a single record.

The implementations maintain:
- Sequential block height.
- Creation timestamp.
- Previous block hash.
- Transaction collection.
- Mining nonce.
- Calculated block hash.

The block capacity is configurable.

Block creation validates the complete selected transaction batch before updating account balances.

This avoids partially applying transactions when a later transaction in the same block fails validation.

## 5. Consensus Mechanisms

Consensus allows independent nodes to coordinate the accepted ledger history.

Different distributed-ledger architectures use different consensus protocols.

### Proof of Work

Proof of Work requires finding a nonce that produces a block hash satisfying a predefined difficulty condition.

The implementations use a leading-zero requirement.

For example, difficulty `2` requires a hash beginning with two zero characters.

The mining process repeatedly calculates a candidate hash until the condition is satisfied.

Increasing difficulty increases the expected computational effort.

The demonstration limits difficulty to avoid excessive execution time.

Proof of Work does not guarantee that all nodes immediately have identical ledgers. Temporary competing chains can exist.

### Longest-valid-chain selection

The Python, JavaScript, and C++ implementations demonstrate a simplified chain-selection mechanism.

The process is:

1. Collect available nodes.
2. Validate each candidate chain.
3. Identify the longest valid chain.
4. Select a deterministic tie-breaker.
5. Synchronize shorter nodes.
6. Reconstruct account balances from the selected history.

An invalid chain must never replace a valid chain merely because it is longer.

This mechanism illustrates chain selection but is not a complete production consensus protocol.

It does not provide Byzantine fault tolerance, authenticated peer discovery, quorum finality, or protection against every network-partition attack.

### Consensus and finality

Consensus and finality are related but different concepts.

Consensus determines which proposed history participants accept.

Finality determines when the accepted history can no longer be reversed under the protocol's rules.

Proof-of-work systems may provide probabilistic finality. Some permissioned systems use voting-based protocols that provide stronger finality under specified fault assumptions.

The PostgreSQL implementation includes validator voting and simplified majority evaluation. It is an illustrative database workflow rather than an implementation of PBFT, Raft, or another complete distributed consensus protocol.

## 6. Node Replication and Network Synchronization

Each node maintains its own chain.

A network can temporarily contain different versions of ledger history.

For example:

| Node | Height | State |
|---|---:|---|
| NODE_A | 1 | Contains a committed transfer |
| NODE_B | 0 | Has not received the new block |
| NODE_C | 1 | Contains an independently created block |

Synchronization requires validating candidate history before replacing local history.

The Python `Network` class coordinates nodes.

The JavaScript `LedgerNetwork` class uses an event-driven model.

The C++ `ConsensusEngine` coordinates validator nodes.

The Java `ConsensusService` filters active nodes and selects the valid candidate with the greatest height.

A production implementation also needs peer authentication, network timeouts, retransmission, fork handling, persistence, and protection against malicious peers.

## 7. Implementation: Python

The Python file models a complete transaction and ledger simulation using standard-library functionality.

### Main components

| Component | Responsibility |
|---|---|
| `IdentityRegistry` | Participant registration and transaction authentication |
| `Transaction` | Immutable transaction representation |
| `Block` | Block data and SHA-256 calculation |
| `Ledger` | Transaction validation, mining, and chain management |
| `Network` | Replica synchronization |

### Important mechanisms

Python dictionaries maintain identities, balances, and pending transactions.

Sets track confirmed transaction identifiers to provide efficient duplicate detection.

Dataclasses provide structured transaction and block representations.

Enums represent transaction lifecycle states.

`hashlib` implements SHA-256 and `hmac` implements message authentication.

The persistence mechanism writes JSON to a temporary file, flushes data, and uses atomic replacement to reduce the risk of partially written ledger files.

The demonstration verifies:
- Valid transaction submission.
- Sequential nonces.
- Sufficient account balances.
- Block mining.
- Chain integrity.
- Node synchronization.
- Forged transaction rejection.
- Persistence and reload.

### Execution

Requires Python 3.10 or later.

Run:

`python distributed_ledger.py`

No third-party packages are required.

## 8. Implementation: JavaScript

The JavaScript implementation uses Node.js and an event-driven architecture.

### Main components

| Component | Responsibility |
|---|---|
| `IdentityRegistry` | Credential management and authentication |
| `LedgerNode` | Node state and block processing |
| `LedgerNetwork` | Replica coordination |
| `EventEmitter` | Notification of ledger events |

### Event-driven processing

The node emits events when:
- A transaction is accepted.
- A block is committed.
- A chain is synchronized.

Event listeners allow other application components to react without embedding notification logic into every ledger operation.

The implementation uses:
- `Map` for transaction and balance storage.
- `Set` for confirmed identifiers.
- `Promise` and asynchronous mining.
- `crypto` for SHA-256, HMAC, and UUID generation.
- `fs/promises` for asynchronous persistence.

Mining periodically yields to the event loop through `setImmediate`, allowing other Node.js tasks to execute.

This improves responsiveness but does not make proof-of-work CPU-efficient.

### Execution

Requires Node.js 18 or later.

Run:

`node distributed-ledger.js`

The program writes a JSON ledger file named `distributed-ledger.json`.

## 9. Implementation: C++17

The C++ implementation emphasizes explicit domain modeling and efficient STL-based state management.

### Main components

| Component | Responsibility |
|---|---|
| `Transaction` | Transfer representation |
| `Block` | Block structure |
| `IdentityRegistry` | Demonstration participant authentication |
| `Fingerprint` | Deterministic integrity fingerprint |
| `LedgerNode` | Transaction processing and ledger verification |
| `ConsensusEngine` | Node synchronization |

### Engineering decisions

`std::map` provides ordered identity and balance lookup.

`std::set` tracks unique transaction identifiers.

`std::vector` stores blocks and pending transactions.

STL algorithms handle transaction selection, sorting, and replica processing.

Exceptions represent invalid state transitions and failed operations.

Chain validation reconstructs transaction balances and checks sequential nonces rather than trusting stored account totals.

The use of FNV-1a avoids external dependencies but is deliberately not a secure cryptographic substitute.

### Complexity considerations

Let:

- `B` represent the number of blocks.
- `T` represent the total number of transactions.
- `N` represent the number of nodes.

Important operations include:

| Operation | Approximate complexity |
|---|---|
| Block traversal | O(B) |
| Transaction validation | O(T log T) with ordered sets |
| Balance lookup | O(log A) |
| Chain synchronization | O(B + T) per replica |
| Node selection | O(N log N) |

Here, `A` represents the number of accounts.

Proof-of-work cost depends on the configured difficulty and hash-search space.

### Execution

Compile:

`g++ -std=c++17 -O2 -Wall -Wextra -pedantic distributed_ledger.cpp -o distributed_ledger`

Run:

`./distributed_ledger`

On Windows:

`.\distributed_ledger.exe`

## 10. Implementation: Java 17

The Java implementation models an enterprise-oriented permissioned ledger.

Its primary design concern is separation of responsibilities through explicit domain types and service classes.

### Domain model

| Type | Responsibility |
|---|---|
| `Transaction` | Immutable transaction record |
| `Block` | Immutable block record |
| `LedgerPolicy` | Validation and capacity settings |
| `TransactionStatus` | Transaction lifecycle |
| `NodeStatus` | Validator operational state |
| `TransactionAuthenticator` | Authentication contract |
| `HmacAuthenticator` | HMAC implementation |
| `TransactionService` | Transaction creation |
| `LedgerValidator` | Validation and balance reconstruction |
| `LedgerNode` | Ledger state management |
| `ConsensusService` | Network coordination |

### Enterprise design principles

The implementation separates authentication from transaction processing.

The `TransactionAuthenticator` interface makes it possible to introduce another authentication implementation without changing transaction-processing services.

The immutable `Transaction` and `Block` records prevent ordinary callers from directly modifying committed objects.

`LedgerPolicy` centralizes block-capacity and validation settings.

`LedgerValidator` checks transaction authenticity, nonce order, timestamp constraints, and available balances.

`ConsensusService` operates on active nodes with valid chains.

Custom exceptions distinguish authentication failures from consensus failures.

### State management

A node maintains:
- Block history.
- Confirmed transaction identifiers.
- Confirmed nonces.
- Pending transactions.
- Transaction states.
- Account balances.

Synchronization reconstructs account state from committed transactions rather than copying unverified balances from another node.

### Execution

Compile:

`javac --release 17 DistributedLedger.java`

Run:

`java DistributedLedger`

The program uses only Java 17 standard-library classes.

## 11. Implementation: PostgreSQL

The PostgreSQL implementation represents a relational persistence layer for a permissioned ledger.

It separates identity records, account records, block history, transactions, validators, votes, and operational events.

### Relational structure

| Table | Purpose |
|---|---|
| `participants` | Registered organizations and identities |
| `validator_nodes` | Validator node configuration |
| `ledger_accounts` | Initial account allocations |
| `ledger_blocks` | Committed block history |
| `ledger_transactions` | Transaction records |
| `consensus_rounds` | Consensus workflow |
| `validator_votes` | Validator decisions |
| `ledger_events` | Operational audit events |
| `branch_snapshots` | Named ledger-head snapshots |

### Integrity mechanisms

Primary keys identify individual records.

Foreign keys maintain relationships between participants, transactions, blocks, and validators.

Unique constraints prevent duplicate identities, block heights, transaction identifiers, sender nonces, and validator votes within a consensus round.

Check constraints restrict invalid amounts, negative nonces, and unsupported states.

Indexes support:
- Sender transaction retrieval.
- Receiver activity searches.
- Pending transaction queries.
- Validator status queries.
- Block history retrieval.
- JSONB payload searches.

### Database functions

`calculate_transaction_hash` computes a SHA-256 transaction digest.

`append_ledger_block` provides an atomic block-production workflow.

`record_validator_vote` records a validator's decision against a specific block hash.

`evaluate_consensus_round` evaluates the simplified voting threshold.

`account_balances` reconstructs balances using committed transactions.

`ledger_integrity_report` checks the previous-hash relationship between adjacent blocks.

### Triggers

The block immutability trigger rejects updates and deletions of committed block records.

The transaction immutability trigger prevents modifications to confirmed transactions.

The confirmation trigger ensures that a transaction cannot be marked confirmed without belonging to a committed block.

These database controls protect stored records, but they do not replace application-level authentication or distributed consensus.

### Transaction processing

The example transaction uses a PostgreSQL transaction boundary.

Block creation and transaction confirmation either succeed together or roll back together.

The advisory transaction lock serializes block production through the database function.

This prevents concurrent calls to that function from selecting the same local ledger head.

It does not coordinate independent database servers or establish a distributed consensus protocol.

### Execution requirements

Requires PostgreSQL 15 or later and the `pgcrypto` extension.

Execute the SQL script using a database role with permission to:
- Create schemas and tables.
- Create functions and triggers.
- Install or use `pgcrypto`.
- Insert and query ledger records.

Example execution command:

`psql -U postgres -d ledger_db -f distributed_ledger.sql`

The script uses an existing database named `ledger_db`.

## 12. Ledger Validation and Security

A distributed ledger must distinguish data integrity from authorization and consensus.

| Security property | Mechanism | Limitation |
|---|---|---|
| Data integrity | SHA-256 | Does not prove who created data |
| Authentication | HMAC | Shared-secret model |
| Transaction ordering | Nonces | Requires reliable state tracking |
| Duplicate prevention | Unique identifiers | Requires consistent transaction history |
| Block linkage | Previous-block hash | Does not prevent competing histories |
| Replication | Node synchronization | Does not establish consensus by itself |
| Transaction validity | Balance and nonce checks | Depends on trusted initial state |
| Persistence | Atomic file replacement or database transaction | Does not provide distributed durability |
| Finality | Consensus protocol | Not fully implemented in these examples |

### Important attack scenarios

**Transaction replay**

An attacker resubmits an earlier transaction. Unique transaction identifiers and sequential nonces help prevent duplicate execution.

**Transaction modification**

An attacker changes a transfer amount or destination. Authentication verification detects modifications when the authentication mechanism is correctly implemented.

**Insufficient balance**

A participant submits transfers exceeding available funds. Validation and pending-balance reservation prevent acceptance.

**Double spending**

A participant attempts to spend the same available balance through competing transactions. Account-state validation and consensus over transaction ordering are necessary to prevent conflicting confirmed transfers.

**Block tampering**

A participant changes an earlier block. Hash recalculation detects the modification in the linked history.

**Forking**

Independent nodes produce competing histories. A defined consensus protocol is necessary to resolve the conflict safely.

**Validator compromise**

A malicious or compromised validator may submit incorrect decisions. Validator identity authentication, quorum rules, fault assumptions, and monitoring are necessary.

**Denial of service**

An attacker submits excessive transactions or consumes mining resources. Production systems need rate limits, transaction-size limits, mempool limits, and resource monitoring.

## 13. Distributed Ledger Design Limitations

The implementations are educational simulations, not production financial infrastructure.

The following limitations are intentional:

- HMAC is used instead of asymmetric digital signatures in the Python, JavaScript, and Java examples.
- C++ uses a non-cryptographic fingerprint.
- The Python, JavaScript, C++, and Java examples use simplified longest-valid-chain selection.
- The PostgreSQL voting workflow models a threshold decision rather than a complete fault-tolerant consensus algorithm.
- Network communication between independent physical nodes is not implemented.
- Key rotation, hardware security modules, certificate authorities, and key revocation are not implemented.
- Production-grade transaction finality is not established.
- The database schema does not independently verify cryptographic signatures.
- The sample initial allocations are controlled demonstration state rather than a production issuance mechanism.

A production architecture would require a formally specified consensus protocol, asymmetric identity authentication, secure key management, authenticated peer communication, durable replication, operational monitoring, and recovery procedures.

The implementations provide distinct perspectives on transaction processing, cryptographic integrity, state reconstruction, consensus simulation, and relational persistence.
