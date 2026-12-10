# Introduction to Blockchain

## 1. Blockchain Fundamentals

A blockchain is a distributed digital ledger that stores records in cryptographically linked blocks. Each block references the cryptographic hash of its predecessor, creating a chronological structure.

The primary purpose of this arrangement is to make unauthorized modifications detectable and to allow participating systems to agree on an ordered history of transactions.

A blockchain combines several technologies:

- Distributed data storage
- Cryptographic hash functions
- Digital signatures
- Transaction validation
- Consensus mechanisms
- Immutable or append-oriented data structures
- Peer-to-peer communication

A blockchain is not simply a database with encrypted records. Its defining characteristics include cryptographic linkage, independently verifiable history, and a mechanism for determining which proposed state becomes accepted.

## 2. Distributed Ledger Architecture

A distributed ledger maintains transaction records across multiple participating computers called nodes.

A typical blockchain network contains:

| Component | Responsibility |
|---|---|
| Node | Maintains or validates blockchain data |
| Wallet | Manages cryptographic credentials |
| Address | Identifies a transaction participant |
| Transaction | Represents a proposed ledger operation |
| Mempool | Stores unconfirmed transactions |
| Block | Groups transactions into a ledger unit |
| Miner | Performs Proof-of-Work mining |
| Validator | Checks transactions and blocks |
| Consensus mechanism | Establishes agreement about accepted history |
| Blockchain | Maintains the ordered sequence of blocks |

### 2.1 Centralized and distributed databases

A centralized database normally depends on an authoritative administrator or database service to control its records.

A distributed blockchain network allows multiple independent participants to maintain and verify ledger data.

| Property | Centralized database | Distributed blockchain |
|---|---|---|
| Data management | Central authority | Participating nodes |
| Transaction verification | Database rules | Protocol validation |
| Historical linkage | Not inherently required | Cryptographic block linkage |
| Consensus | Usually unnecessary | Required for distributed agreement |
| Failure model | Central infrastructure risks | Distributed infrastructure risks |
| Modification | Administrative permissions | Protocol-dependent restrictions |
| Performance | Often higher | Depends on consensus and network design |

Distribution does not automatically guarantee correctness, confidentiality, or availability.

## 3. Cryptographic Hashing

A cryptographic hash function converts input data into a fixed-length output.

SHA-256 generates a 256-bit digest, conventionally represented as 64 hexadecimal characters.

For example:

- Input: `Alice transfers 10 units to Bob`
- Output: A 64-character hexadecimal digest.

The hash has several important properties:

1. Deterministic output: identical inputs produce identical hashes.
2. Preimage resistance: recovering an original input from its hash should be computationally impractical.
3. Collision resistance: finding two different inputs with the same hash should be computationally impractical.
4. Avalanche effect: a small input change produces a substantially different digest.

The implementations use SHA-256 to identify transactions and blocks.

### 3.1 Block linkage

A block contains a reference to its predecessor.

Plain-text representation:

    Genesis Block
         |
         v
    Block 1
    Previous Hash = Genesis Hash
         |
         v
    Block 2
    Previous Hash = Block 1 Hash
         |
         v
    Block 3
    Previous Hash = Block 2 Hash

If the contents of Block 1 change, its calculated hash changes. Block 2 continues to contain the original hash, so the linkage becomes invalid.

This makes unauthorized modifications detectable.

Hash linkage alone does not make a system absolutely immutable. An attacker capable of rebuilding subsequent blocks and satisfying the network's consensus requirements may be able to construct an alternative history.

## 4. Transactions

A transaction describes an intended operation between participants.

A basic transaction contains:

- Sender
- Recipient
- Amount
- Timestamp
- Transaction nonce
- Transaction identifier
- Digital signature or authentication evidence

Example:

| Attribute | Value |
|---|---|
| Sender | Alice |
| Recipient | Bob |
| Amount | 25.50 |
| Status | Pending |
| Nonce | 1 |
| Network | Educational Mainnet |

### 4.1 Transaction lifecycle

    Transaction Created
            |
            v
      Validation
            |
            v
       Mempool
            |
            v
       Block Mining
            |
            v
       Block Accepted
            |
            v
       Confirmed

A transaction can be rejected because of:

- Invalid account identifiers
- Invalid amounts
- Invalid signatures
- Duplicate transaction identifiers
- Insufficient funds
- Invalid transaction sequence
- Network restrictions

A transaction being present in a mempool does not mean it has been confirmed.

### 4.2 Transaction nonces

A nonce is a value used to distinguish transaction instances or enforce transaction ordering.

In account-based blockchains, a sender's transaction nonce commonly establishes the expected transaction sequence.

The implementations use unique nonce values to distinguish educational transaction records.

### 4.3 Transaction signatures

Digital signatures establish authorization and allow other participants to verify that a transaction was signed using the corresponding private key.

A typical asymmetric signature workflow is:

    Private Key
         |
         v
    Sign Transaction
         |
         v
    Digital Signature
         |
         v
    Network Receives Transaction
         |
         v
    Public Key Verification

The Python and JavaScript implementations demonstrate HMAC-based authentication to show message integrity and shared-secret authentication.

HMAC is not a substitute for public-key digital signatures. Real blockchain wallets normally use asymmetric cryptographic systems and carefully defined transaction serialization.

Private keys must never be stored in plaintext in a production blockchain database.

## 5. Blocks

A block is a structured collection of transactions and metadata.

The implementations model the following fields:

| Field | Purpose |
|---|---|
| Block index | Identifies the block's position |
| Timestamp | Records block creation time |
| Previous hash | References the predecessor |
| Merkle root | Summarizes transaction hashes |
| Nonce | Changes the mining input |
| Difficulty | Defines the mining target |
| Block hash | Identifies the block cryptographically |
| Transactions | Contains the included operations |

The genesis block is the first block in a blockchain.

Its previous hash is initialized using a defined zero value because no preceding block exists.

Subsequent blocks must reference the hash of their immediate predecessors.

## 6. Merkle Trees

A Merkle tree is a hierarchical cryptographic structure that combines transaction hashes into a single root hash.

It enables efficient verification that a transaction belongs to a particular block.

Example:

    Transaction A        Transaction B
          |                    |
          v                    v
       Hash A               Hash B
          \                    /
           \                  /
            v                v
             Parent Hash
                  |
                  v
              Merkle Root

For four transactions:

    Hash A       Hash B       Hash C       Hash D
       \          /             \          /
        \        /               \        /
        Hash AB                  Hash CD
             \                    /
              \                  /
               Merkle Root

When the number of hashes is odd, the implementations duplicate the final hash at that level.

The Merkle root is included in the block header. Changing a transaction changes its hash and consequently changes the Merkle root.

This allows the block to commit to its transaction contents.

## 7. Consensus Mechanisms

Consensus determines how participating nodes agree on the accepted blockchain history.

A distributed network cannot simply assume that every participant will submit valid transactions or agree on the same block.

Consensus protocols establish rules for:

- Validating proposed blocks
- Ordering transactions
- Selecting accepted history
- Handling competing block proposals
- Managing dishonest or unavailable participants
- Determining network agreement

### 7.1 Proof-of-Work

Proof-of-Work requires miners to find a nonce that produces a block hash satisfying a predefined target.

The educational implementations use a leading-zero rule.

For difficulty 3, the condition is:

    Block Hash starts with 000

The miner repeatedly calculates:

    SHA256(Block Header + Nonce)

If the hash does not satisfy the target, the nonce changes and the calculation repeats.

The process continues until a valid hash is discovered.

The probability of finding a valid hash decreases as the required number of leading zero bits increases.

For a simplified hexadecimal leading-zero difficulty of d characters, the approximate expected number of attempts is:

\[
E[\text{attempts}] = 16^d
\]

For difficulty 3:

\[
E[\text{attempts}] = 16^3 = 4096
\]

The actual number of attempts varies because mining is probabilistic.

### 7.2 Mining rewards

A mining reward compensates the successful miner according to network rules.

The implementations include a fixed educational mining reward.

A production network may also include transaction fees, reward schedules, issuance limits, and reward-halving mechanisms.

### 7.3 Other consensus mechanisms

| Mechanism | Operating principle |
|---|---|
| Proof-of-Work | Computational work establishes block-production eligibility |
| Proof-of-Stake | Stake-based selection and validation |
| Delegated Proof-of-Stake | Participants elect or delegate authority to validators |
| Practical Byzantine Fault Tolerance | Participants exchange messages to reach agreement under defined fault assumptions |
| Proof-of-Authority | Approved identities produce or validate blocks |

The appropriate mechanism depends on network participation, trust assumptions, security requirements, and performance constraints.

## 8. Mempool and Transaction Processing

The mempool is a temporary collection of transactions that have passed initial validation but have not yet been included in an accepted block.

A typical processing sequence is:

    Client Submits Transaction
              |
              v
       Transaction Validation
              |
              v
       Mempool Insertion
              |
              v
       Transaction Selection
              |
              v
         Block Creation
              |
              v
         Consensus
              |
              v
       Transaction Confirmation

The JavaScript implementation uses a `Map` for transaction lookup and a `Set` for duplicate detection.

The Python implementation uses lists and sets to manage pending and confirmed transactions.

The Java implementation separates transaction processing from ledger management through dedicated service classes.

The C++ implementation uses STL containers for efficient transaction and identity management.

## 9. Transaction Confirmation and Finality

Transaction confirmation means that a transaction has been included in an accepted block.

Confirmation and finality are related but distinct.

- Confirmation indicates inclusion in a block.
- Finality describes when an accepted transaction can no longer be reversed under the network's consensus rules.

Some Proof-of-Work systems provide probabilistic finality. The likelihood of an accepted transaction being reversed generally decreases as additional blocks are built on top of it.

Some other consensus protocols provide stronger deterministic finality guarantees under their specified assumptions.

The educational implementations treat successful local mining and chain validation as confirmation. They do not implement distributed finality.

## 10. Blockchain Forks

A fork occurs when competing blockchain histories develop.

A temporary fork can happen when multiple miners produce valid blocks before receiving information about one another's work.

Example:

    Block 0
       |
       v
    Block 1
      /  \
     v    v
   2A     2B
     \    /
      Network
     Consensus

Different blockchain protocols use different fork-choice and finality rules.

A Proof-of-Work network may select the valid chain representing the greatest cumulative work.

The longest chain by block count is not necessarily the correct chain when difficulty varies.

The supplied programs validate one local chain. They do not implement peer discovery, competing-chain storage, cumulative-work selection, or distributed fork resolution.

## 11. Blockchain Security

Blockchain security depends on several independent mechanisms.

| Security mechanism | Purpose |
|---|---|
| SHA-256 | Detect changes in hashed data |
| Digital signatures | Verify transaction authorization |
| Merkle trees | Verify transaction inclusion |
| Consensus | Establish accepted network history |
| Nonces | Enforce transaction uniqueness or ordering |
| Access controls | Restrict administrative operations |
| Replication | Maintain distributed copies |
| Validation | Reject invalid transactions and blocks |

### 11.1 Important attack categories

**Double spending**

An attempt to spend the same assets more than once.

Prevention depends on transaction validation, ordering, and consensus.

**Transaction replay**

Reusing a previously valid transaction in an unintended context.

Network identifiers, transaction nonces, and domain-separated signatures help prevent replay attacks.

**Private-key compromise**

An attacker obtains a wallet's private key and gains the ability to authorize transactions.

Secure key generation, hardware-backed storage, access controls, and recovery procedures are important safeguards.

**51% attack**

An attacker controlling a majority of a Proof-of-Work network's total mining power may gain significant influence over transaction ordering and chain history.

This does not automatically allow the attacker to forge another user's digital signature.

**Sybil attack**

An attacker creates multiple identities to influence a network.

The effectiveness of protections depends on the consensus and participation model.

**Smart-contract vulnerabilities**

Errors in contract logic can lead to unauthorized asset transfers, incorrect state transitions, or other unintended behavior.

### 11.2 Immutability limitations

Blockchain immutability is a property supported by cryptographic linkage, consensus, and distributed replication.

It is not an absolute mathematical guarantee that historical data can never change.

Security depends on the network's consensus assumptions, implementation correctness, participant distribution, and operational controls.

## 12. Public, Private, and Consortium Blockchains

| Type | Access model | Typical governance |
|---|---|---|
| Public | Open participation subject to protocol rules | Distributed network |
| Private | Restricted participation | Single organization |
| Consortium | Selected organizations participate | Shared governance |

### Public blockchain

A public blockchain permits broad participation in transaction submission and, depending on the protocol, validation.

### Private blockchain

A private blockchain restricts participation to authorized entities.

It is often used when an organization needs controlled membership and operational governance.

### Consortium blockchain

A consortium blockchain is operated by multiple organizations.

It can support shared records without requiring every participant to trust one central operator.

## 13. Smart Contracts

A smart contract is executable code deployed to a blockchain-supported execution environment.

It defines rules and state transitions that execute when transactions invoke the contract.

Common applications include:

- Asset transfers
- Supply-chain records
- Decentralized finance
- Digital identity
- Token issuance
- Automated settlement
- Escrow arrangements

A smart contract differs from a conventional transaction.

A transaction submits an operation. A smart contract defines executable logic that determines how the operation changes blockchain state.

Smart contracts require careful security analysis because deployed logic can be difficult or impossible to modify.

## 14. Python Implementation

The Python program provides a procedural and object-oriented blockchain simulation.

### 14.1 Architecture

| Component | Responsibility |
|---|---|
| `Transaction` | Represents and authenticates transactions |
| `Block` | Maintains block metadata and Proof-of-Work |
| `Blockchain` | Manages the chain and mempool |
| `sha256()` | Generates cryptographic hashes |
| `merkle_root()` | Constructs a Merkle root |
| `canonical_json()` | Produces deterministic serialization |

### 14.2 Important implementation decisions

The program uses:

- `dataclass` for transaction and block models.
- `Decimal` for precise financial arithmetic.
- `list` for ordered blocks and pending transactions.
- `set` for duplicate transaction detection.
- `hmac` for shared-secret authentication.
- `hashlib` for SHA-256.
- JSON for persistence.

The `validate_chain()` function checks block indices, previous hashes, transaction identifiers, timestamps, and Proof-of-Work.

The persistence mechanism writes to a temporary file before replacing the destination file.

The demonstration also changes a confirmed transaction to show that integrity verification detects the modification.

### 14.3 Limitations

The HMAC implementation is an educational authentication example, not a production wallet-signature system.

The account balance calculation is based on ledger history and does not enforce sufficient funds before transaction acceptance.

## 15. JavaScript Implementation

The JavaScript program uses an event-driven design suitable for asynchronous blockchain operations.

### 15.1 Architecture

| Component | Responsibility |
|---|---|
| `Transaction` | Creates and authenticates transaction records |
| `Block` | Calculates block hashes and mines asynchronously |
| `Blockchain` | Manages the ledger and transaction mempool |
| `EventEmitter` | Publishes lifecycle events |
| `Map` | Maintains pending transaction lookup |
| `Set` | Tracks confirmed transaction identifiers |

### 15.2 Event-driven processing

The program publishes events for:

- `transaction:accepted`
- `mining:started`
- `block:mined`
- `mining:error`

Consumers subscribe to these events to monitor blockchain activity.

### 15.3 Asynchronous mining

The `mineAsync()` method processes mining attempts in batches and yields control to the Node.js event loop.

This prevents the mining loop from continuously monopolizing the event loop.

It does not provide true parallel mining. CPU-intensive production mining would require a separate worker-based architecture or native implementation.

### 15.4 Persistence

The program saves blockchain information in JSON format and validates the restored chain before accepting it.

The persistence model is educational and does not implement a transactional database, distributed replication, or concurrent multi-process coordination.

## 16. C++17 Implementation

The C++ implementation emphasizes explicit domain modeling, memory-efficient data structures, and direct cryptographic operations.

### 16.1 Architecture

| Component | Responsibility |
|---|---|
| `Transaction` | Stores validated transaction information |
| `Block` | Maintains block state and mining operations |
| `Blockchain` | Coordinates ledger state |
| `calculateMerkleRoot()` | Calculates transaction commitment |
| `sha256()` | Generates SHA-256 hashes |
| `validateChain()` | Checks ledger consistency |

### 16.2 Engineering decisions

The implementation uses:

- `struct` for transaction and block records.
- `std::vector` for ordered block and transaction storage.
- `std::set` for duplicate prevention.
- `std::string` for serialized block headers.
- `std::int64_t` for fixed-point asset accounting.
- Exceptions for invalid operations and overflow conditions.

Fixed-point arithmetic avoids the rounding errors associated with binary floating-point asset calculations.

The program uses OpenSSL's SHA-256 implementation.

### 16.3 Performance

For a blockchain containing B blocks and T total transactions:

- Chain traversal: O(B).
- Full balance calculation: O(T).
- Transaction duplicate lookup using `std::set`: O(log T).
- Merkle-tree construction: O(T).
- Block mining: Expected work depends exponentially on the leading-zero difficulty.

A production system would normally maintain additional indexes or derived state to avoid recalculating every account balance from the entire chain.

## 17. Java 17 Implementation

The Java program models blockchain processing as an enterprise service architecture.

### 17.1 Domain types

| Type | Purpose |
|---|---|
| `Transaction` record | Immutable transaction representation |
| `BlockHeader` record | Immutable block-header representation |
| `TransactionStatus` | Defines transaction lifecycle |
| `BlockStatus` | Defines block lifecycle |
| `NetworkStatus` | Defines network operating state |
| `TransactionService` | Controls transaction submission |
| `LedgerService` | Coordinates block production and validation |
| `Hashing` | Provides cryptographic operations |

### 17.2 State transitions

Transactions use the following conceptual lifecycle:

    PENDING
       |
       +------> CONFIRMED
       |
       +------> REJECTED

Blocks use:

    CREATED
       |
       v
    MINING
       |
       v
     MINED
       |
       v
    VALIDATED

Explicit states make it easier to reject operations that are invalid for the current lifecycle stage.

### 17.3 Service separation

`TransactionService` controls pending transaction registration and duplicate detection.

`LedgerService` handles mining, chain validation, balances, and reporting.

This separation reduces coupling between transaction admission and block processing.

### 17.4 Concurrency and integrity

Synchronized service methods provide basic thread safety within one Java process.

Immutable records reduce accidental modification of transaction and block-header data.

This design does not replace distributed consensus, durable transaction processing, or database-level concurrency controls.

## 18. PostgreSQL Implementation

The PostgreSQL implementation models blockchain records using relational database constraints and functions.

### 18.1 Database architecture

    blockchain
        |
        +-- networks
        |
        +-- wallets
        |
        +-- transactions
        |
        +-- blocks
        |
        +-- block_transactions
        |
        +-- wallet_balances
        |
        +-- block_statistics

### 18.2 Relational entities

| Table | Purpose |
|---|---|
| `networks` | Defines blockchain networks and consensus parameters |
| `wallets` | Stores public wallet identifiers |
| `transactions` | Stores transaction records and lifecycle status |
| `blocks` | Stores block headers and hashes |
| `block_transactions` | Associates transactions with blocks |

The network identifier is used to maintain separation between network-specific records.

Foreign keys prevent transactions from referencing wallets in another network.

Unique constraints prevent duplicate transaction hashes and block heights within a network.

### 18.3 Database integrity

The transaction trigger prevents modifications to confirmed transaction content and prevents deletion of confirmed transactions.

The block trigger checks sequential block heights and previous-hash linkage during insertion.

The `validate_block()` function recalculates block hashes, Merkle roots, and Proof-of-Work conditions.

The `validate_chain()` function checks the complete ordered block history.

### 18.4 Analytical capabilities

The database provides:

- `wallet_balances` for account balances.
- `block_statistics` for block-level reporting.
- Transaction retrieval queries.
- Pending transaction reports.
- Chain-integrity reports.
- Transaction eligibility classification.
- Network-level transaction aggregation.

The balance view includes confirmed transactions only.

### 18.5 Transaction management

PostgreSQL transactions provide atomicity for grouped operations.

The sample mining workflow creates a reward transaction, calculates the Merkle root, performs Proof-of-Work, inserts a block, associates transactions, and validates the resulting block.

A production implementation should execute the complete workflow under appropriate transaction isolation and concurrency controls.

The demonstration uses a single database writer and is not a distributed consensus engine.

## 19. Important Technical Distinctions

The following concepts must not be treated as interchangeable.

| Concept | Meaning |
|---|---|
| Hashing | Converts data into a fixed-length digest |
| Encryption | Protects confidentiality through reversible cryptographic operations |
| Digital signature | Provides authorization and signature verification |
| Merkle tree | Summarizes and supports verification of transaction inclusion |
| Block | Groups transactions and cryptographic metadata |
| Blockchain | Cryptographically linked sequence of blocks |
| Mining | Performs the computational work required by Proof-of-Work |
| Consensus | Establishes agreement about accepted network history |
| Confirmation | Indicates transaction inclusion in an accepted block |
| Finality | Describes the irreversibility guarantee of a transaction |
| Wallet | Manages credentials used to control blockchain assets |
| Smart contract | Executes predefined logic within a blockchain environment |

A blockchain does not necessarily encrypt all transaction data. Public blockchains often expose transaction information to all participants.

A hash does not establish who created a transaction. Digital signatures provide a separate authorization mechanism.

Mining does not independently guarantee transaction validity. Consensus participants must also enforce protocol validation rules.

## 20. Performance and Scalability

Blockchain performance depends on multiple factors:

- Block size
- Block production interval
- Transaction complexity
- Consensus mechanism
- Network propagation delay
- Cryptographic computation
- State storage requirements
- Number of participating nodes

### 20.1 Storage growth

Every accepted block adds data to the ledger.

As the blockchain grows, maintaining and validating the complete history becomes increasingly expensive.

Possible optimization approaches include:

- Indexed transaction storage
- Efficient Merkle proofs
- State snapshots
- Pruning where protocol rules permit
- Layer-two transaction processing
- More efficient block propagation

### 20.2 Throughput

Throughput is commonly measured in transactions per second.

A higher transaction rate can improve application responsiveness, but increasing throughput may introduce trade-offs involving decentralization, hardware requirements, network propagation, and validation costs.

### 20.3 Scalability trade-offs

Blockchain systems must balance:

1. Security
2. Decentralization
3. Performance

These competing requirements are often discussed through the blockchain scalability trilemma.

No single architecture automatically maximizes all three properties.

## 21. Limitations of the Implementations

The five source files are educational implementations, not production cryptocurrency clients.

| Capability | Implementation status |
|---|---|
| SHA-256 | Implemented |
| Transaction creation | Implemented |
| Merkle trees | Implemented |
| Proof-of-Work | Implemented |
| Mining rewards | Implemented |
| Local chain validation | Implemented |
| Balance calculation | Implemented |
| Duplicate detection | Implemented |
| JSON persistence | Python and JavaScript |
| Event-driven processing | JavaScript |
| Enterprise service separation | Java |
| Fixed-point accounting | C++ and Python/Java decimal models |
| Relational persistence | PostgreSQL |
| Asymmetric wallet signatures | Not implemented |
| Peer-to-peer networking | Not implemented |
| Distributed consensus | Not implemented |
| Fork resolution | Not implemented |
| Production wallet management | Not implemented |
| Smart-contract execution | Not implemented |
| Production-grade transaction finality | Not implemented |

The implementations use simplified transaction formats and local validation.

The JavaScript, Python, C++, and Java programs do not implement the same production blockchain protocol or a shared network format.

The PostgreSQL implementation provides relational integrity but does not independently establish distributed consensus.

The sample account balance calculations also do not implement complete account-based spending validation, transaction-fee accounting, or a production UTXO model.

## 22. Practical Applications

Blockchain technology can support systems where multiple participants need a shared, verifiable transaction history.

| Application | Blockchain contribution |
|---|---|
| Supply-chain management | Shared provenance and movement records |
| Financial settlement | Transaction ordering and settlement coordination |
| Digital assets | Ownership and transfer records |
| Digital identity | Verifiable identity-related claims |
| Healthcare data exchange | Auditable references and permission records |
| Trade documentation | Shared document history |
| Land records | Verifiable ownership-history records |
| Decentralized applications | Shared programmable state |
| Intellectual property | Timestamped ownership-related evidence |

Blockchain is not automatically the best solution for every application.

A conventional database may be more suitable when one trusted organization controls the records, confidentiality is essential, frequent updates are required, or high transaction throughput is the primary objective.

## 23. Implementation Comparison

| Dimension | Python | JavaScript | C++17 | Java 17 | PostgreSQL |
|---|---|---|---|---|---|
| Main perspective | Blockchain simulation | Event-driven processing | Low-level ledger engine | Enterprise services | Relational persistence |
| Hashing | SHA-256 | SHA-256 | OpenSSL SHA-256 | Java MessageDigest | pgcrypto |
| Transactions | Dataclasses | Classes | Structs | Records | Relational table |
| Mempool | List | Map | Vector and set | Service collection | Indexed table |
| Merkle tree | Implemented | Implemented | Implemented | Implemented | SQL function |
| Mining | Synchronous | Asynchronous | Synchronous | Synchronous | PL/pgSQL |
| Validation | Chain traversal | Chain traversal | Chain traversal | Ledger service | SQL functions |
| Persistence | JSON | JSON | In-memory | In-memory | Relational database |
| Main strength | Readability and rapid modeling | Asynchronous event processing | Performance and explicit data control | Domain separation and state management | Constraints and durable records |

## 24. Execution Requirements

| Deliverable | Runtime requirement |
|---|---|
| Python | Python 3.10 or later |
| JavaScript | Node.js 18 or later |
| C++17 | C++17 compiler and OpenSSL development library |
| Java | Java 17 |
| PostgreSQL | PostgreSQL 14 or later with `pgcrypto` |

### Python

Run the Python source file using Python 3.

It creates `blockchain_data.json` in the working directory.

### JavaScript

Run the JavaScript source file using Node.js.

It creates `blockchain_js.json` in the working directory.

### C++17

Compile using a C++17-compatible compiler and link the OpenSSL crypto library.

### Java 17

Compile the source file using Java 17 and execute the generated class.

### PostgreSQL

Execute the SQL script against a PostgreSQL database using a role with permission to create schemas, tables, functions, triggers, and the `pgcrypto` extension.

The SQL script creates its own `blockchain` schema.

## 25. Technical Interpretation

The five implementations demonstrate different engineering approaches to the same underlying blockchain concepts.

Python emphasizes readable domain modeling and verification.

JavaScript demonstrates asynchronous mining and event-driven transaction processing.

C++17 focuses on explicit data structures, fixed-point arithmetic, and cryptographic computation.

Java 17 separates transaction processing, block lifecycle management, and ledger services.

PostgreSQL demonstrates how blockchain records can be represented, constrained, queried, and validated using relational database mechanisms.

Together, the implementations distinguish the fundamental roles of cryptographic hashing, transaction authentication, Merkle trees, blocks, mining, consensus, ledger validation, and persistent storage.
