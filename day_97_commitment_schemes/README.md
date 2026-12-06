# Cryptographic Commitment Schemes

## 1. Domain and purpose

A commitment scheme is a cryptographic mechanism that allows one party to commit to a value without immediately revealing it. The committed value can be disclosed later, allowing another party to verify that the revealed value matches the original commitment.

Commitment schemes are used in:

- Sealed-bid auctions
- Electronic voting
- Cryptographic protocols
- Blockchain applications
- Privacy-preserving computation
- Secure multiparty computation
- Fair exchange protocols
- Randomness generation
- Digital timestamping

The implementations in this repository demonstrate a hash-based commit-reveal protocol using SHA-256.

The principal objective is to separate the time at which a value is fixed from the time at which that value becomes public.

## 2. Fundamental commitment model

A commitment scheme consists of three operations:

| Operation | Purpose |
|---|---|
| Commit | Fix a value without revealing it |
| Reveal | Disclose the original value and its secret randomness |
| Verify | Determine whether the disclosed information matches the commitment |

Let:

- `m` represent the original message.
- `r` represent a randomly generated nonce.
- `H` represent a cryptographic hash function.
- `C` represent the resulting commitment.

The commitment is:

\[
C = H(m \parallel r)
\]

The commitment is published while the message and nonce remain secret.

During revelation, the committer supplies both `m` and `r`. The verifier independently calculates the hash and compares it with the previously published commitment.

A matching result establishes consistency between the original commitment and the revealed information.

The implementations use a more structured encoding:

\[
C = SHA256(E(v, context, m, r))
\]

Here, `E` is a canonical encoding function and `v` identifies the protocol version.

## 3. Security properties

### 3.1 Hiding

Hiding means that the commitment does not reveal the original message before revelation.

For a properly randomized hash-based commitment, the nonce must be generated using a cryptographically secure random generator.

For example, consider two possible auction bids:

- BID:50000
- BID:100000

If the commitment is simply the SHA-256 hash of the bid, an observer can calculate both possible hashes and compare them with the published commitment.

This is a dictionary attack.

A secret, uniformly random 256-bit nonce makes this attack computationally impractical when the nonce remains confidential.

The commitment becomes:

\[
C = SHA256(m \parallel r)
\]

The nonce is revealed only after the commitment phase.

The nonce must not be reused unnecessarily across independent commitments.

### 3.2 Binding

Binding means that a committer cannot feasibly find two different messages and corresponding nonces that produce the same commitment.

An attempt to change an auction bid after committing should therefore fail verification.

The binding property depends on the collision and second-preimage resistance of the selected hash function and the correct construction of the commitment.

### 3.3 Computational versus information-theoretic security

The implementations use SHA-256 and random nonces.

Their security is computational rather than information-theoretic.

A computational commitment is considered secure against adversaries whose available resources are insufficient to defeat the underlying cryptographic assumptions.

An information-theoretically secure commitment requires a different construction and security analysis.

A hash-based commitment must not be described as unconditionally hiding or unconditionally binding.

## 4. Canonical encoding and domain separation

A commitment must have an unambiguous representation of its input.

Direct string concatenation can introduce ambiguity.

For example:

- `AB` followed by `C`
- `A` followed by `BC`

Both produce the same concatenated string.

The implementations use length-prefixed encoding.

The canonical representation is:

`CS1 || LEN(context) || context || LEN(message) || message || LEN(nonce) || nonce`

Each length is represented as a four-byte unsigned big-endian integer.

The encoding has the following properties:

- The protocol version is explicit.
- Context information is included in the digest.
- Each field has an unambiguous boundary.
- UTF-8 is used for textual fields.
- Nonce bytes are processed without textual reinterpretation.
- Independent protocol contexts produce different commitments.

### Domain separation

Domain separation prevents a commitment created for one application from being substituted into another application.

For example:

`auction-round-2026`

and

`research-election-2026`

represent different protocol contexts.

Even if the message and nonce are identical, the commitments differ because the context is included in the hashed payload.

This prevents unintended cross-protocol reuse.

## 5. Commit-reveal lifecycle

The protocol follows a controlled state transition model.

Plain-text representation:

COMMIT PHASE
    |
    v
Generate secure random nonce
    |
    v
Encode context, message and nonce
    |
    v
Calculate SHA-256 digest
    |
    v
Publish commitment
    |
    v
REVEAL PHASE
    |
    v
Disclose original message and nonce
    |
    v
Recalculate commitment
    |
    v
Compare cryptographic digests
    |
    +---------------------+
    |                     |
    v                     v
  VALID                INVALID
    |
    v
REVEALED STATE

A commitment must not be revealed before its verification succeeds.

The implementations distinguish three states:

| State | Meaning |
|---|---|
| COMMITTED | A commitment exists and awaits revelation |
| REVEALED | The disclosed message and nonce have been verified |
| EXPIRED | The permitted revelation period has elapsed |

A terminal state cannot be used to perform another successful reveal.

The Python and JavaScript implementations enforce this through application-level state management. The C++ implementation maintains explicit domain state. The Java implementation uses immutable records and repository-managed transitions. PostgreSQL adds database constraints and triggers.

## 6. Python implementation

The Python program uses the standard library to implement the complete commit-reveal workflow.

### Main components

| Component | Responsibility |
|---|---|
| `CommitmentScheme` | Coordinates commitment operations |
| `CommitmentRecord` | Stores public commitment metadata |
| `CommitmentState` | Defines lifecycle states |
| `RevealResult` | Represents successful verification |
| `canonical_encode` | Constructs an unambiguous payload |
| `calculate_commitment` | Calculates the SHA-256 digest |
| `commit` | Creates a commitment |
| `reveal` | Verifies and records revelation |
| `verify` | Checks a candidate message and nonce |
| `expire_records` | Processes expired commitments |
| `save` and `load` | Persist public records |

The `secrets` module supplies cryptographically secure random bytes.

The `hashlib` module calculates SHA-256.

The `hmac.compare_digest` function performs digest comparison without ordinary early-exit string comparison.

The implementation uses dictionaries for commitment lookup, dataclasses for structured records, and enumerations for controlled state transitions.

JSON persistence stores public metadata rather than unrevealed secret nonces.

### Important validation cases

- Empty protocol contexts are rejected.
- Incorrect nonce lengths are rejected.
- Malformed hexadecimal nonces are rejected.
- Unknown commitment identifiers are rejected.
- Expired commitments cannot be revealed.
- Previously revealed commitments cannot be revealed again.
- Modified messages fail verification.
- Modified nonces fail verification.

## 7. JavaScript implementation

The JavaScript implementation provides an event-driven commitment manager using Node.js.

It uses the built-in `crypto` module rather than third-party packages.

### Main components

| Component | Responsibility |
|---|---|
| `CommitmentManager` | Manages commitment records |
| `EventEmitter` | Publishes protocol lifecycle events |
| `Map` | Maintains commitment lookup |
| `Buffer` | Provides binary-safe encoding |
| `randomBytes` | Generates secure nonces |
| `createHash` | Calculates SHA-256 |
| `timingSafeEqual` | Compares cryptographic digests |
| `Promise` and async functions | Handle asynchronous persistence |

The implementation emits events when commitments are created, revealed, or expired.

This separates protocol operations from monitoring and reporting operations.

For example, an audit service can listen for a successful reveal without modifying the commitment calculation.

The manager keeps its internal records private using JavaScript private class fields.

The persistence mechanism writes public commitment records to a temporary file before renaming the file to its destination.

This reduces the risk of leaving a partially written JSON record after an interrupted write.

### Engineering considerations

- `Map` provides efficient identifier-based lookup.
- `Buffer` prevents accidental conversion of binary nonces into ambiguous text.
- Asynchronous file operations avoid blocking the event loop during persistence.
- `timingSafeEqual` is used only after validating equal digest lengths.
- Event listeners should not be allowed to expose secret nonce material.

## 8. C++17 implementation

The C++17 program provides a cryptographic processing engine with an independent SHA-256 implementation.

It avoids external cryptographic libraries.

### Main components

| Component | Responsibility |
|---|---|
| `SHA256` | Implements SHA-256 compression and digest generation |
| `CommitmentEngine` | Manages commitment operations |
| `RandomGenerator` | Generates nonce bytes |
| `Commitment` | Represents public commitment metadata |
| `Secret` | Holds the message and nonce |
| `State` | Defines protocol states |
| `calculate` | Generates a commitment digest |
| `verify` | Checks a proposed revelation |
| `reveal` | Performs the state transition |
| `batchVerify` | Verifies multiple independent records |

The SHA-256 implementation performs message padding, message schedule expansion, compression rounds, and digest construction.

The program includes a known-answer test using the standard SHA-256 digest of `abc`.

This test is important because a cryptographic implementation must not be trusted merely because it produces a 64-character hexadecimal output.

The engine uses STL containers and algorithms for commitment management and verification.

The comparison routine accumulates digest differences rather than returning immediately after the first mismatching byte.

This implementation is educational. Its custom SHA-256 implementation should undergo independent cryptographic review and testing before any production use. Its nonce source should also be replaced with an operating-system cryptographic random interface that provides an explicitly documented security guarantee.

## 9. Java 17 implementation

The Java program demonstrates an enterprise-oriented commitment architecture.

It separates cryptographic operations, domain records, repository access, policy validation, and audit management.

### Architectural components

| Component | Responsibility |
|---|---|
| `CryptographicService` | Nonce generation and digest operations |
| `CanonicalEncoder` | Structured binary encoding |
| `CommitmentRepository` | Stores commitment records |
| `CommitmentService` | Coordinates protocol operations |
| `CommitmentPolicy` | Enforces lifetime restrictions |
| `AuditRepository` | Records protocol events |
| `CommitmentRecord` | Immutable commitment metadata |
| `VerificationResult` | Structured verification outcome |

Java 17 records provide concise immutable domain objects.

The repository uses `ConcurrentHashMap` for concurrent access.

The `MessageDigest` implementation is protected against concurrent use because its instances are not generally designed for unrestricted concurrent sharing.

`SecureRandom` provides cryptographic nonce generation.

`MessageDigest.isEqual` is used for digest comparison.

### Enterprise policy enforcement

The commitment policy defines:

- Maximum permitted commitment lifetime.
- Whether unlimited lifetime is allowed.
- Positive expiration requirements.

The service distinguishes unknown commitments, malformed reveal data, verification failures, and invalid lifecycle transitions.

Audit events record important operations independently of the public commitment digest.

For a production enterprise deployment, repository updates, audit insertion, and state transitions must execute within a single transactional persistence boundary.

## 10. PostgreSQL implementation

The database implementation models commitment processing as a relational workflow.

It requires the PostgreSQL `pgcrypto` extension.

### Relational entities

| Entity | Purpose |
|---|---|
| `participants` | Stores authorized protocol participants |
| `commitment_sessions` | Defines protocol context and session restrictions |
| `commitments` | Stores public commitment records |
| `reveal_submissions` | Records reveal attempts |
| `commitment_audit` | Stores operational audit events |

The database uses primary keys, foreign keys, unique constraints, check constraints, and indexes.

The commitment hash is stored as a 32-byte `BYTEA` value.

The secret nonce is not stored in the public commitment table.

### Database functions

`encode_commitment_payload` implements the canonical binary encoding.

`calculate_commitment` calculates SHA-256 using `pgcrypto`.

`create_commitment` validates the participant and session, checks capacity, calculates the commitment, and inserts the public record.

`verify_reveal` validates the verifier, checks the commitment state, recalculates the digest, and performs the appropriate state transition.

`expire_commitments` processes commitments whose revelation periods have elapsed.

### Database integrity

The state-transition trigger prevents:

- Modification of an existing commitment hash.
- Reopening a revealed commitment.
- Reopening an expired commitment.
- Transitioning to a revealed state without revelation data.
- Adding revelation data to an expired commitment.

The reporting views provide session-level statistics and verification histories.

The SQL script also demonstrates:

- Retrieval queries.
- Invalid reveal attempts.
- Domain separation checks.
- Aggregation.
- Audit reporting.
- Expiration processing.
- Transaction boundaries.
- Savepoint rollback.

### Important concurrency consideration

The commitment creation function locks the session row while checking session capacity.

This prevents concurrent transactions from independently observing available capacity and exceeding the configured maximum.

The reveal function locks the corresponding commitment row before changing its state.

Production deployments should also enforce access control through restricted database roles and controlled service interfaces.

## 11. Distinction between major cryptographic mechanisms

Commitment schemes should not be confused with other cryptographic primitives.

| Mechanism | Primary purpose | Reveals the original message? |
|---|---|---|
| Commitment scheme | Fix a value for later revelation | During reveal |
| Encryption | Protect message confidentiality | After authorized decryption |
| Digital signature | Authenticate a message and its signer | The signed message remains available |
| Cryptographic hash | Produce a fixed-length digest | No direct recovery |
| Message authentication code | Authenticate message integrity using a shared secret | The message remains available |
| Zero-knowledge proof | Demonstrate a statement without disclosing its underlying witness | Not necessarily |

A commitment does not automatically authenticate the identity of its creator.

An attacker who replaces a published commitment may still produce a mathematically valid commitment of their own.

Applications requiring identity authentication should combine commitments with authenticated channels, digital signatures, or another suitable authorization mechanism.

## 12. Commitment schemes versus encryption

A commitment and encryption provide different security objectives.

Encryption transforms a message into ciphertext that an authorized party can decrypt.

A commitment fixes a message and prevents an economically or computationally feasible change after publication.

The original commitment does not provide a decryption operation.

The reveal operation supplies the original message and nonce.

The nonce is essential to the hiding behavior of the hash-based construction.

## 13. Practical application: sealed-bid auction

Consider an auction with three participants.

Each participant independently selects a bid.

During the commitment phase:

1. Each participant generates a random 32-byte nonce.
2. Each participant constructs a commitment using the auction context.
3. Each commitment is submitted before the deadline.
4. The auction system records the commitment digest.
5. Participants cannot change their committed bids without finding a feasible cryptographic attack.

During the reveal phase:

1. Participants submit their bids and nonces.
2. The system recalculates each commitment.
3. Invalid submissions are rejected.
4. Valid submissions transition to the revealed state.
5. The auction rules determine the winning bid.

The commitment mechanism prevents participants from changing their bids after observing other participants' revealed bids, provided the protocol prevents premature revelation and enforces the deadline.

The commitment mechanism alone does not guarantee a fair auction. The application must also define rules for missing revelations, participant authentication, duplicate submissions, dispute resolution, and winner selection.

## 14. Practical application: electronic voting

A voting system can use commitments to separate the time of vote submission from the time of vote revelation.

During the commitment phase, voters submit commitments to their selected candidates.

During the reveal phase, voters disclose the candidate and nonce.

The election system verifies each disclosure.

This approach can prevent voters from changing an already committed choice.

It does not independently provide:

- Voter anonymity.
- Eligibility verification.
- Coercion resistance.
- Ballot secrecy.
- Receipt-freeness.
- Protection against compromised voting devices.
- Resistance to malicious election administrators.

These properties require additional cryptographic and operational mechanisms.

## 15. Security analysis and failure conditions

| Failure condition | Potential consequence | Required control |
|---|---|---|
| Predictable nonce | Message guessing becomes feasible | Cryptographic random generator |
| Reused nonce | Cross-commitment privacy risks | Independent nonce generation |
| Missing context | Cross-protocol substitution | Domain separation |
| Ambiguous encoding | Different inputs may share a representation | Canonical encoding |
| Premature revelation | Hiding objective is weakened | Enforced reveal schedule |
| Modified message | Commitment verification fails | Digest recomputation |
| Modified nonce | Commitment verification fails | Nonce validation |
| Replay attempt | Repeated protocol action | State-transition enforcement |
| Unauthorized verification | Information disclosure or misuse | Authentication and authorization |
| Database modification | Loss of commitment integrity | Restricted privileges and audit controls |
| Nonce disclosure | Hiding property is lost | Secret storage and access control |
| Hash algorithm weakness | Binding assumptions may fail | Approved cryptographic algorithms |

### Nonce storage

The nonce must remain confidential until revelation.

For applications that require durable secret storage, nonce material should be encrypted separately using an appropriate key-management system.

A database administrator should not automatically receive access to unrevealed nonce material.

The public commitment record and the secret reveal material should have different access policies.

### Timing and side-channel considerations

Digest comparisons should avoid ordinary early-exit comparisons where timing differences could expose information.

The implementations use constant-time comparison facilities where available.

Constant-time digest comparison does not make the entire application immune to side-channel attacks.

Other operations, error messages, network behavior, and secret-management procedures require separate analysis.

## 16. Performance considerations

Let:

- `n` represent the number of commitments.
- `m` represent the size of an individual message.
- `k` represent the number of verification attempts.

SHA-256 requires approximately linear processing time in the input size.

For a single commitment:

\[
T(m) = O(m)
\]

For verification of `k` commitments:

\[
T(k,m) = O(km)
\]

For identifier-based retrieval:

| Implementation | Typical lookup complexity |
|---|---|
| Python dictionary | Average O(1) |
| JavaScript Map | Average O(1) |
| C++ ordered map | O(log n) |
| Java ConcurrentHashMap | Average O(1) |
| PostgreSQL indexed lookup | Depends on index and query plan |

The PostgreSQL implementation uses indexes on session identifiers, participant identifiers, commitment states, and audit relationships.

The C++ implementation uses an ordered map for predictable logarithmic lookup.

The database implementation supports concurrent transactions and persistent records.

Large-scale deployments should consider:

- Bounded input sizes.
- Connection pooling.
- Database partitioning for large audit histories.
- Batch verification scheduling.
- Retention policies.
- Secure key and nonce management.
- Rate limiting.
- Monitoring of repeated invalid reveal attempts.

## 17. Limitations of the implementations

The five source implementations demonstrate the same underlying hash-based commitment construction through different engineering approaches.

They are not complete production auction or voting platforms.

Important limitations include:

- In-memory repositories are not durable transactional storage.
- JSON persistence does not provide database-level concurrency guarantees.
- The C++ SHA-256 implementation requires independent cryptographic validation.
- The Java example separates some demonstration operations from the full service workflow.
- The PostgreSQL sample uses deterministic demonstration nonces rather than production nonce generation.
- The PostgreSQL audit tables require additional privilege controls to prevent unauthorized alteration.
- The examples do not implement digital signatures or participant identity verification.
- They do not implement zero-knowledge proofs.
- They do not provide protection against a compromised committer or verifier.
- They do not implement distributed consensus.

The security of a commitment protocol depends on its construction, implementation, nonce management, operational environment, and threat model.

## 18. Cross-language implementation comparison

| Dimension | Python | JavaScript | C++17 | Java 17 | PostgreSQL |
|---|---|---|---|---|---|
| Main perspective | Protocol simulation | Event-driven processing | Cryptographic engine | Enterprise architecture | Persistent workflow |
| SHA-256 | hashlib | Node crypto | Custom implementation | MessageDigest | pgcrypto |
| Nonce generation | secrets | randomBytes | RandomGenerator | SecureRandom | Supplied by client |
| State management | Enum and dataclass | Map and events | Enum and structs | Records and repository | Enum and trigger |
| Persistence | JSON | JSON | In-memory | In-memory | Relational database |
| Verification | Digest comparison | timingSafeEqual | Accumulated difference | MessageDigest.isEqual | Byte comparison |
| Concurrency | Application-dependent | Event-loop model | Application-dependent | ConcurrentHashMap | Transactions and locks |

## 19. Educational and technical objectives

The implementations demonstrate the following concepts:

- Cryptographic commitment construction.
- SHA-256 message processing.
- Cryptographically secure randomness.
- Canonical binary encoding.
- Domain separation.
- Hiding and binding properties.
- Commit-reveal lifecycle management.
- State-transition validation.
- Integrity verification.
- Tampering detection.
- Secret-material separation.
- Audit logging.
- Concurrent record management.
- Relational database integrity.
- Transaction processing.
- Failure handling.
- Cryptographic implementation testing.

The central design principle is that a commitment fixes a value before it is revealed. The subsequent verification process establishes whether the disclosed value and secret randomness reproduce the original commitment.
