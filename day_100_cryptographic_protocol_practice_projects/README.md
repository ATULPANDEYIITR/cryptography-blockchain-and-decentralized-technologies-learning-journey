# Cryptographic Protocols Practice Project

## Project scope

This project implements an educational cryptographic protocol laboratory focused on authenticated communication between two parties.

The central scenario is a client authenticating a repository server before establishing a communication session. Both parties prove possession of their respective cryptographic credentials. They bind their authentication proofs to a common protocol transcript, derive session key material and authenticate subsequent messages.

The project implements five complementary technical perspectives:

| Implementation | Primary engineering perspective |
|---|---|
| Python | Protocol simulation and state management |
| JavaScript | Event-driven protocol execution |
| C++17 | Cryptographic primitives and message integrity |
| Java 17 | Enterprise identity and session services |
| PostgreSQL | Persistent protocol state, auditing and integrity |

The implementations are independent programs. They share the same general protocol concepts but are not intended to exchange session data or cryptographic keys directly.

## 1. Cryptographic protocol fundamentals

A cryptographic protocol defines how participants exchange information to achieve security objectives.

A protocol must specify:

- Participants and their identities.
- Cryptographic credentials.
- Message formats.
- Authentication procedures.
- Nonce generation and validation.
- Key establishment.
- Message integrity.
- State transitions.
- Replay prevention.
- Session termination.
- Failure handling.

A cryptographic algorithm alone does not establish a secure protocol. Security depends on how the algorithms, keys, messages, identities and protocol states interact.

### Security objectives

| Objective | Meaning | Mechanism |
|---|---|---|
| Authentication | Verify the identity of a participant | Challenge-response |
| Mutual authentication | Both participants authenticate each other | Bidirectional proofs |
| Integrity | Detect unauthorized message modification | HMAC-SHA256 |
| Freshness | Distinguish current exchanges from previous exchanges | Random nonces |
| Replay protection | Reject previously accepted messages | Nonce registry and sequence numbers |
| Key separation | Derive different keys for different purposes | HKDF |
| Transcript binding | Associate proofs with a particular protocol exchange | Authenticated transcript |
| Session termination | Prevent continued use of an ended session | Explicit state transition |

Authentication and confidentiality are different properties. The project authenticates messages but does not implement encrypted application-data transport.

## 2. Cryptographic primitives

### SHA-256

SHA-256 is a cryptographic hash function producing a 256-bit digest.

Its output is deterministic:

- Identical inputs produce identical digests.
- Small input changes produce substantially different outputs.
- The digest has a fixed length of 32 bytes.

The C++ implementation contains an educational SHA-256 implementation with message padding, block processing, message scheduling and compression rounds.

The implementation checks its result against the standard SHA-256 test vector for the input `abc`.

### HMAC-SHA256

HMAC provides message authentication using a secret key and a cryptographic hash function.

Its construction uses two keyed hashing operations involving an inner and an outer padding value.

Conceptually:

`HMAC(K, M) = H((K XOR opad) || H((K XOR ipad) || M))`

Where:

- `K` represents the secret key.
- `M` represents the message.
- `H` represents SHA-256.
- `ipad` represents the inner padding.
- `opad` represents the outer padding.

The receiver independently calculates the expected authentication tag and compares it with the supplied tag.

A successful comparison establishes message integrity and possession of the relevant key, subject to the security of the key and protocol design.

HMAC does not encrypt the message.

### HKDF-SHA256

HKDF is a key derivation function defined in RFC 5869.

It has two stages:

1. Extract: converts input key material into a pseudorandom key using HMAC.
2. Expand: produces key material of the required length using a context-specific input.

The project uses:

- Input key material.
- A salt derived from both nonces.
- Protocol-specific context information.
- A requested output length.

The resulting material is associated with a particular protocol exchange.

Key derivation context should include protocol identity, protocol version, participant identities and relevant session information.

Production implementations should derive independent directional keys rather than reuse one key for both communication directions.

### Nonces

A nonce is a value intended to be used once within a defined cryptographic context.

The protocol creates two independent 32-byte nonces:

- Client nonce.
- Server nonce.

The nonces contribute freshness to the exchange and influence session-key derivation.

A nonce is not a password or a substitute for a secret key.

Secure random-number generation is essential. Predictable nonces can undermine protocols that depend on freshness.

### Message authentication codes

A message authentication code protects message integrity and authenticity.

For every authenticated message, the protocol associates:

- A message direction.
- A sequence number.
- A payload.
- An authentication tag.

The receiver verifies the tag before accepting the message.

Changing the payload, sequence number or direction invalidates the expected authentication result.

## 3. Mutual-authentication protocol

### Participants

The protocol uses two participants:

| Participant | Responsibility |
|---|---|
| Client | Initiates the authentication exchange |
| Server | Issues a challenge and verifies client authentication |

Both participants have separately registered credentials.

The shared protocol secret is used for authentication proofs according to the educational implementation's credential model.

### Protocol message sequence

The protocol uses the following exchange:

    CLIENT                         SERVER
       |                              |
       |------ ClientHello ---------->|
       |                              |
       |<----- ServerChallenge -------|
       |                              |
       |------ ClientProof ---------->|
       |                              |
       |<----- ServerFinished --------|
       |                              |
       |                              |
       |====== Authenticated Session =|

The messages have distinct purposes.

**ClientHello**

Contains the client identity and a fresh client nonce.

**ServerChallenge**

Contains a server nonce in the established session context and a server authentication proof.

The server proof authenticates the protocol transcript using the server credential.

**ClientProof**

Authenticates the transcript and server challenge using the client credential.

**ServerFinished**

Confirms that the server has verified the client's authentication proof.

Both parties use the authenticated exchange and agreed key material to establish the session.

### Transcript binding

The transcript records the context of the exchange.

Its components include:

- Protocol identifier.
- Client identity.
- Server identity.
- Session identifier.
- Client nonce.
- Server nonce.

Length-prefixed encoding is used in the source implementations to prevent ambiguous concatenation.

For example, two fields such as `AB` and `C` must not be treated as equivalent to `A` and `BC`.

Authentication proofs are associated with the transcript rather than isolated messages.

This prevents an authentication proof from being freely reused in another session or under another protocol context.

### Protocol state machine

The implementations use explicit protocol states.

    CREATED
       |
       v
    CHALLENGED
       |
       v
    AUTHENTICATED
       |
       v
    ESTABLISHED
       |
       v
      CLOSED

Authentication or validation failures transition the session into a failed state.

| State | Meaning |
|---|---|
| CREATED | Session initialized |
| CHALLENGED | Server challenge issued |
| AUTHENTICATED | Client proof accepted |
| ESTABLISHED | Session key established and confirmation generated |
| FAILED | Authentication or protocol operation failed |
| CLOSED | Session terminated |

An invalid transition must be rejected.

For example, a session cannot establish an authenticated channel while it remains in the `CREATED` state.

## 4. Replay protection and message sequencing

A replay attack occurs when an attacker captures a previously valid message and attempts to reuse it.

Authentication alone does not necessarily prevent replay.

The project addresses replay through two mechanisms.

### Nonce registration

Each newly generated nonce is registered.

The replay protection mechanism rejects duplicate values.

The Python implementation uses a bounded dictionary with expiration.

JavaScript uses a `Map` with timestamp-based expiration.

C++ uses a set of previously observed nonce values.

Java uses a dedicated replay service.

PostgreSQL enforces nonce uniqueness through database constraints.

A production replay cache must support multiple application instances and atomic operations. A process-local cache cannot provide global replay protection across distributed servers.

### Sequence numbers

After session establishment, authenticated messages contain monotonically increasing sequence numbers.

The receiver maintains the next expected sequence.

A message is accepted only when:

- The sequence number is correct.
- The payload is valid.
- The authentication tag is valid.
- The session remains established.

Duplicate or out-of-order messages are rejected by the simplified ordered-channel implementations.

A production protocol may require a sliding replay window to support controlled message reordering.

Sequence numbers must also be protected against integer overflow and reset attacks.

## 5. Python implementation

The Python program focuses on protocol simulation and explicit state management.

### Main components

| Component | Responsibility |
|---|---|
| `Identity` | Represents an authenticated participant |
| `IdentityRegistry` | Registers and retrieves identities |
| `ReplayCache` | Detects previously used nonces |
| `ProtocolSession` | Maintains session state |
| `MutualAuthenticationProtocol` | Executes authentication |
| `SecureChannel` | Authenticates application messages |

### Python-specific mechanisms

Dataclasses represent structured identity and session records.

Enums prevent unrestricted string-based state management.

Dictionaries support identity and session lookup.

Sets and bounded collections are useful for replay tracking.

The standard-library `secrets` module supplies cryptographically secure random values.

The `hmac` module supplies HMAC-SHA256 and constant-time comparison.

The `hashlib` module supplies SHA-256.

The implementation also includes assertions for successful authentication, key derivation, message delivery and replay detection.

### Failure handling

The program distinguishes:

- Invalid identities.
- Duplicate registrations.
- Invalid protocol states.
- Authentication failures.
- Replay attempts.
- Invalid message sizes.
- Missing session keys.

The implementation avoids treating an unsuccessful authentication operation as an established session.

## 6. JavaScript implementation

The JavaScript implementation models the protocol as an event-driven service.

### Main components

| Component | Responsibility |
|---|---|
| `IdentityStore` | Maintains participant credentials |
| `ReplayGuard` | Maintains nonce history |
| `ProtocolSession` | Tracks protocol state |
| `ProtocolEngine` | Executes protocol operations |
| `AuthenticatedChannel` | Processes authenticated messages |

### Event-driven execution

`EventEmitter` communicates session lifecycle changes.

Events include:

- Session creation.
- Protocol state transitions.
- Session termination.

The protocol methods use asynchronous interfaces through Promises.

Node.js provides the cryptographic operations through its built-in `crypto` module.

The implementation uses:

- `randomBytes()` for nonce generation.
- `createHmac()` for HMAC-SHA256.
- `hkdfSync()` for key derivation.
- `timingSafeEqual()` for authentication-tag comparison.

Private class fields restrict direct access to identity and replay data.

Maps provide efficient session and identity lookup.

### Asynchronous behavior

The asynchronous service interface separates protocol execution from the caller.

This supports integration with asynchronous server applications.

The implementation does not assume that an asynchronous function automatically provides network security. Transport security and request authorization remain separate requirements.

## 7. C++17 implementation

The C++ program emphasizes cryptographic computation, typed domain structures and validation.

### Main components

| Component | Responsibility |
|---|---|
| `SHA256` | Computes SHA-256 digests |
| `hmacSha256` | Calculates HMAC |
| `hkdf` | Derives cryptographic key material |
| `IdentityRegistry` | Maintains participant identities |
| `ReplayProtection` | Rejects duplicate nonces |
| `ProtocolEngine` | Executes the authentication exchange |
| `SecureChannel` | Validates authenticated messages |

### SHA-256 implementation

The SHA-256 implementation contains:

- Initial hash values.
- Round constants.
- Message padding.
- Message schedule expansion.
- Compression operations.
- Final digest serialization.

The implementation processes 512-bit blocks and generates a 256-bit output.

Its computational complexity is linear in the input length.

The implementation is intended for cryptographic learning and verification of basic protocol mechanics. It should not replace an established cryptographic library in production software.

### HMAC implementation

The HMAC function normalizes the key, constructs inner and outer padded inputs, calculates the intermediate digest and produces the final authentication tag.

### C++ engineering decisions

The implementation uses:

- `std::array` for fixed-size cryptographic digests.
- `std::vector` for variable-length byte sequences.
- `std::map` for identity and session registries.
- `std::set` for replay tracking.
- `std::pair` for sequence and authentication-tag results.
- Exceptions for protocol failure reporting.

The code uses explicit state validation and constant-time digest comparison.

The replay set is intentionally simple. A production implementation needs expiration, persistence and distributed coordination.

## 8. Java 17 implementation

The Java program provides an enterprise-oriented separation of cryptographic operations, identity management and session services.

### Domain types

The implementation uses records for:

- Identity.
- Packet.

Enums represent the protocol state.

Custom exception types distinguish authentication, replay, validation and state failures.

### Enterprise services

| Service | Responsibility |
|---|---|
| `IdentityService` | Identity registration and retrieval |
| `ReplayService` | Nonce generation and duplicate detection |
| `ProtocolService` | Session creation and authentication |
| `ChannelService` | Authenticated message processing |
| `Crypto` | HMAC, HKDF and encoding |

The services separate protocol rules from cryptographic operations.

This makes it easier to test authentication, identity management and message-processing behavior independently.

### Java cryptographic APIs

The implementation uses Java's standard security APIs.

`SecureRandom` generates nonces.

`Mac` provides HMAC-SHA256.

`SecretKeySpec` supplies cryptographic key material.

`MessageDigest.isEqual()` compares authentication tags.

The HKDF implementation uses HMAC as its underlying primitive.

### Enterprise considerations

A production enterprise system should separate:

- Identity lifecycle management.
- Credential storage.
- Key generation.
- Key rotation.
- Session authorization.
- Audit logging.
- Cryptographic policy enforcement.
- Revocation.
- Operational monitoring.

The example keeps these responsibilities in separate classes but uses an in-memory identity registry.

## 9. PostgreSQL implementation

The SQL script models persistent protocol state and relational integrity.

It requires the PostgreSQL `pgcrypto` extension.

### Database architecture

    crypto_lab
        |
        +-- identities
        |
        +-- protocol_environments
        |
        +-- protocol_sessions
        |       |
        |       +-- nonce_registry
        |       |
        |       +-- authentication_events
        |       |
        |       +-- authenticated_messages
        |
        +-- protocol_audit
        |
        +-- reporting views

### Relational entities

**identities**

Stores participant identifiers, roles, credential verifiers and identity status.

**protocol_environments**

Stores protocol version and permitted cryptographic algorithms.

**protocol_sessions**

Stores participant relationships, nonces, transcript fingerprints, state and session-key fingerprints.

**nonce_registry**

Stores nonce registrations and expiration timestamps.

**authentication_events**

Records authentication decisions and associated proof fingerprints.

**authenticated_messages**

Stores message sequence numbers, payloads, authentication tags and processing status.

**protocol_audit**

Stores protocol lifecycle events and structured JSONB details.

### Database integrity

The schema uses:

- Primary keys for entity identity.
- Foreign keys for participant relationships.
- Unique constraints for nonce and sequence uniqueness.
- Check constraints for field sizes.
- Enumerated types for lifecycle states.
- Triggers for message validation.
- Functions for controlled database operations.
- Procedures for state transitions.

The session-state procedure uses conditional updates.

This prevents two concurrent operations from successfully applying the same expected state transition.

### Transaction processing

The sample workflow creates a session, generates a transcript hash, records authentication events, establishes session metadata, processes a message and closes the session.

The transaction ensures that the demonstration workflow is committed as one database unit.

A failure causes the transaction to roll back.

### Reporting

The database exposes views for:

- Session status.
- Authentication failures.
- Message processing.

Additional queries inspect nonce expiration, suspicious authentication activity and session audit history.

### Database security limitations

PostgreSQL stores session metadata and demonstration credential verifiers.

The sample does not implement a complete secure key-management system.

The database does not independently establish that a submitted HMAC was correctly calculated. Cryptographic verification must be performed by a trusted protocol service.

The message acceptance function demonstrates a trusted verification boundary. Comparing a stored authentication tag with a supplied value is not itself cryptographic verification.

Production database deployments should restrict direct table modification and function execution through carefully defined roles and privileges.

## 10. Security properties and limitations

### Implemented properties

| Property | Implementation |
|---|---|
| Cryptographic hashing | SHA-256 |
| Message authentication | HMAC-SHA256 |
| Key derivation | HKDF-SHA256 |
| Nonce generation | Secure random generators |
| Transcript binding | Length-prefixed protocol fields |
| Authentication | Mutual challenge-response |
| Replay prevention | Nonce registry |
| Message sequencing | Monotonic sequence numbers |
| State validation | Explicit state machine |
| Authentication-tag comparison | Constant-time comparison |

### Properties not implemented

The project does not implement:

- Public-key authentication.
- Digital signatures.
- Elliptic-curve cryptography.
- Diffie-Hellman key exchange.
- Forward secrecy.
- Authenticated encryption.
- Certificate validation.
- Full TLS integration.
- Distributed key management.
- Formal verification.
- Hardware security module integration.

These are distinct cryptographic mechanisms and security requirements.

### Important protocol design limitation

The simplified protocol derives its session key from the client's long-term shared secret and the session nonces.

This is not an ephemeral key agreement protocol.

Compromise of the long-term client credential may expose previously recorded session derivation material.

A production design should use an independently analyzed authenticated key-exchange protocol, such as an appropriate TLS 1.3 configuration, rather than treating this educational protocol as a replacement.

## 11. Cryptographic failure scenarios

| Scenario | Expected behavior |
|---|---|
| Unknown client | Reject identity |
| Unknown server | Reject identity |
| Duplicate identity | Reject registration |
| Reused nonce | Reject session creation |
| Invalid server proof | Fail authentication |
| Invalid client proof | Fail authentication |
| Modified transcript | Reject authentication proof |
| Invalid state transition | Reject operation |
| Missing session key | Reject channel creation |
| Modified payload | Reject authentication tag |
| Repeated sequence number | Reject message |
| Out-of-order sequence | Reject message |
| Oversized payload | Reject validation |
| Closed session | Reject subsequent session operations |

These cases demonstrate that protocol security depends on consistent validation at every stage.

## 12. Complexity and performance

Let:

- `n` represent message size.
- `s` represent the number of active sessions.
- `r` represent the number of registered replay values.
- `k` represent the number of identities.

| Operation | Expected complexity |
|---|---|
| SHA-256 | O(n) |
| HMAC-SHA256 | O(n) |
| HKDF-SHA256 | O(n) for fixed output length |
| Identity lookup using hash map | Expected O(1) |
| Identity lookup using ordered map | O(log k) |
| Set-based replay lookup | O(log r) in C++ |
| Hash-based replay lookup | Expected O(1) |
| Session lookup using hash map | Expected O(1) |
| Ordered database session retrieval | Index-dependent |

Performance considerations include:

- Avoiding unnecessary cryptographic operations.
- Limiting message size.
- Bounding in-memory replay caches.
- Expiring old replay entries.
- Indexing session and audit queries.
- Preventing unbounded audit growth.
- Using prepared database operations.
- Controlling concurrent session transitions.

## 13. Execution requirements

| File | Runtime or platform | Dependencies |
|---|---|---|
| Python | Python 3.10+ | Standard library |
| JavaScript | Node.js 18+ | Built-in modules |
| C++17 | C++17 compiler | Standard library |
| Java | Java 17 | Standard library |
| PostgreSQL | PostgreSQL 15+ | `pgcrypto` extension |

### Python

Run the script directly using Python.

The program performs mutual authentication, establishes a session, processes an authenticated message and checks replay rejection.

### JavaScript

Run the file using Node.js.

The asynchronous entry point executes the protocol and reports lifecycle events.

### C++17

Compile with a C++17-compatible compiler.

The program performs a SHA-256 known-answer test before executing the authentication exchange.

### Java 17

Compile and run the standalone class.

The program performs identity registration, mutual authentication, session establishment and message validation.

### PostgreSQL

Execute the complete SQL script using a PostgreSQL client connected to a database where the executing role has the required schema and extension permissions.

The script creates the schema, database objects, sample identities, demonstration sessions, failed authentication records and reporting queries.

## 14. Practical applications

The protocol concepts in this project are relevant to:

- Repository-server authentication.
- Build-agent authentication.
- Service-to-service authentication.
- API request authentication.
- Secure software deployment workflows.
- Distributed system session management.
- Authentication gateways.
- Cryptographic protocol testing.
- Security audit systems.
- Replay-resistant message processing.

For repository infrastructure, an authenticated client should still undergo independent authorization checks before receiving permission to create branches, submit changes, approve reviews or merge code.

Authentication establishes identity. Authorization determines permitted actions.

These controls must remain separate.

## 15. Technical terminology

| Term | Definition |
|---|---|
| Cryptographic protocol | A defined sequence of security-related operations and messages |
| Principal | An entity participating in a security protocol |
| Credential | Information used to establish or verify identity |
| Challenge-response | Authentication mechanism using a challenge and corresponding proof |
| Nonce | A value used to provide freshness |
| Transcript | Structured representation of a protocol exchange |
| Hash | Fixed-length digest calculated from input data |
| HMAC | Keyed message authentication construction |
| MAC | Message authentication code |
| HKDF | HMAC-based key derivation function |
| Session key | Cryptographic key material associated with a communication session |
| Replay attack | Reuse of previously valid protocol information |
| Sequence number | Ordered message identifier |
| Key separation | Use of distinct cryptographic keys for distinct purposes |
| Forward secrecy | Protection of past session confidentiality after long-term credential compromise |
| Authentication | Verification of participant identity |
| Authorization | Determination of permitted operations |
| Transcript binding | Association of authentication proofs with a specific protocol exchange |
| Cryptographic agility | Ability to manage approved cryptographic algorithm changes |

## 16. Implementation boundaries

The five implementations share the educational protocol structure, but they do not provide interoperable production implementations.

Differences include:

- Language-specific serialization choices.
- Different session registries.
- Different replay-cache lifetimes.
- Different persistence models.
- Different key-management boundaries.
- Different levels of cryptographic primitive implementation.

The C++ implementation includes SHA-256 and HMAC directly for educational examination.

The other implementations use established runtime cryptographic APIs where available.

The PostgreSQL implementation stores protocol state and audit information rather than replacing the application-level cryptographic protocol engine.

A production implementation should use established, independently reviewed protocols and cryptographic libraries, with secure credential provisioning, authenticated encryption, ephemeral key agreement, certificate validation, authorization and operational key management.
