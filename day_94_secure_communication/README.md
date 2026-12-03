# Secure Communication

## Technical Scope

Secure communication protects information exchanged between users, applications, devices, and distributed services.

Its security objectives include:

- Confidentiality: preventing unauthorized parties from reading transmitted information.
- Integrity: detecting unauthorized modifications.
- Authentication: establishing the identity of communicating endpoints.
- Authorization: restricting communication to permitted entities.
- Replay protection: preventing previously transmitted messages from being accepted again.
- Forward secrecy: protecting earlier session communications when long-term credentials are subsequently compromised.
- Availability: maintaining communication services against operational failures and attacks.

The implementations use different engineering perspectives to model these objectives.

## Security Architecture

A secure communication system separates cryptographic operations, endpoint identity, session management, message processing, and operational governance.

The principal architecture is:

    Identity Registration
           |
           v
    Endpoint Authentication
           |
           v
    Secure Key Establishment
           |
           v
    Session Key Derivation
           |
           v
    Authenticated Encryption
           |
           v
    Message Transmission
           |
           v
    Authentication Verification
           |
           v
    Replay Protection
           |
           v
    Message Acceptance
           |
           v
    Audit and Session Management

Each stage addresses a different security requirement.

## Cryptographic Foundations

### Symmetric Cryptography

Symmetric cryptography uses the same secret key for encryption and decryption.

It is computationally efficient and appropriate for protecting communication after a secure session key has been established.

AES-256 is a widely used symmetric encryption algorithm with a 256-bit key.

The JavaScript and Java implementations use AES-256-GCM.

### Authenticated Encryption

Authenticated encryption with associated data, or AEAD, combines confidentiality and integrity.

AES-GCM provides:

- Encryption of message contents.
- Authentication of ciphertext.
- Detection of unauthorized modifications.
- Authentication of associated metadata.

The 12-byte nonce and authentication tag are important cryptographic parameters.

A nonce must never be reused with the same AES-GCM key. Reuse can seriously compromise security.

Associated data authenticates information without encrypting it. Session identifiers, endpoint identifiers, sequence numbers, timestamps, and key versions can be included in associated data.

### Hash Functions

SHA-256 generates a 256-bit digest.

It is used in message authentication, key derivation, and integrity-related operations.

A cryptographic hash does not encrypt information and does not independently authenticate a sender.

### HMAC

Hash-based Message Authentication Code combines a secret key with a cryptographic hash function.

HMAC-SHA256 provides:

- Message integrity.
- Authentication of a message using a shared secret.
- Protection against unauthorized message modification.

The Python and C++ implementations use HMAC-SHA256.

An HMAC is not an encryption mechanism. A correctly authenticated message can still expose its plaintext if transmitted without encryption.

### HKDF

HMAC-based Extract-and-Expand Key Derivation Function derives cryptographic keys from existing secret material.

HKDF separates key establishment from application-specific key generation.

The Java implementation uses HKDF-SHA256 to derive a 256-bit encryption key from an established shared secret.

Different session identifiers and key versions provide separate derivation contexts.

## Key Establishment and Session Management

### Pre-Shared Keys

A pre-shared key is a secret distributed to authorized communication participants before communication begins.

The Python implementation uses a master secret to derive session-specific authentication keys.

The approach is useful for demonstrating message authentication and session isolation.

Its principal limitation is that both participants depend on secure initial secret distribution.

### Ephemeral Key Agreement

X25519 is an elliptic-curve Diffie-Hellman key agreement mechanism.

It allows two endpoints to independently calculate a shared secret using their private key and the other endpoint's public key.

The Java implementation demonstrates this exchange.

    Client Private Key + Server Public Key
                       |
                       v
                Shared Secret A

    Server Private Key + Client Public Key
                       |
                       v
                Shared Secret B

    Shared Secret A = Shared Secret B

The shared secret is then used as input to HKDF.

A production implementation must authenticate the public keys or the key exchange transcript. Unauthenticated Diffie-Hellman alone does not prevent man-in-the-middle attacks.

### Session Keys

A session key is a temporary cryptographic key associated with a communication session.

Session isolation reduces the impact of compromising one session.

The implementations maintain:

| Attribute | Purpose |
|---|---|
| Session identifier | Identifies a communication relationship |
| Sender | Identifies the transmitting endpoint |
| Recipient | Identifies the intended endpoint |
| Key version | Identifies the active cryptographic key generation |
| Sequence number | Supports replay detection |
| Creation timestamp | Establishes session age |
| Session state | Controls whether communication is permitted |

### Key Rotation

Key rotation replaces an existing cryptographic key with a new key.

The process limits the period during which an individual key remains active.

The implementations demonstrate version-based key rotation.

A production system must coordinate rotation between both endpoints. It must also manage outstanding messages, previous-key retirement, and recovery from interrupted rotation.

## Message Authentication and Replay Protection

### Message Envelope

A message envelope separates message content from its transmission metadata.

A typical envelope contains:

| Field | Purpose |
|---|---|
| Session ID | Identifies the session |
| Sender | Identifies the origin |
| Recipient | Identifies the destination |
| Sequence number | Establishes message ordering |
| Timestamp | Supports expiration checks |
| Key version | Identifies the encryption key |
| Nonce | Provides unique AEAD encryption input |
| Ciphertext | Contains encrypted application data |
| Authentication tag | Verifies message authenticity and integrity |

The Java and JavaScript implementations authenticate routing metadata through associated data.

The Python and C++ implementations authenticate canonicalized message metadata and plaintext using HMAC.

### Sequence Numbers

A sequence number identifies a message's position within a communication session.

For a strictly ordered channel, the receiver expects:

    Expected Sequence = Last Accepted Sequence + 1

A repeated or unexpected sequence is rejected.

This approach provides straightforward replay protection but does not support arbitrary message reordering.

For distributed messaging systems that permit concurrent delivery or out-of-order packets, a sliding replay window or carefully designed idempotency mechanism is more appropriate.

### Timestamps and Expiration

Timestamps restrict the acceptable age of a message.

A receiver compares the message timestamp against its current clock.

The implementations use a five-minute message acceptance window.

Timestamp validation requires synchronized system clocks and careful handling of clock drift.

Timestamps alone do not prevent replay attacks. Sequence tracking or another durable replay-control mechanism remains necessary.

### Authentication Failure

Authentication failure occurs when the supplied authentication information cannot be verified.

Possible causes include:

- Modified ciphertext.
- Incorrect encryption key.
- Modified message metadata.
- Invalid authentication tag.
- Unexpected key version.
- Unauthorized endpoint.

An unauthenticated message must not reach application-level processing.

## Python Implementation

The Python implementation provides a repository-independent communication protocol simulator using standard-library features.

### Main Components

| Component | Responsibility |
|---|---|
| `SecureChannel` | Controls communication sessions |
| `Session` | Maintains session state and sequence counters |
| `Message` | Represents an authenticated message |
| `SessionState` | Defines lifecycle states |
| `AuthenticationError` | Reports integrity or authentication failures |
| `ReplayError` | Reports replay attempts |
| `ExpiredMessageError` | Reports expiration |
| `ValidationError` | Reports invalid protocol inputs |

### Message Processing

The `send()` operation:

1. Retrieves an active session.
2. Validates the payload.
3. Assigns a sequence number.
4. Creates canonical message metadata.
5. Calculates HMAC-SHA256.
6. Produces an immutable message object.

The `receive()` operation:

1. Validates session availability.
2. Checks endpoint identities.
3. Verifies the key version.
4. Checks message sequence.
5. Validates timestamp and payload size.
6. Recalculates the HMAC.
7. Compares authentication codes.
8. Updates replay state after successful verification.

The use of `hmac.compare_digest()` avoids ordinary early-exit string comparison for authentication codes.

### Key Rotation and Revocation

Key rotation increments the session key version and resets the demonstration sequence state.

Session revocation prevents subsequent communication.

The implementation also records significant security events.

### Limitations

The Python implementation authenticates messages but does not encrypt them.

Its master key is supplied directly to the program. Production deployments should use a managed key service, TLS 1.3, and authenticated encryption.

Its session state is maintained in memory. Restarting the program loses session and replay information.

## JavaScript Implementation

The JavaScript implementation provides an asynchronous, event-driven communication service using Node.js cryptographic capabilities.

### Cryptographic Components

| Mechanism | Implementation |
|---|---|
| Random generation | `crypto.randomBytes()` |
| Session identifiers | `crypto.randomUUID()` |
| Key derivation | HKDF-SHA256 |
| Encryption | AES-256-GCM |
| Integrity | GCM authentication tag |
| Associated data | Canonicalized routing metadata |
| Binary encoding | Base64 |

### Event-Driven Architecture

The service extends `EventEmitter`.

It exposes events for:

- Message transmission.
- Message reception.
- Key rotation.
- Session revocation.
- Security events.

This design separates communication operations from monitoring and auditing.

An application can subscribe to events without embedding monitoring logic in every communication operation.

### Replay Protection

The implementation maintains a `Set` of received sequence numbers.

A message cannot be accepted twice within the same active key generation.

A bounded replay cache prevents unbounded memory growth.

The implementation resets replay state during key rotation.

### Failure Handling

AES-GCM authentication failures are caught before plaintext is returned.

Malformed binary encodings, unexpected endpoints, expired messages, and invalid session states are rejected.

The demonstration is intended for sequential message processing. Production systems must coordinate concurrent receivers through atomic replay-state updates and persistent storage.

## C++17 Implementation

The C++17 implementation emphasizes cryptographic primitives, explicit domain modeling, and deterministic protocol processing.

### SHA-256

The program implements SHA-256 directly using:

- The 64 round constants.
- Eight initial hash words.
- Message padding.
- Message schedule expansion.
- Bitwise rotation operations.
- Compression rounds.
- Final digest serialization.

The implementation uses fixed-size arrays for the principal hash state and vectors for padded message storage.

### HMAC-SHA256

HMAC uses two distinct padding values:

| Padding | Purpose |
|---|---|
| Inner padding | Processes the secret key with the message |
| Outer padding | Processes the secret key with the intermediate digest |

The implementation normalizes the key to the SHA-256 block size.

The final comparison uses an accumulated difference rather than returning at the first mismatching byte.

This is an educational implementation, not a substitute for a professionally maintained cryptographic library.

### Domain Modeling

The principal domain types are:

- `Message`
- `Session`
- `SessionState`
- `CommunicationEngine`

The engine maintains sessions in a `map`, allowing efficient identifier-based retrieval.

The message sequence and session state are explicitly managed.

### Engineering Trade-offs

The C++ program demonstrates the underlying HMAC mechanism without external dependencies.

Its principal limitations are:

- No authenticated encryption.
- No public-key exchange.
- No persistent session state.
- No production-grade entropy abstraction.
- No network transport.
- No secure distributed replay coordination.

The program is therefore a protocol simulation rather than a complete secure messaging product.

## Java 17 Implementation

The Java implementation models an enterprise communication service with explicit cryptographic and domain boundaries.

### Domain Types

The implementation uses records for:

- `Identity`
- `MessageEnvelope`

Enums represent identity roles and session lifecycle states.

The session class maintains mutable protocol state under synchronization.

The `KeyDerivation` interface separates key derivation from the communication service.

### X25519 Key Agreement

The implementation generates ephemeral X25519 key pairs for both communication participants.

Each endpoint calculates the same shared secret independently.

This shared secret becomes the input to HKDF-SHA256.

The implementation checks the resulting secrets using `MessageDigest.isEqual()`.

### AES-GCM Processing

The Java cryptographic provider supplies AES-GCM encryption and decryption.

The message envelope includes:

- A session identifier.
- Sender and recipient identifiers.
- A sequence number.
- A timestamp.
- A key version.
- A nonce.
- Ciphertext with an appended authentication tag.

The metadata is supplied as associated data.

The receiver verifies the GCM authentication tag before releasing plaintext.

### Enterprise Controls

The service includes:

- Endpoint identity validation.
- Role restrictions.
- Session expiration.
- Sequence enforcement.
- Key version checks.
- Key rotation.
- Session revocation.
- Synchronized state transitions.
- Immutable message envelopes.

The concurrent session map supports independent session lookup.

Synchronization on each session prevents simultaneous operations from independently modifying its sequence state.

### Important Limitation

The example demonstrates cryptographic key agreement but does not implement a complete authenticated handshake.

Production deployments need certificate or public-key authentication, transcript verification, secure nonce lifecycle management, and an established transport protocol such as TLS 1.3.

## PostgreSQL Implementation

The PostgreSQL implementation models the persistent information required to operate a secure communication service.

It separates identity information, cryptographic session metadata, encrypted message storage, and security auditing.

### Relational Architecture

    identities
        |
        +---- devices
        |
        +---- communication_sessions
                    |
                    +---- session_key_versions
                    |
                    +---- secure_messages
                    |
                    +---- security_audit

### Database Entities

| Table | Purpose |
|---|---|
| `identities` | Stores communication participants |
| `devices` | Stores registered endpoint metadata |
| `communication_sessions` | Maintains session lifecycle and endpoint relationships |
| `session_key_versions` | Records cryptographic key version metadata |
| `secure_messages` | Stores ciphertext and message metadata |
| `security_audit` | Stores security-related events |

### Referential Integrity

Foreign keys maintain valid relationships between identities, devices, sessions, and messages.

Unique constraints prevent duplicate device fingerprints and repeated sequence numbers within a session.

Check constraints validate:

- Nonempty identities.
- Valid cryptographic algorithms.
- Positive key versions.
- Valid session expiration.
- Nonce length.
- Authentication tag length.
- Ciphertext size.

### Triggers

Three principal trigger mechanisms enforce database-level integrity.

**Session endpoint validation**

Prevents session creation when either participant is inactive.

**Session transition validation**

Prevents invalid transitions from terminal session states.

**Message validation**

Checks session availability, endpoint consistency, identity status, expiration, and key version before message insertion.

A separate trigger automatically records message-reception events.

### Stored Procedures

`activate_session` registers key metadata and changes a pending session to active.

`rotate_session_key` retires the current key version, registers the replacement version, and updates the session.

These operations use database transactions to maintain consistency.

### Message Processing

`process_message` locks the message and session records.

It evaluates sequence order and changes the message status.

The function distinguishes successful protocol acceptance from rejected sequence numbers.

Actual ciphertext authentication must be performed by the trusted cryptographic service before the database marks a message authenticated.

The SQL function does not independently verify AES-GCM authentication tags.

### Indexing Strategy

The indexes support common operational queries:

- Sessions by sender and status.
- Sessions by recipient and status.
- Active sessions approaching expiration.
- Messages by session and sequence.
- Messages by reception time.
- Messages by processing status.
- Audit events by severity and timestamp.

The partial index on active sessions reduces the amount of indexed data for expiration-related queries.

### Reporting

`active_session_report` aggregates active communication sessions and their message activity.

`security_event_summary` groups security events by event type and severity.

Additional queries demonstrate endpoint validation, message aggregation, and communication eligibility.

### Database Security Considerations

The database stores encrypted message content and cryptographic metadata rather than plaintext private keys.

A production environment should use:

- Separate application and administration database roles.
- Restricted stored-procedure execution privileges.
- Encrypted database connections.
- Encrypted backups.
- Protected key-management services.
- Audit retention controls.
- Transactional replay-state management.

Database constraints cannot replace cryptographic authentication.

## Distinctions Between Security Mechanisms

| Mechanism | Security function | What it does not provide |
|---|---|---|
| Encryption | Confidentiality | Sender identity by itself |
| Hashing | Message digest | Authentication |
| HMAC | Integrity and shared-secret authentication | Confidentiality |
| Digital signature | Public-key authentication and integrity | Confidentiality |
| Key exchange | Establishes shared secret material | Identity authentication by itself |
| HKDF | Derives cryptographic keys | Independent entropy generation |
| AES-GCM | Confidentiality and authenticated integrity | Protection against application-level replay |
| Sequence numbers | Message ordering and replay detection | Encryption |
| TLS 1.3 | Secure transport protocol | Protection after data leaves the protected transport boundary |
| Access control | Restricts permitted operations | Cryptographic confidentiality |

These mechanisms operate together but are not interchangeable.

## Threat Model

The implementations address several common communication threats.

| Threat | Relevant control |
|---|---|
| Message modification | HMAC or AEAD authentication |
| Message disclosure | AES-GCM encryption |
| Replay attack | Sequence tracking |
| Unauthorized endpoint | Identity and recipient validation |
| Expired session | Session lifetime enforcement |
| Key compromise | Key rotation and revocation |
| Invalid message format | Input validation |
| Incorrect key version | Version verification |
| Unauthorized database access | Database privileges and role separation |
| Authentication failure | Rejection and audit logging |

### Man-in-the-Middle Attacks

An attacker may intercept and modify communication between two endpoints.

Encryption alone does not prevent this attack.

The endpoints must authenticate the key exchange or use a properly authenticated TLS connection.

### Replay Attacks

An attacker may capture a previously valid message and retransmit it.

Sequence numbers and persistent replay state help prevent repeated acceptance.

### Key Compromise

If an active session key is compromised, the attacker may be able to authenticate messages or decrypt recorded traffic depending on the protocol.

Key rotation limits the active period of a compromised key.

Forward secrecy requires an appropriately designed ephemeral key exchange and independent session-key derivation.

### Denial of Service

An attacker may generate excessive connection attempts, malformed messages, or expensive cryptographic operations.

Practical controls include:

- Connection limits.
- Rate limiting.
- Payload-size limits.
- Authentication throttling.
- Bounded replay caches.
- Resource quotas.
- Monitoring and alerting.

## Secure Communication Lifecycle

A typical secure communication lifecycle follows these stages:

| Stage | Operation | Security objective |
|---|---|---|
| Registration | Establish endpoint identity | Identity assurance |
| Authentication | Verify communicating participants | Endpoint trust |
| Key establishment | Agree on shared secret material | Session security |
| Key derivation | Generate session-specific keys | Key separation |
| Session activation | Permit communication | Access control |
| Encryption | Protect message contents | Confidentiality |
| Authentication | Verify message authenticity | Integrity |
| Replay validation | Check message sequence | Freshness |
| Processing | Deliver accepted messages | Application correctness |
| Rotation | Replace session keys | Key lifecycle security |
| Revocation | Terminate access | Incident containment |
| Auditing | Record relevant events | Accountability |

## Implementation Comparison

| Dimension | Python | JavaScript | C++17 | Java 17 | PostgreSQL |
|---|---|---|---|---|---|
| Primary perspective | Protocol simulation | Event-driven encrypted messaging | Cryptographic primitives | Enterprise communication service | Persistent governance |
| Encryption | No | AES-256-GCM | No | AES-256-GCM | Ciphertext storage |
| HMAC | Yes | Not required for message AEAD | Yes | Available through JCA | pgcrypto available |
| Key derivation | HMAC-based derivation | HKDF-SHA256 | HMAC-based derivation | HKDF-SHA256 | Key metadata |
| Key exchange | Pre-shared master key | Pre-shared master key | Pre-shared master key | X25519 | Not implemented |
| Replay control | Sequence counter | Received-sequence set | Sequence counter | Sequence counter | Unique constraints and processing |
| Persistence | In-memory | In-memory | In-memory | In-memory | Relational database |
| Auditing | Application list | Event emitter | Console output | Service operations | Audit table |

## Performance Considerations

Cryptographic processing introduces computational costs that depend on message size, algorithm selection, hardware acceleration, and session concurrency.

### Cryptographic Complexity

For a message of length \(n\):

- SHA-256 processing is approximately linear in message size.
- HMAC-SHA256 is approximately linear in message size.
- AES-GCM encryption is approximately linear in message size.
- Session lookup in a hash map is expected constant time.
- Session lookup in an ordered map is logarithmic in the number of sessions.

### Database Performance

The relational implementation uses indexes to avoid unnecessary full-table scans for common session and message queries.

Row-level locks serialize sensitive session operations.

This improves consistency but can reduce throughput when many messages target the same session.

High-throughput systems can partition communication workloads by session identifier and use atomic replay-state updates.

### Memory Management

Replay caches require bounded storage.

Audit records require retention and archival policies.

Session secrets should be removed from active memory when sessions are revoked or expired, subject to the limitations of managed runtime memory and garbage collection.

## Production Security Boundaries

The implementations are educational protocol and infrastructure models. They are not interchangeable with a complete production messaging protocol.

A production deployment should incorporate:

1. TLS 1.3 for transport security.
2. Authenticated endpoint identity.
3. Standardized authenticated key exchange.
4. Secure certificate validation.
5. AES-GCM or another vetted AEAD construction.
6. Unique nonce generation and tracking.
7. Protected private-key storage.
8. Secure secret distribution.
9. Persistent replay protection.
10. Coordinated key rotation.
11. Session revocation.
12. Rate limiting and abuse detection.
13. Encrypted backups.
14. Centralized security monitoring.
15. Documented incident response.

The custom C++ SHA-256 and HMAC implementation is included to expose the underlying algorithmic mechanisms. Production cryptographic implementations should use maintained, independently reviewed cryptographic libraries.

The PostgreSQL database records message authentication states but does not independently establish that the application has correctly verified an authentication tag. That trust boundary must be enforced through application architecture, restricted database privileges, and transactional processing.
