# Secret Sharing: Threshold Cryptography and Distributed Secret Management

## 1. Introduction

Secret sharing is a cryptographic technique for distributing sensitive information among multiple participants without requiring any individual participant to possess the complete secret.

The central objective is to prevent a single compromised participant or storage location from exposing the protected information.

Shamir's Secret Sharing is a threshold-based secret distribution scheme based on polynomial interpolation over a finite field.

A threshold configuration is represented as `t-of-n`, where:

- `t` represents the minimum number of shares required for reconstruction.
- `n` represents the total number of distributed shares.
- Each participant receives one share.
- Any valid group containing at least `t` distinct shares can reconstruct the secret.
- A group containing fewer than `t` shares cannot determine the original secret.

The implementations use a `3-of-5` configuration to demonstrate secret distribution, independent custody, reconstruction, validation, and recovery governance.

The five source files provide different engineering perspectives:

| File | Engineering perspective |
|---|---|
| Python | Mathematical implementation, simulation, testing, and file handling |
| JavaScript | Event-driven distribution and reconstruction |
| C++17 | Finite-field engine and domain-oriented state management |
| Java 17 | Enterprise secret-management services and authorization |
| PostgreSQL | Relational secret-management workflow and recovery auditing |

## 2. Mathematical Foundations

### 2.1 Finite fields

Shamir's scheme operates over a finite field.

A finite field contains a finite number of elements with defined addition, subtraction, multiplication, and division operations.

The implementations use:

\[
p=2147483647
\]

This is a prime number.

The field is:

\[
F_p=\{0,1,2,\ldots,p-1\}
\]

All arithmetic operations are performed modulo \(p\).

For example:

\[
a+b \pmod p
\]

\[
a \times b \pmod p
\]

Division is implemented through multiplicative inverses.

For any nonzero field element \(a\):

\[
a^{-1}=a^{p-2}\pmod p
\]

This follows from Fermat's little theorem.

Zero does not have a multiplicative inverse.

### 2.2 Polynomial construction

Suppose the secret is:

\[
S=123456789
\]

For a threshold of three, construct a polynomial of degree two:

\[
f(x)=a_0+a_1x+a_2x^2\pmod p
\]

The constant coefficient is the secret:

\[
a_0=S
\]

The other coefficients are selected independently using a cryptographically secure random number generator.

Each participant receives a point:

\[
(x_i,f(x_i))
\]

The participant's coordinate identifies the share within the distribution. The corresponding polynomial value is the share data.

The polynomial is not distributed to participants.

### 2.3 Example distribution

For an illustrative polynomial:

\[
f(x)=123456789+12345x+6789x^2
\]

The five shares are calculated as follows.

| Participant | x-coordinate | y-coordinate |
|---|---:|---:|
| 1 | 1 | 123475923 |
| 2 | 2 | 123508635 |
| 3 | 3 | 123555925 |
| 4 | 4 | 123617793 |
| 5 | 5 | 123694239 |

The polynomial coefficients in this table are fixed for mathematical demonstration. The executable implementations generate random coefficients.

The secret remains the constant coefficient:

\[
f(0)=123456789
\]

### 2.4 Threshold reconstruction

Given three distinct shares, polynomial interpolation recovers the original polynomial's constant coefficient.

Lagrange interpolation at zero is:

\[
S=f(0)=
\sum_{i=1}^{t}
y_i
\prod_{\substack{j=1\\j\ne i}}^{t}
\frac{-x_j}{x_i-x_j}
\pmod p
\]

Each division is implemented as multiplication by a modular inverse.

The implementation does not need to reconstruct every polynomial coefficient. It calculates the constant coefficient directly.

This reduces unnecessary computation.

### 2.5 Security property

The fundamental security property is threshold confidentiality.

For a correctly implemented Shamir scheme with uniformly random coefficients, fewer than the required number of shares reveal no information about the secret within the mathematical model.

For example, in a `3-of-5` scheme:

| Available shares | Reconstruction |
|---|---|
| One | Impossible |
| Two | Impossible |
| Three | Possible |
| Four | Possible |
| Five | Possible |

This guarantee assumes:

- The coefficients are generated securely.
- The finite-field arithmetic is correct.
- Participants receive their intended shares.
- Share coordinates are distinct.
- The secret is represented correctly in the field.
- No additional information about the polynomial is disclosed.

## 3. Secret-Sharing Lifecycle

A complete secret-sharing workflow consists of several independent operations.

### 3.1 Secret creation

The protected information is converted into a supported field element.

For this implementation:

\[
0\leq S < p
\]

A larger binary secret must first be represented through an appropriate encoding or a cryptographic key-wrapping design. Directly splitting arbitrary-length data as a single integer is not supported by this demonstration.

### 3.2 Policy definition

The distribution policy establishes:

- Required reconstruction threshold.
- Number of participants.
- Participant eligibility.
- Share assignment rules.
- Recovery authorization requirements.
- Distribution lifecycle.

A policy must reject invalid configurations such as a threshold greater than the participant count.

### 3.3 Polynomial generation

The polynomial's constant coefficient is the secret.

The remaining coefficients must be unpredictable.

For a threshold of three:

\[
f(x)=S+a_1x+a_2x^2\pmod p
\]

The random coefficients must come from a cryptographically secure source.

Predictable random values invalidate the confidentiality assumptions.

### 3.4 Share distribution

Each participant receives an independently assigned coordinate and corresponding polynomial evaluation.

The share distribution process should establish:

- Participant identity.
- Share ownership.
- Secure delivery.
- Confidential storage.
- Distribution completion.
- Recovery policy association.

A participant must not receive another participant's share without explicit authorization.

### 3.5 Recovery request

A recovery operation begins when an authorized request is submitted.

The system validates the request against the active sharing policy.

A valid recovery request must have sufficient eligible participants and valid share submissions.

### 3.6 Reconstruction

The reconstruction service validates the supplied shares and evaluates the Lagrange interpolation expression.

The recovered value must be checked against the expected secret or an appropriate cryptographic verification mechanism.

The reconstructed secret should remain in protected memory for the shortest practical period.

### 3.7 Retirement and revocation

A distribution should have a controlled lifecycle.

When a secret is retired or a participant's access is revoked, the system must prevent further unauthorized recovery.

Revocation of an existing participant share does not automatically invalidate copies already distributed.

For a new sharing policy, a fresh distribution with new polynomial coefficients should be created.

## 4. Important Technical Distinctions

Secret sharing is not equivalent to encryption, backup, or password splitting.

| Mechanism | Primary purpose | Main property |
|---|---|---|
| Secret sharing | Distribute reconstruction authority | Threshold confidentiality |
| Encryption | Transform readable data into protected ciphertext | Confidentiality through keys |
| Replication | Maintain multiple copies | Availability |
| Backup | Preserve recoverable information | Data restoration |
| Key splitting | Divide key material | Depends on the splitting scheme |
| Multi-party computation | Perform computation across participants | Distributed computation without centralizing inputs |

### Secret sharing versus encryption

Encryption protects information using a cryptographic key.

Secret sharing distributes a secret among participants.

These mechanisms can be combined.

For example, a data encryption key can be protected using Shamir's Secret Sharing, while the encrypted application data remains in a separate storage system.

The participants then reconstruct the encryption key rather than distributing the entire application dataset.

### Secret sharing versus replication

Replication creates multiple copies of the same information.

If a replicated secret is exposed at one location, the complete secret may be compromised.

Shamir's scheme distributes mathematically related shares that do not individually reveal the secret.

### Secret sharing versus multi-party computation

Secret sharing is primarily concerned with distributing and reconstructing secret information.

Multi-party computation allows multiple parties to perform computations on distributed inputs without necessarily reconstructing those inputs at a central location.

The two techniques can be combined in advanced cryptographic systems.

## 5. Python Implementation

The Python implementation provides the mathematical foundation and an executable workflow simulation.

### Core components

| Component | Responsibility |
|---|---|
| `Share` | Immutable share representation |
| `SharingConfiguration` | Threshold and participant validation |
| `ShamirSecretSharing` | Distribution and reconstruction |
| `SecretSharingError` | Common exception type |
| `InvalidShareError` | Invalid coordinate or value |
| `DuplicateShareError` | Duplicate coordinate detection |
| `InsufficientSharesError` | Threshold failure |

### Polynomial evaluation

The implementation uses Horner's method.

Instead of calculating every polynomial power independently, it evaluates the polynomial iteratively.

For a polynomial of degree \(d\), evaluation requires \(O(d)\) field operations.

### Reconstruction

The reconstruction method:

1. Validates every share.
2. Checks for duplicate coordinates.
3. Calculates the numerator of each Lagrange basis.
4. Calculates the denominator.
5. Obtains the modular inverse.
6. Accumulates the reconstructed secret.

For \(m\) submitted shares, the interpolation procedure requires \(O(m^2)\) field operations.

### File handling

The implementation provides JSON serialization and loading.

The storage mechanism uses temporary files and atomic replacement to reduce the risk of incomplete writes.

On POSIX systems, it applies restrictive file permissions.

JSON is not encryption. The resulting share files must be protected through appropriate operating-system permissions and encrypted storage.

### Testing

The script verifies:

- Successful distribution.
- Reconstruction from every threshold-sized combination.
- Reconstruction using all shares.
- Insufficient-share rejection.
- Duplicate-coordinate rejection.
- Invalid-secret rejection.

The assertions test the central mathematical properties of the implementation.

## 6. JavaScript Implementation

The JavaScript implementation emphasizes event-driven secret distribution.

It uses `BigInt` because JavaScript's ordinary `Number` type cannot safely represent all intermediate integer values required by general finite-field arithmetic.

### Architecture

The implementation contains:

| Component | Responsibility |
|---|---|
| `Share` | Share representation and serialization |
| `SecretSharing` | Distribution and reconstruction |
| `EventEmitter` | Workflow event notifications |
| `Map` | Sharing-session state |
| `Set` | Duplicate-coordinate detection |
| `secureRandomFieldElement` | Cryptographically secure coefficient generation |

### Event-driven behavior

The implementation emits two important events:

- `sharesGenerated`
- `secretReconstructed`

These events provide information about workflow transitions without exposing the secret or polynomial coefficients.

An external application can use similar events to initiate audit logging, notifications, or administrative monitoring.

### Asynchronous execution

The application entry point uses an asynchronous function and handles execution failures through a Promise rejection handler.

The mathematical calculations themselves are synchronous.

Moving them into an asynchronous workflow does not automatically make the underlying computation faster.

### Serialization

JavaScript `BigInt` values cannot be serialized directly using ordinary JSON serialization.

The implementation converts share coordinates into decimal strings.

The reverse conversion uses `BigInt` after validating the serialized representation.

This prevents precision loss.

### Security considerations

The coefficient generator uses Node.js cryptographic random bytes and rejection sampling.

The event interface deliberately excludes secret values.

Session identifiers are validated, and duplicate session creation is rejected.

The in-memory session map is a demonstration of application state management, not durable session storage.

## 7. C++17 Implementation

The C++ implementation emphasizes explicit mathematical components, domain modeling, and controlled state transitions.

### Architecture

| Component | Responsibility |
|---|---|
| `FiniteField` | Modular arithmetic |
| `RandomSource` | Coefficient generation |
| `Polynomial` | Polynomial evaluation |
| `Share` | Participant share |
| `Configuration` | Threshold policy |
| `SharingSession` | Distribution state |
| `ShamirEngine` | Distribution and recovery |

### Finite-field arithmetic

The implementation separates modular arithmetic from polynomial evaluation.

This prevents the distribution and reconstruction services from independently implementing field operations.

The chosen prime allows intermediate multiplication to fit within signed 64-bit integers.

The multiplication operation is therefore safe for this particular field.

Changing to a substantially larger prime would require a different arithmetic implementation, such as a multiprecision integer library or carefully designed wide-integer arithmetic.

### State management

A sharing session follows this conceptual progression:

`CREATED → DISTRIBUTED → RECONSTRUCTED`

A failed operation can be represented through the failure state.

The session structure separates the distribution configuration from its generated shares.

### Error handling

Custom exceptions distinguish:

- Invalid configuration.
- Invalid share data.
- Insufficient shares.
- Duplicate coordinates.

This makes failure conditions explicit rather than relying on generic execution errors.

### Randomness limitation

The C++17 standard does not guarantee that `std::random_device` is backed by a cryptographically secure operating-system random generator.

The implementation uses it for an educational demonstration.

A production implementation must replace it with a verified operating-system cryptographic random source or an established cryptographic library.

## 8. Java 17 Implementation

The Java implementation models an enterprise secret-management service.

It separates mathematical processing from participant authorization and recovery policy.

### Domain model

The principal domain objects are:

- `Share`
- `Participant`
- `SharingPolicy`
- `Distribution`

Records provide immutable representations of these objects.

Collections are defensively copied to prevent accidental modification of issued distributions.

### Service architecture

The implementation uses multiple services with separate responsibilities.

| Service | Responsibility |
|---|---|
| `ParticipantAuthorizationService` | Validate participant eligibility |
| `SecretDistributionService` | Generate and distribute shares |
| `RecoveryService` | Perform reconstruction |
| `RepositoryKeyManagementService` | Coordinate repository-key operations |

### Participant roles

The example defines:

| Role | Responsibility |
|---|---|
| Custodian | Holds an assigned share |
| Security Officer | Participates in authorized recovery |
| System Administrator | Performs administrative operations |
| Auditor | Supports independent oversight |

The distribution policy identifies which roles are eligible.

The administrator and auditor roles cannot automatically participate in recovery.

This illustrates the separation of operational administration from secret custody.

### Approval and recovery authorization

An important distinction exists between possessing a share and being authorized to use it.

A valid recovery operation requires both:

1. Sufficient valid shares.
2. Sufficient eligible authorizing participants.

The service also verifies that submitted shares belong to the issued distribution.

This prevents a caller from substituting arbitrary share records.

### Limitations

The Java example provides an in-memory domain model.

It does not implement persistent storage, enterprise identity integration, hardware-backed key storage, or a complete approval workflow.

These responsibilities must be implemented separately in a production system.

## 9. PostgreSQL Implementation

The PostgreSQL script models a relational secret-management environment.

It stores repository metadata, participant assignments, share records, recovery requests, approvals, submissions, and audit events.

### Relational domain model

The principal relationships are:

`Repositories`

→ `Sharing Sessions`

→ `Session Participants`

→ `Secret Shares`

→ `Recovery Requests`

→ `Recovery Approvals`

→ `Recovery Submissions`

→ `Recovery Audit`

### Table responsibilities

| Table | Purpose |
|---|---|
| `repositories` | Identifies protected repositories |
| `participants` | Stores participant identities and roles |
| `sharing_sessions` | Defines threshold policies and lifecycle |
| `session_participants` | Assigns participants and coordinates |
| `secret_shares` | Stores share coordinates and values |
| `recovery_requests` | Tracks reconstruction requests |
| `recovery_approvals` | Stores authorization decisions |
| `recovery_submissions` | Records submitted participant shares |
| `recovery_audit` | Records recovery events |

### Integrity constraints

The schema uses primary keys, foreign keys, unique constraints, and check constraints.

Examples include:

- Each repository has a unique name.
- Each participant has a unique identity within an organizational unit.
- Each participant receives one coordinate per session.
- Coordinates must be distinct within a session.
- Share values must remain inside the finite field.
- The threshold must not exceed the participant count.

These constraints protect the relational structure from invalid records.

### Triggers

Three principal trigger mechanisms are implemented.

**Participant validation**

The participant trigger checks:

- Session existence.
- Session lifecycle.
- Participant activity.
- Eligible role.
- Participant capacity.

**Share validation**

The share trigger verifies that the share coordinate matches the participant's assigned coordinate.

It also restricts insertion to sessions that have not completed distribution.

**Distribution-state validation**

The lifecycle trigger verifies that all expected participant assignments and share records exist before a session becomes distributed.

It also restricts invalid state transitions.

### Stored functions

The SQL implementation provides finite-field operations:

- `field_normalize`
- `field_add`
- `field_subtract`
- `field_multiply`
- `field_power`
- `field_inverse`

The `evaluate_polynomial` function calculates the polynomial value for a participant coordinate.

The `reconstruct_secret` function performs Lagrange interpolation using submitted shares belonging to authorized recovery requests.

### Stored procedure

The `authorize_recovery` procedure evaluates the recovery request.

It checks:

- Request state.
- Session state.
- Required threshold.
- Approval count.
- Negative approval decisions.
- Participant eligibility.
- Submitted share count.
- Approval of submitted participants.

A successful authorization changes the request and session lifecycle states.

### Views and reporting

The `recovery_eligibility` view provides distribution readiness information.

Additional queries provide:

- Repository session retrieval.
- Participant and share reporting.
- Missing-share detection.
- Participant eligibility checks.
- Session aggregation.
- Recovery processing reports.
- Audit history.
- CTE-based distribution evaluation.

The database design separates distribution metadata from recovery authorization and submitted-share tracking.

### Transaction handling

The demonstration performs authorization and reconstruction within a transaction.

If an exception occurs, the transaction can be rolled back.

This prevents partially committed recovery-state changes.

The demonstration displays the reconstructed secret through a database notice. A production deployment should avoid exposing plaintext secrets through general-purpose logs or administrative interfaces.

## 10. Security Architecture

Secret sharing is a mathematical mechanism, not a complete security architecture.

A secure deployment requires controls around coefficient generation, participant identity, share delivery, storage, recovery, and retirement.

### 10.1 Random coefficient generation

The random coefficients determine the unpredictability of the polynomial.

Weak randomness can undermine the entire scheme.

Use:

- Python `secrets`.
- Node.js `crypto`.
- Java `SecureRandom`.
- A verified operating-system cryptographic random source for C++.

Ordinary pseudo-random functions and timestamps are not suitable substitutes.

### 10.2 Share confidentiality

Each share must be protected independently.

Appropriate controls include:

- Encryption at rest.
- Encrypted communication.
- Access restrictions.
- Independent custodianship.
- Secure deletion.
- Controlled backup.
- Access monitoring.

### 10.3 Participant authentication

A share submission should be associated with an authenticated participant.

Participant identity must not be established merely by supplying a participant identifier in an API request.

The application should use a trusted identity and authorization system.

### 10.4 Share integrity

Basic Shamir secret sharing provides confidentiality below the threshold.

It does not inherently guarantee that every participant supplies a correct share.

A malicious participant may submit a modified value.

Additional mechanisms, such as verifiable secret sharing or cryptographic commitments, are necessary when protection against malicious share substitution is required.

### 10.5 Recovery governance

A recovery process should require:

- An identifiable recovery request.
- A valid session.
- Eligible custodians.
- Sufficient distinct shares.
- Appropriate authorization.
- Recorded recovery activity.
- Verification of the reconstructed secret.

Administrative access should not automatically imply the authority to reconstruct protected secrets.

### 10.6 Rotation and revocation

Changing participant membership requires careful treatment.

Simply deleting one share does not invalidate other existing shares or copies.

A new distribution should be created when the participant set, threshold, or security policy changes.

The old distribution should be retired through an auditable lifecycle.

## 11. Performance and Computational Complexity

Let:

- \(t\) represent the threshold.
- \(n\) represent the participant count.
- \(m\) represent the number of submitted shares.

| Operation | Time complexity |
|---|---|
| Polynomial coefficient generation | \(O(t)\) |
| Generate all participant shares | \(O(nt)\) |
| Evaluate one polynomial | \(O(t)\) |
| Reconstruct a secret | \(O(m^2)\) |
| Validate duplicate coordinates using a hash set | Expected \(O(m)\) |

The implementations use Horner's method for polynomial evaluation.

This avoids repeated exponentiation when calculating participant shares.

Reconstruction uses Lagrange interpolation directly at zero rather than reconstructing all polynomial coefficients.

For large participant groups, efficient field arithmetic and bounded share counts become important.

The chosen prime is intentionally small enough for straightforward arithmetic in C++17 and Java 17.

It is suitable for demonstrating the algorithm, not for treating the resulting secret as a production-grade cryptographic key.

## 12. Limitations of the Implementations

The implementations establish the fundamental mathematical and software-engineering behavior of threshold secret sharing.

They do not constitute a complete production cryptographic system.

| Area | Current implementation | Production requirement |
|---|---|---|
| Field size | Small demonstration prime | Appropriately sized cryptographic field |
| Randomness | Secure APIs except portable C++ demonstration | Verified CSPRNG in every runtime |
| Share distribution | Local simulation | Authenticated secure delivery |
| Storage | JSON or relational records | Encrypted, access-controlled storage |
| Identity | Example participant records | Trusted identity integration |
| Recovery | Mathematical reconstruction | Controlled operational authorization |
| Integrity | Coordinate and value validation | Verifiable share mechanisms where required |
| Audit | Basic events and records | Protected, tamper-evident audit system |
| Key handling | Integer demonstration secret | Dedicated cryptographic key lifecycle |

A production deployment should also consider side-channel resistance, denial-of-service protection, secure memory handling, recovery monitoring, key rotation, and disaster recovery.

## 13. Integrated Learning Outcomes

The five implementations demonstrate the same underlying threshold-sharing mechanism through different software architectures.

The Python version emphasizes mathematical correctness and simulation.

The JavaScript version emphasizes event-driven application behavior and safe structured-data handling.

The C++17 version emphasizes explicit finite-field operations, domain modeling, and implementation-level arithmetic constraints.

The Java 17 version emphasizes enterprise services, immutable domain objects, participant roles, and authorization policies.

The PostgreSQL version emphasizes relational integrity, workflow transitions, recovery authorization, transactional operations, and reporting.

Together, they establish the relationship between mathematical threshold security and the software systems required to manage distributed secrets.

The central design principle remains:

**A secret is recoverable only when the required number of valid, distinct, authorized shares are brought together under the defined recovery policy.**
