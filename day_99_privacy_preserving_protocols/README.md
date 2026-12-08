# Privacy-Preserving Protocols

## 1. Introduction

Privacy-preserving protocols enable organizations and distributed participants to process information while limiting the exposure of individual data.

These protocols address different privacy risks through complementary mechanisms:

- **Pseudonymization:** Replaces direct identifiers with alternative identifiers.
- **Secure aggregation:** Allows computation of combined contributions while concealing individual inputs from the intended aggregation mechanism.
- **Differential privacy:** Limits the information revealed by published statistical outputs.
- **Consent management:** Controls whether participant data can be processed for a defined purpose.
- **Privacy-budget accounting:** Tracks cumulative differential privacy expenditure.
- **Data minimization:** Restricts the collection, retention, and disclosure of unnecessary information.

These mechanisms are not interchangeable. Pseudonymization does not guarantee anonymity, secure aggregation does not automatically prevent statistical inference, and differential privacy does not encrypt information during transmission.

The implementations demonstrate how these mechanisms interact within a controlled analytics workflow.

## 2. Protocol Architecture

The implemented workflow follows this sequence:

Participant identity
→ Pseudonym generation
→ Consent verification
→ Participant registration
→ Contribution collection
→ Contribution clipping
→ Secure aggregation
→ Differential privacy
→ Privacy-budget accounting
→ Controlled release
→ Audit recording

Each stage has a separate responsibility.

| Component | Responsibility |
|---|---|
| Participant registry | Maintains participant references |
| Pseudonym service | Derives alternative identifiers |
| Consent repository | Verifies processing authorization |
| Privacy policy | Defines protocol constraints |
| Contribution processor | Validates and clips input |
| Secure aggregator | Computes combined contributions |
| Differential privacy mechanism | Adds calibrated random noise |
| Privacy ledger | Tracks cumulative expenditure |
| Release service | Controls publication |
| Audit mechanism | Records protocol events |

The architecture separates participant authorization, computation, privacy protection, and publication.

## 3. Pseudonymization

Pseudonymization replaces a direct identifier with a derived identifier.

For example:

- Original identifier: `employee-101`
- Derived identifier: A hexadecimal HMAC-SHA256 digest.

The Python, JavaScript, and Java implementations use keyed HMAC operations.

HMAC is a message authentication construction based on a cryptographic hash function and a secret key.

A keyed identifier provides several advantages:

- Direct identifiers are not used in the analytics workflow.
- The same key and input produce a consistent pseudonym.
- Without the secret key, outsiders cannot directly calculate valid identifiers through ordinary unkeyed hashing.

A plain hash of predictable identifiers is insufficient because attackers can enumerate likely inputs and compare their hashes.

### Important distinction

Pseudonymization is not anonymization.

A pseudonym can still be associated with an individual through additional information, repeated observations, or compromise of the key.

Production systems should use:

- Dedicated secret management.
- Key rotation.
- Restricted identity mapping.
- Separate identity and analytics databases.
- Purpose-specific pseudonyms where cross-purpose linkage is unnecessary.

The examples keep the pseudonymization key inside the application for demonstration purposes.

## 4. Consent Management

Consent is represented as an explicit processing authorization.

The protocol requires consent before participant registration and contribution submission.

A consent decision is associated with a processing purpose.

For example:

| Participant | Purpose | Consent | Processing |
|---|---|---|---|
| Participant A | Aggregate analytics | Granted | Eligible |
| Participant B | Aggregate analytics | Granted | Eligible |
| Participant C | Aggregate analytics | Withdrawn | Rejected |
| Participant D | Research analytics | Not granted | Rejected |

Consent for one purpose does not automatically authorize another purpose.

The implementations use:

- Python: `ConsentError` and participant validation.
- JavaScript: `ConsentException` and consent checks during submission.
- C++17: `ConsentError` and explicit participant authorization.
- Java: `ConsentRepository` and `ConsentStatus`.
- PostgreSQL: `consent_records`, foreign keys, and validation triggers.

### Withdrawal

Consent withdrawal must prevent subsequent unauthorized processing.

A production system must also define how withdrawal affects:

- Pending contributions.
- Previously aggregated information.
- Published outputs.
- Retention obligations.
- Legal exceptions.
- Backups and downstream processors.

Previously released information cannot automatically be made unknown or recalled merely because consent is withdrawn.

## 5. Secure Aggregation

Secure aggregation allows multiple participants to contribute values to a combined computation without exposing their individual inputs to the intended aggregation process.

Consider three participants:

| Participant | Contribution |
|---|---:|
| A | 10 |
| B | 20 |
| C | 30 |
| Combined sum | 60 |

A straightforward aggregation system receives all three individual values.

A secure aggregation protocol instead uses cryptographic mechanisms that allow the final sum to be computed while individual contributions remain protected under the protocol's threat model.

### 5.1 Additive masking

The C++, Python, JavaScript, and Java implementations demonstrate pairwise additive masking.

Let the contributions be:

\[
x_1,x_2,\ldots,x_n
\]

For each participant pair, a shared mask is created.

One participant adds the mask, while the other subtracts it.

The masked value is:

\[
y_i=x_i+\sum_{j>i}r_{ij}-\sum_{j<i}r_{ji}
\]

The final aggregation is:

\[
\sum_{i=1}^{n}y_i
\]

The pairwise masks cancel:

\[
\sum_{i=1}^{n}y_i
=
\sum_{i=1}^{n}x_i
\]

The implementations perform the calculation in a prime field to avoid ordinary integer overflow.

### 5.2 Modular arithmetic

For a prime modulus \(p\):

\[
a+b \pmod p
\]

keeps arithmetic within the finite field.

Signed values are encoded into the field and decoded using a centered representation.

The implementations use a fixed-point scale of 1,000 to represent decimal contributions.

### 5.3 Important implementation limitation

The implementations simulate all participants within one process.

Consequently, the process itself can inspect individual contributions and masking operations.

They do not provide distributed cryptographic confidentiality.

A production secure aggregation system requires additional mechanisms:

- Distributed participant execution.
- Authenticated communication.
- Secure key establishment.
- Protected random-mask generation.
- Participant dropout recovery.
- Malicious participant handling.
- Replay protection.
- Session authentication.
- Cryptographic protocol review.

Pairwise additive masking alone is not sufficient to establish a secure production protocol.

## 6. Differential Privacy

Differential privacy provides a mathematical framework for limiting the information revealed by an analysis.

It protects the published result rather than encrypting the original data.

Two datasets are commonly considered neighboring datasets when they differ by one individual's contribution.

A randomized mechanism \(M\) satisfies \((\epsilon,\delta)\)-differential privacy when:

\[
P[M(D)\in S]
\leq
e^\epsilon P[M(D')\in S]+\delta
\]

for neighboring datasets \(D\) and \(D'\), and every measurable output set \(S\).

### 6.1 Epsilon

Epsilon controls the privacy-loss bound.

Smaller epsilon generally provides stronger privacy but can require more noise.

Larger epsilon generally provides greater statistical utility but weaker privacy protection.

Epsilon is not a percentage of data protected.

### 6.2 Delta

Delta represents the additional probability allowance in approximate differential privacy.

Pure differential privacy uses:

\[
\delta=0
\]

The implementations support a delta policy field, but their actual noise mechanism is the Laplace mechanism and therefore demonstrates pure epsilon-DP under its stated assumptions.

A nonzero delta value does not independently implement approximate differential privacy.

### 6.3 Contribution clipping

Unbounded contributions can create excessive sensitivity.

The implementations clip each contribution to:

\[
-C\leq x_i\leq C
\]

The clipping operation is:

\[
x_i'=\min(C,\max(-C,x_i))
\]

For an add/remove neighboring-dataset definition, the sensitivity of the clipped sum is:

\[
\Delta f=2C
\]

The Laplace mechanism adds noise drawn from:

\[
Laplace\left(0,\frac{\Delta f}{\epsilon}\right)
\]

The released value becomes:

\[
M(D)=f(D)+Laplace\left(0,\frac{2C}{\epsilon}\right)
\]

The implementations use this sensitivity calculation.

The choice of neighboring-dataset definition matters. Under replace-one adjacency, the corresponding sensitivity calculation differs.

### 6.4 Privacy and statistical utility

Noise affects statistical accuracy.

For the Laplace distribution with scale \(b\):

\[
Var(X)=2b^2
\]

A smaller epsilon increases the noise scale and variance.

This creates a practical balance between privacy protection and analytical utility.

The examples use randomly generated noise. Therefore, repeated executions can produce different released values even when participant contributions remain unchanged.

## 7. Privacy-Budget Accounting

Differential privacy expenditure accumulates across multiple releases.

A privacy ledger tracks the epsilon consumed by each release.

For a basic sequential composition scenario:

\[
\epsilon_{total}=\sum_{i=1}^{k}\epsilon_i
\]

For example, three releases using epsilon 0.5 consume:

\[
\epsilon_{total}=0.5+0.5+0.5=1.5
\]

The implementations reject a release when the remaining budget cannot cover its requested expenditure.

The ledger records:

- Release identifier.
- Session identifier.
- Epsilon expenditure.
- Participant count.
- Remaining budget.

This prevents a system from treating every publication as an independent privacy event.

### Composition considerations

Simple epsilon addition is a conservative sequential composition approach.

More advanced deployments may use:

- Rényi differential privacy.
- Gaussian differential privacy.
- Privacy-loss distributions.
- Advanced composition.
- Mechanism-specific accounting.

The appropriate accounting method depends on the mechanisms, neighboring-dataset definition, and release dependencies.

The examples do not implement advanced composition.

## 8. Protocol Lifecycle and State Management

A protocol session follows an explicit state machine.

| State | Meaning |
|---|---|
| CREATED | Session initialized |
| COLLECTING | Authorized contributions are accepted |
| AGGREGATED | Cohort validation and aggregation completed |
| RELEASED | Privacy-protected result published |
| ABORTED | Processing terminated |

The principal transitions are:

CREATED → COLLECTING → AGGREGATED → RELEASED

Failure transitions include:

COLLECTING → ABORTED

AGGREGATED → ABORTED

An aborted or released session cannot resume ordinary contribution collection.

State validation prevents:

- Duplicate submissions.
- Registration after aggregation.
- Aggregation before contribution collection.
- Release before aggregation.
- Repeated publication.
- Invalid operations after abortion.

The Python and Java implementations use explicit state enums and domain exceptions.

The JavaScript implementation adds event-driven notifications and serialized asynchronous contribution processing.

The C++ implementation uses enumerated states and exception-based failure handling.

## 9. Minimum Cohort Requirements

A minimum cohort threshold requires a specified number of participants before aggregation or publication.

For example:

\[
k\geq 3
\]

where \(k\) represents the number of valid contributions.

The examples use this threshold to reject undersized sessions.

A minimum cohort size is useful but does not independently guarantee privacy.

An attacker may still infer information through:

- Repeated overlapping queries.
- Auxiliary datasets.
- Highly distinctive participant characteristics.
- Small changes between successive aggregates.
- Membership inference.

Differential privacy and controlled query policies provide additional protections.

The threshold and the differential privacy guarantee address different risks.

## 10. Python Implementation

The Python implementation uses dataclasses, enums, exceptions, dictionaries, and standard-library cryptographic functionality.

Its main classes are:

| Class | Responsibility |
|---|---|
| `PrivacyPolicy` | Validates privacy configuration |
| `Participant` | Stores participant state |
| `PrivacyLedger` | Tracks expenditure |
| `Pseudonymizer` | Creates keyed pseudonyms |
| `SecureAggregation` | Simulates additive masking |
| `DifferentialPrivacy` | Applies Laplace noise |
| `PrivacySession` | Coordinates protocol execution |

The script includes:

- Policy validation.
- HMAC-based pseudonym generation.
- Consent enforcement.
- Contribution clipping.
- Pairwise masking.
- Differential privacy.
- Budget reservation.
- Failure handling.
- Unit tests using `unittest`.

The tests cover consent rejection, duplicate submissions, minimum cohort enforcement, budget exhaustion, clipping, and masked aggregation.

Run with Python 3.10 or later:

`python privacy_protocols.py`

No external packages are required.

## 11. JavaScript Implementation

The JavaScript implementation emphasizes asynchronous processing and event-driven protocol management.

It uses Node.js built-in modules:

- `node:crypto`
- `node:events`

The principal components are:

| Component | Responsibility |
|---|---|
| `Policy` | Immutable policy configuration |
| `PrivacyBudget` | Budget reservation and accounting |
| `PseudonymService` | HMAC pseudonym generation |
| `SecureAggregator` | Modular additive masking |
| `DifferentialPrivacy` | Laplace noise generation |
| `PrivacyProtocol` | Event-driven session coordination |

### Event-driven behavior

The protocol emits events when important transitions occur:

- `stateChanged`
- `participantRegistered`
- `contributionAccepted`
- `aggregationCompleted`
- `releaseCompleted`
- `protocolAborted`

These events allow an application to connect monitoring, workflow orchestration, and operational logging without mixing them into the mathematical computation.

### Concurrency control

Contribution submissions are serialized through a Promise queue.

This avoids concurrent duplicate submissions for the same session in the demonstration.

The implementation does not provide distributed transaction guarantees across multiple server processes.

Run with Node.js 18 or later:

`node privacy_protocols.js`

No npm packages are required.

## 12. C++17 Implementation

The C++ implementation emphasizes efficient domain modeling and explicit arithmetic control.

Its major components are:

| Component | Responsibility |
|---|---|
| `PrivacyPolicy` | Validates protocol constraints |
| `Participant` | Represents participant authorization and submission state |
| `PrivacyLedger` | Maintains budget accounting |
| `MaskedAggregator` | Performs modular aggregation |
| `LaplaceMechanism` | Produces randomized output |
| `PrivacyProtocol` | Manages session transitions |

### Engineering decisions

The implementation uses:

- `std::map` for participant lookup.
- `std::vector` for contribution processing.
- `std::clamp` for contribution clipping.
- `std::mt19937_64` for demonstration randomness.
- Exceptions for invalid protocol operations.
- Modular arithmetic for aggregation.

Participant lookup has logarithmic complexity with `std::map`.

For \(n\) participants, pairwise masking requires:

\[
O(n^2)
\]

pairwise mask operations.

The contribution aggregation itself is linear:

\[
O(n)
\]

A production implementation should use a reviewed cryptographic random generator and distributed cryptographic primitives rather than the demonstration generator.

Compile using:

`g++ -std=c++17 -O2 -Wall -Wextra -pedantic privacy_protocols.cpp -o privacy_protocols`

Run using:

`./privacy_protocols`

## 13. Java 17 Implementation

The Java implementation uses an enterprise-oriented service architecture.

Its domain types include:

- `PrivacyPolicy`
- `ParticipantId`
- `Contribution`
- `ReleaseRecord`
- `ConsentStatus`
- `SessionState`

Records provide immutable value-oriented data structures.

The service layer separates:

- Consent verification.
- Pseudonym generation.
- Secure aggregation.
- Differential privacy.
- Budget accounting.
- Session lifecycle management.

### Consent repository

`ConsentRepository` defines the consent lookup contract.

`InMemoryConsentRepository` provides an implementation for the demonstration.

The interface makes the authorization dependency explicit and allows a persistent repository to replace the in-memory implementation.

### Synchronization

Session operations use synchronized methods to prevent concurrent state modifications within one Java object.

The privacy ledger also synchronizes expenditure updates.

These mechanisms do not replace distributed locking or transactional persistence in a multi-instance enterprise deployment.

Compile using:

`javac PrivacyProtocolDemo.java`

Run using:

`java PrivacyProtocolDemo`

The implementation requires Java 17 and no third-party dependencies.

## 14. PostgreSQL Data Model

The SQL implementation models the protocol as a relational workflow.

### Entity relationships

Participants
→ Consent records
→ Session participants
→ Contributions

Privacy policies
→ Protocol sessions
→ Budget reservations
→ Privacy releases

Protocol sessions
→ Audit events

### Principal tables

| Table | Purpose |
|---|---|
| `participants` | Pseudonymous participant references |
| `consent_records` | Purpose-specific consent decisions |
| `privacy_policies` | Differential privacy configuration |
| `protocol_sessions` | Protocol lifecycle |
| `session_participants` | Session registration |
| `contributions` | Validated contribution records |
| `privacy_budget_accounts` | Budget limits and expenditure |
| `privacy_budget_reservations` | Session-level budget reservations |
| `privacy_releases` | Published aggregate metadata |
| `protocol_audit` | Operational audit history |

### Constraints

The database uses:

- Primary keys for entity identification.
- Foreign keys for relationship integrity.
- Unique constraints for duplicate prevention.
- Check constraints for valid policy values.
- Partial indexes for current consent records.
- Composite indexes for session retrieval.
- Triggers for contribution validation and clipping.

### Transactional workflow

The main workflow consists of:

1. Create a privacy policy.
2. Register participants.
3. Verify consent.
4. Collect contributions.
5. Clip contributions.
6. Validate the minimum cohort.
7. Aggregate contributions.
8. Reserve privacy budget.
9. Store the protected release.
10. Record the audit event.

The budget reservation and release operations should execute within an application-managed database transaction.

The SQL procedures provide transactional database operations and locking for important state changes.

### Database limitations

PostgreSQL does not independently provide differential privacy merely by storing an epsilon value.

The SQL release procedure accepts an already calculated noisy result.

The actual noise generation and secure aggregation must be implemented by an appropriately reviewed application or cryptographic service.

The example also uses demonstration pseudonym values rather than a production identity-management service.

Run the script in a dedicated PostgreSQL database with a role permitted to create schemas, tables, functions, and triggers.

The script uses `gen_random_uuid()` and psql's `\gset` variable facility.

## 15. Security and Privacy Threat Model

Privacy-preserving protocols must be evaluated against specific adversaries.

| Threat | Risk | Relevant control |
|---|---|---|
| Identity disclosure | Direct identification | Pseudonymization |
| Unauthorized participation | Unapproved processing | Consent verification |
| Individual input exposure | Disclosure during aggregation | Secure aggregation |
| Statistical inference | Learning about individuals from outputs | Differential privacy |
| Repeated queries | Cumulative information leakage | Privacy-budget accounting |
| Extreme contributions | Excessive sensitivity | Contribution clipping |
| Small cohorts | Individual inference | Minimum cohort threshold |
| Replay attacks | Reuse of previous messages | Session identifiers and replay protection |
| Key compromise | Pseudonym linkage | Secret management and rotation |
| Malicious participants | Protocol manipulation | Authentication and malicious-client defenses |
| Database compromise | Exposure of stored information | Encryption, access controls, and minimization |

### Transport security

Production implementations should use authenticated TLS connections.

### Storage security

Sensitive records require encryption at rest and restricted database permissions.

### Access management

Different roles should control:

- Participant registration.
- Consent administration.
- Contribution submission.
- Aggregation.
- Budget approval.
- Result publication.
- Audit access.

### Audit security

Audit records should be protected against unauthorized modification and deletion.

Audit logs should not contain raw contributions, direct identifiers, secret keys, or unnecessary personal information.

## 16. Performance Considerations

The demonstration implementations use pairwise masking, which is quadratic in the participant count.

| Operation | Time complexity |
|---|---|
| Participant registration with hash lookup | Expected O(1) |
| Contribution validation | Expected O(1) |
| Contribution clipping | O(1) per contribution |
| Pairwise mask generation | O(n²) |
| Final aggregation | O(n) |
| Budget reservation | O(1) in memory |
| Participant lookup using C++ map | O(log n) |
| SQL session lookup with suitable indexes | Typically index-based |

The pairwise masking approach is intended for a small-scale educational simulation.

Large distributed systems require more scalable secure aggregation protocols.

The SQL implementation uses indexes on frequently queried session, participant, consent, release, and audit columns.

Index selection should be evaluated against actual query plans and workload characteristics.

## 17. Important Protocol Distinctions

| Mechanism | Protects | Does not independently provide |
|---|---|---|
| Encryption | Data confidentiality during storage or transmission | Protection against authorized computation output leakage |
| Pseudonymization | Direct identifier exposure | Anonymity |
| Secure aggregation | Individual contributions during supported aggregation | Protection against all output inference |
| Differential privacy | Information revealed through statistical outputs | Encryption |
| Consent management | Processing authorization | Technical confidentiality |
| Contribution clipping | Bounds on individual contribution sensitivity | Complete privacy |
| Minimum cohort threshold | Some small-group disclosure risks | Formal differential privacy |
| Privacy accounting | Cumulative privacy expenditure | Correctness of an incorrectly implemented mechanism |

A robust privacy architecture combines these controls according to its threat model.

## 18. Limitations of the Demonstrations

The five source implementations provide executable educational models, not certified privacy infrastructure.

Important limitations include:

- Secure aggregation occurs within a single process.
- Individual values are visible to the demonstration coordinator.
- Distributed key establishment is not implemented.
- Participant dropout recovery is not implemented.
- Malicious participant resistance is not implemented.
- The examples do not implement a production privacy accountant.
- Pseudonymization keys are not stored in a dedicated key-management service.
- The minimum cohort threshold does not provide a formal privacy guarantee.
- The JavaScript and C++ demonstration random-number implementations are not substitutes for reviewed production differential privacy libraries.
- The SQL implementation stores demonstration contribution values and requires additional access restrictions for production use.

The Laplace mechanism provides a mathematically defined privacy guarantee only when its sensitivity, neighboring-dataset definition, randomness, and complete release process satisfy the mechanism's assumptions.

The practical value of these implementations lies in demonstrating how identity management, authorization, aggregation, randomized publication, budget accounting, and persistent audit records form one coordinated privacy-preserving protocol.
