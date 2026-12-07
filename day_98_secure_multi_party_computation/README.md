# Secure Multi-Party Computation

## 1. Technical scope

Secure Multi-Party Computation (MPC) is a cryptographic framework that enables multiple independent participants to calculate a shared function using their private inputs without disclosing those inputs to one another.

Each participant contributes data to a jointly evaluated computation. The protocol controls which intermediate values become visible and which outputs can be reconstructed.

Consider two financial institutions that want to calculate their combined financial exposure.

- Institution A owns a private value of 1,200.
- Institution B owns a private value of 800.
- Both institutions want to calculate the combined exposure.
- Neither institution should receive the other institution's original value.

The intended result is 2,000, while the individual inputs remain protected during computation.

The five implementations demonstrate different engineering aspects of this problem:

| Implementation | Main responsibility |
|---|---|
| Python | Secret sharing and protocol simulation |
| JavaScript | Event-driven protocol execution |
| C++17 | Finite-field computation and governance |
| Java 17 | Enterprise policy and authorization |
| PostgreSQL | Persistent protocol and governance records |

All implementations use the same educational cryptographic model: 2-of-3 Shamir secret sharing and Beaver-triple-based multiplication.

## 2. Fundamental concepts

### 2.1 Participants

An MPC system contains independent parties that contribute private inputs or participate in computation.

A participant may have several responsibilities:

- Providing private data.
- Generating or holding secret shares.
- Participating in protocol rounds.
- Contributing to intermediate calculations.
- Authorizing permitted output disclosure.

The number of participants and the reconstruction threshold are separate parameters.

For example, a 2-of-3 configuration has three participants and requires at least two valid shares to reconstruct a secret.

### 2.2 Secret sharing

Secret sharing divides a secret into multiple pieces called shares.

An individual share should not reveal the original secret under the assumptions of the selected sharing scheme.

The implementations use Shamir Secret Sharing.

For a prime field \(F_p\), define:

\[
f(x)=s+ax \pmod p
\]

Where:

- \(s\) is the original secret.
- \(a\) is a randomly selected coefficient.
- \(p\) is a prime modulus.
- \(x\) is the participant's evaluation coordinate.

Each participant receives:

\[
Share_i=(x_i,f(x_i))
\]

The three participants receive evaluations at coordinates 1, 2, and 3.

Any two distinct shares reconstruct the original secret through Lagrange interpolation.

\[
s=f(0)=
\sum_{i=1}^{2}y_i
\prod_{j\ne i}
\frac{-x_j}{x_i-x_j}
\pmod p
\]

One share does not reveal the secret under the information-theoretic security assumptions of Shamir sharing.

The implementation rejects duplicate coordinates and insufficient shares.

### 2.3 Finite-field arithmetic

MPC protocols commonly perform arithmetic over finite fields.

A finite field contains a fixed number of elements and supports addition, subtraction, multiplication, and division by nonzero elements.

The implementations use:

\[
p=2^{31}-1
\]

All arithmetic is reduced modulo \(p\).

For example:

\[
(p-1)+2 \equiv 1 \pmod p
\]

Division is implemented through modular multiplicative inverses.

For a nonzero element \(a\):

\[
a^{-1}=a^{p-2}\pmod p
\]

This follows from Fermat's Little Theorem.

The small field is selected to keep the arithmetic understandable and manageable across all four programming languages. It is not an appropriate security parameter for production cryptographic deployments.

## 3. Secure addition

Addition is directly supported by Shamir secret sharing.

Suppose:

\[
f(x)=a+\alpha x
\]

\[
g(x)=b+\beta x
\]

Each participant independently adds the corresponding shares:

\[
h(x)=f(x)+g(x)
\]

Therefore:

\[
h(x)=(a+b)+(\alpha+\beta)x
\]

The resulting polynomial retains degree one.

The secret represented by the resulting shares is:

\[
h(0)=a+b
\]

No reconstruction of the original inputs is necessary.

The Python and JavaScript implementations expose this operation through their respective session classes. C++ and Java implement the same mathematical operation using their finite-field and domain-model structures.

## 4. Secure multiplication

### 4.1 Why multiplication is different

Directly multiplying two Shamir shares creates evaluations of a polynomial with a higher degree.

If the original sharing polynomials have degree one, their product generally has degree two.

A degree-two polynomial cannot be reconstructed using the original 2-of-3 threshold.

The multiplication protocol must therefore include an additional mechanism to restore the original sharing degree.

### 4.2 Beaver triples

A Beaver triple contains three randomly generated secret values:

\[
(a,b,c)
\]

They satisfy:

\[
c=a\cdot b\pmod p
\]

Each value is independently shared among the participants.

The triple is generated before the actual multiplication takes place.

For two secret inputs \(x\) and \(y\), each participant calculates shares of:

\[
d=x-a
\]

\[
e=y-b
\]

The parties reconstruct only the masked differences \(d\) and \(e\).

They do not directly reconstruct \(x\) or \(y\).

The final multiplication is calculated using:

\[
xy=c+db+ea+de\pmod p
\]

Each participant evaluates the corresponding expression using its local shares:

\[
z_i=c_i+db_i+ea_i+de
\]

The resulting shares again represent a degree-one polynomial.

The output can therefore be reconstructed using the original threshold.

### 4.3 Triple consumption

A preprocessing triple must never be reused for another multiplication.

Reusing a triple can expose relationships between private inputs through repeated masked openings.

The implementations enforce one-time consumption:

- Python accepts a fresh triple for each multiplication.
- JavaScript tracks whether a triple has already been consumed.
- C++ maintains explicit triple lifecycle state.
- Java uses an atomic reservation flag.
- PostgreSQL records availability, reservation, consumption, and destruction.

In a distributed production system, triple generation and consumption must be coordinated so that concurrent operations cannot reserve the same preprocessing material.

## 5. MPC protocol workflow

The implemented workflow follows these stages:

| Stage | Activity | Security objective |
|---|---|---|
| Session creation | Establish participants and protocol parameters | Define the computation boundary |
| Authentication | Verify participant identities | Prevent unauthorized participation |
| Input submission | Accept private values | Establish data ownership |
| Secret sharing | Distribute individual shares | Prevent exposure of original inputs |
| Preprocessing | Generate Beaver triples | Prepare secure multiplication |
| Computation | Perform operations on shares | Keep private inputs undisclosed |
| Masked opening | Reveal only masked differences | Support multiplication |
| Output reconstruction | Combine authorized shares | Control disclosure |
| Audit | Record protocol events | Support accountability |

The session state is managed explicitly.

The supported states are:

- `CREATED`
- `SHARING`
- `COMPUTING`
- `COMPLETED`
- `FAILED`

Invalid state transitions are rejected.

A completed or failed session cannot return to an active computation state.

## 6. Distinguishing security mechanisms

Several mechanisms contribute to MPC security, but they address different problems.

| Mechanism | Purpose |
|---|---|
| Secret sharing | Distributes information across participants |
| Finite-field arithmetic | Provides the mathematical environment |
| Beaver triples | Enable secure multiplication |
| Authentication | Verifies participant identity |
| Encryption in transit | Protects messages during transmission |
| Encryption at rest | Protects stored shares |
| Commitments | Support integrity and consistency checks |
| Authorization | Controls access to outputs |
| Audit records | Document protocol activity |

Secret sharing is not the same as encryption.

Encryption normally uses a key to transform and recover a message. Secret sharing distributes the information required to reconstruct a secret across multiple shares.

Neither mechanism automatically provides protection against every malicious participant or compromised endpoint.

## 7. Python implementation

The Python program provides a protocol simulator with explicit data structures and validation.

### Main components

**Field**

Implements modular arithmetic, including addition, subtraction, multiplication, and multiplicative inverses.

**Share**

A frozen dataclass representing an individual participant's share.

**ShamirSecretSharing**

Implements secret splitting and Lagrange reconstruction.

**BeaverTripleGenerator**

Creates preprocessing triples using cryptographically strong operating-system randomness.

**Party**

Stores shares under named inputs.

**SecureMPC**

Coordinates input sharing, secure addition, secure multiplication, reconstruction, session state, and audit events.

### Important implementation decisions

- `dataclasses` provide structured immutable share records.
- `Enum` represents protocol states.
- Dictionaries provide efficient named-share retrieval.
- Tuples represent fixed collections of shares.
- Custom exceptions distinguish validation errors from protocol errors.
- Assertions verify the expected mathematical results.
- JSON audit export provides a structured record of protocol events.

The test scenario verifies:

\[
1200+800=2000
\]

and:

\[
1200\times800=960000
\]

The implementation also checks insufficient shares, invalid field elements, and duplicate input names.

## 8. JavaScript implementation

The JavaScript implementation uses an event-driven architecture.

### Main components

**MPCSession**

Coordinates the protocol and emits state-change and protocol-event notifications.

**MPCParty**

Maintains an independent map of local shares.

**ShamirSharing**

Performs secret distribution and reconstruction.

**BeaverPreprocessing**

Creates preprocessing material.

**MPCSession.secureMultiply**

Executes the Beaver multiplication workflow.

### Event-driven behavior

Two events are exposed:

- `stateChanged`
- `protocolEvent`

This allows an external monitoring component to observe session progress without accessing the underlying private inputs.

The implementation uses:

- `BigInt` for exact field arithmetic.
- `Map` for participant share storage.
- `Set` for coordinate validation.
- `Promise`-based asynchronous methods.
- Node.js cryptographic randomness.
- The built-in filesystem module for audit export.

The triple-consumption flag prevents repeated use within the session process.

The implementation is a local simulation. Event notifications do not establish authenticated communication between independent computers.

## 9. C++17 implementation

The C++ program focuses on the computational engine and domain modeling.

### Main components

| Component | Responsibility |
|---|---|
| `FiniteField` | Modular arithmetic |
| `SecureRandom` | Random field-element selection |
| `Share` | Share representation |
| `ShamirSharing` | Distribution and reconstruction |
| `TripleGenerator` | Preprocessing |
| `MPCParty` | Local share storage |
| `MPCSession` | Session coordination |

The implementation uses:

- `std::array` for fixed participant collections.
- `std::vector` for reconstruction inputs and audit records.
- `std::map` for named shares.
- `std::set` for duplicate-coordinate detection.
- Exceptions for protocol failures.

The selected modulus allows multiplication of two field elements within the range of signed 64-bit integers.

The C++ implementation uses a standard-library random-number generator for demonstration. Its randomness is not guaranteed to meet production cryptographic requirements.

## 10. Java 17 implementation

The Java program introduces an enterprise-oriented governance layer.

### Domain components

**MPCPolicy**

Defines the minimum participant count, required approvals, authentication requirements, and output reconstruction permissions.

**ReviewService**

Maintains reviewer decisions and calculates approval counts.

**TripleService**

Creates preprocessing material.

**MPCSession**

Coordinates computation, validates state transitions, enforces policy, and records audit events.

### Approval and output authorization

A computation result should not automatically become available to every participant.

The enterprise model separates mathematical computation from output authorization.

The configured policy requires:

- At least two approvals.
- Security officer approval.
- Governance officer approval.
- At least two participating shares.
- Explicit permission for reconstruction.

The review service evaluates approval decisions separately from the cryptographic protocol.

An approved review does not itself reconstruct a secret.

The session must also satisfy its protocol conditions before output disclosure is permitted.

### Java-specific design

The program uses:

- Records for immutable domain objects.
- Enums for decisions and states.
- Interfaces and service-oriented class boundaries through explicit responsibilities.
- Collections for party and reviewer management.
- Streams for approval counting.
- `AtomicBoolean` for one-time triple reservation.
- `SecureRandom` for cryptographic randomness.

The program is suitable for studying the separation between cryptographic operations and enterprise authorization rules.

## 11. PostgreSQL implementation

The SQL script models the persistent operational structure of an MPC platform.

It does not execute Shamir reconstruction or Beaver multiplication inside the database. Those operations belong to the cryptographic computation layer.

### 11.1 Relational structure

The main relationships are:

| Entity | Relationship |
|---|---|
| Organizations | Own users and participate in sessions |
| Users | Receive security roles |
| MPC sessions | Contain participating parties |
| MPC parties | Own submitted private inputs |
| Secret inputs | Generate multiple secret shares |
| Secret shares | Belong to input and holder party |
| Preprocessing triples | Contain multiple distributed shares |
| MPC operations | Reference inputs and preprocessing material |
| Masked openings | Record masked protocol contributions |
| Protocol checks | Record automated validation results |
| Approval policies | Define disclosure requirements |
| Session approvals | Record reviewer decisions |
| Authorized outputs | Record disclosure authorization |
| Audit events | Record protocol activity |

### 11.2 Database integrity

Primary keys provide record identity.

Foreign keys maintain relationships between sessions, participants, inputs, operations, and preprocessing records.

Unique constraints prevent duplicate session identifiers, participant assignments, and share ownership records.

Check constraints enforce:

- Valid thresholds.
- Positive participant coordinates.
- Valid preprocessing states.
- Correct approval timestamps.
- Nonempty encrypted share records.
- Valid audit hash lengths.

Triggers prevent modifications to consumed preprocessing triples and reject input ownership assignments across different sessions.

### 11.3 Preprocessing lifecycle

The database records four triple states:

| State | Meaning |
|---|---|
| `available` | Triple can be reserved |
| `reserved` | Triple assigned to an operation |
| `consumed` | Triple has been used |
| `destroyed` | Triple is no longer usable |

The reservation and consumption procedures use conditional updates.

This prevents a triple from being reserved through the same database state transition more than once.

For distributed execution, the application must also use appropriate transaction isolation, locking, and idempotency controls.

### 11.4 Eligibility evaluation

The `evaluate_session_eligibility` function checks:

- Active participant count.
- Minimum threshold.
- Required approvals.
- Security approval.
- Governance approval.
- Failed protocol checks.
- Pending protocol checks.
- Permitted session states.

It returns an eligibility decision and an explanatory result.

The `authorize_output` procedure uses this evaluation before allowing output disclosure.

This makes output authorization a separate database governance operation rather than an automatic consequence of computation completion.

### 11.5 Audit records

The `audit_events` table stores:

- Session identifier.
- Actor identifier.
- Event type.
- Structured event details.
- Previous event hash.
- Current event hash.
- Event timestamp.

The schema provides fields for a hash-linked audit design.

It does not independently calculate or verify a cryptographic hash chain. The application must generate event hashes, verify chain continuity, and prevent unauthorized modification of audit records.

## 12. Security model and limitations

### 12.1 Threat considerations

A practical MPC deployment must consider:

- Compromised participant machines.
- Unauthorized participants.
- Network interception.
- Repeated preprocessing material.
- Maliciously malformed protocol messages.
- Colluding participants.
- Faulty random-number generation.
- Unauthorized output reconstruction.
- Inconsistent participant state.
- Denial-of-service attacks.
- Audit record manipulation.

### 12.2 Honest-but-curious and malicious participants

An honest-but-curious participant follows the protocol but attempts to learn additional information from received messages.

A malicious participant may deliberately deviate from the protocol, submit inconsistent shares, send malformed messages, or disrupt execution.

The implementations primarily demonstrate a passive-security-oriented arithmetic workflow.

They do not implement complete malicious-security protections.

A production implementation requires suitable consistency checks, authenticated messages, verifiable preprocessing, protocol-specific security proofs, and a defined collusion threshold.

### 12.3 Production cryptographic requirements

The educational implementations deliberately use a small prime field.

A production system must select cryptographic parameters based on the threat model and security requirements.

Other requirements include:

- Cryptographically secure distributed randomness.
- Secure distributed preprocessing.
- Authenticated and encrypted communication.
- Participant identity verification.
- Share encryption and key management.
- Replay protection.
- Secure deletion of temporary secrets.
- Side-channel analysis.
- Fault detection.
- Verifiable computation where required.
- Controlled output reconstruction.
- Independent security assessment.

The C++ standard-library random generator is not a production cryptographic random source.

The database's encrypted-share fields are storage representations, not an encryption implementation.

The local simulations also do not provide independent networked participants.

## 13. Performance considerations

For \(n\) participants and threshold \(t\), basic Shamir distribution produces \(n\) shares per secret.

The storage requirement is:

\[
O(n)
\]

Lagrange reconstruction using \(t\) shares requires:

\[
O(t^2)
\]

field operations in the straightforward implementation.

Secure addition requires one local addition per participant:

\[
O(n)
\]

Beaver multiplication requires:

- Local subtraction operations.
- Masked opening communication.
- Local multiplication and addition operations.
- One-time preprocessing material.

Its communication and computational costs depend on the number of participants, network architecture, field representation, and selected MPC protocol.

In production environments, communication latency can be a major performance cost.

Parallel computation, batching, preprocessing, and efficient message serialization can improve throughput.

The current implementations prioritize mathematical clarity and protocol lifecycle validation rather than throughput optimization.

## 14. Cross-implementation comparison

| Feature | Python | JavaScript | C++17 | Java 17 | PostgreSQL |
|---|---|---|---|---|---|
| Secret sharing | Yes | Yes | Yes | Yes | Stored representation |
| Reconstruction | Yes | Yes | Yes | Yes | Not implemented |
| Secure addition | Yes | Yes | Yes | Yes | Operation records |
| Beaver multiplication | Yes | Yes | Yes | Yes | Preprocessing lifecycle |
| Participant state | Yes | Yes | Yes | Yes | Yes |
| Event monitoring | Audit records | Event emitter | Audit records | Audit records | Audit table |
| Approval policy | Basic | Basic | Basic | Explicit service | Relational rules |
| Persistent records | JSON audit | JSON audit | In-memory | In-memory | Relational database |
| Output authorization | Session control | Session control | Session control | Policy enforcement | Stored procedure |

## 15. Execution and verification

The five files can be maintained independently.

| File | Runtime | Execution |
|---|---|---|
| Python | Python 3.10+ | `python secure_mpc.py` |
| JavaScript | Node.js 20+ | `node secure_mpc.js` |
| C++17 | C++17 compiler | `g++ -std=c++17 -O2 secure_mpc.cpp -o secure_mpc` followed by `./secure_mpc` |
| Java | Java 17 | `javac SecureMPC.java` followed by `java SecureMPC` |
| PostgreSQL | PostgreSQL 15+ | Execute the SQL script using `psql` |

The expected computational results are:

| Operation | Expected result |
|---|---:|
| Addition | 2,000 |
| Multiplication | 960,000 |
| Secret-sharing threshold | 2 |
| Number of parties | 3 |

The database script uses a transaction for its sample operations. It creates a separate persistent model and does not exchange actual cryptographic shares with the standalone programs.

## 16. Practical interpretation

Secure Multi-Party Computation is useful when multiple organizations need to perform joint analysis without pooling their original private datasets.

Potential applications include:

- Cross-institution financial risk calculations.
- Collaborative fraud detection.
- Privacy-preserving statistical analysis.
- Joint healthcare analytics.
- Confidential supply-chain calculations.
- Distributed intelligence analysis.
- Privacy-preserving business benchmarking.

The central engineering requirement is to maintain a clear boundary between private inputs, distributed shares, intermediate protocol messages, and authorized outputs.

A correct MPC deployment must protect not only the mathematical computation but also participant identities, communication channels, preprocessing material, execution state, and output disclosure.
