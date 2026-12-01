
# TLS Basics: Transport Layer Security

## 1. Introduction

Transport Layer Security (TLS) is a cryptographic protocol that protects communication between applications operating over an untrusted network.

TLS provides three primary security properties:

| Property | Meaning |
|---|---|
| Confidentiality | Prevents unauthorized parties from reading transmitted data |
| Integrity | Detects unauthorized modification of transmitted data |
| Authentication | Establishes the identity of communicating parties |

TLS is commonly used with HTTPS, secure APIs, email transport, database connections, and enterprise communication systems.

TLS operates above a reliable transport protocol such as TCP in conventional deployments. TLS 1.3 can also operate over UDP through QUIC, which integrates TLS 1.3 into its connection establishment.

TLS does not automatically make an application secure. Application authorization, input validation, access control, and secure session management remain necessary.

## 2. TLS Protocol Versions

TLS evolved from earlier SSL protocols. SSL is obsolete and must not be used in modern deployments.

| Protocol | Status | Technical significance |
|---|---|---|
| SSL 2.0 | Insecure | Obsolete |
| SSL 3.0 | Insecure | Vulnerable protocol |
| TLS 1.0 | Deprecated | Legacy protocol |
| TLS 1.1 | Deprecated | Legacy protocol |
| TLS 1.2 | Supported | Widely deployed secure protocol when configured correctly |
| TLS 1.3 | Preferred | Simplified handshake and stronger security defaults |

TLS 1.3 removes several legacy cryptographic mechanisms and requires modern authenticated encryption and ephemeral key exchange mechanisms.

The implementations use TLS 1.2 as the minimum compatibility baseline and TLS 1.3 as the preferred maximum.

A stricter deployment can require TLS 1.3 exclusively after verifying client compatibility.

## 3. TLS Architecture

A conventional TLS connection involves the following components:

- TLS client: Initiates a secure connection.
- TLS server: Responds to the client and presents its identity.
- Certificate: Contains a public key and identity information.
- Certificate Authority (CA): Issues and signs certificates.
- Cipher suite: Specifies cryptographic algorithms used for communication.
- Key exchange: Establishes shared cryptographic secrets.
- Record protocol: Protects application data after handshake completion.

### 3.1 Architecture diagram

Client Application

↓

TCP Connection

↓

TLS ClientHello

↓

TLS ServerHello

↓

Certificate and Authentication

↓

Authenticated Key Exchange

↓

Handshake Verification

↓

Encrypted Application Data

↓

TLS Connection Closure

The server and client establish cryptographic parameters before transmitting protected application data.

## 4. TLS Handshake

The TLS handshake establishes a secure communication session.

### 4.1 ClientHello

The client sends information including:

- Supported TLS versions.
- Supported cipher suites.
- Cryptographic key shares.
- Server Name Indication (SNI).
- Application-Layer Protocol Negotiation (ALPN).
- Other supported extensions.

SNI allows a client to identify the intended hostname during the handshake. This is important when multiple websites share an IP address.

SNI is ordinarily visible in conventional TLS connections unless additional mechanisms such as Encrypted ClientHello are used.

### 4.2 ServerHello

The server selects compatible cryptographic parameters and returns its response.

The negotiated parameters must satisfy the security requirements of both participants.

If there is no mutually supported protocol or cryptographic configuration, the handshake fails.

### 4.3 Certificate Authentication

The server provides its certificate chain.

The client evaluates:

- Certificate signature validity.
- Certificate issuer trust.
- Certificate validity dates.
- Certificate hostname.
- Subject Alternative Name (SAN).
- Certificate constraints.
- Revocation information according to the applicable validation policy.

A certificate issued by an untrusted CA must not automatically be accepted.

A certificate for `api.example.com` must not be accepted for an unrelated hostname merely because the certificate is otherwise valid.

### 4.4 Key Establishment

Modern TLS deployments use authenticated key exchange to establish shared secrets.

Ephemeral Diffie-Hellman mechanisms provide forward secrecy when correctly implemented.

TLS 1.3 commonly uses ephemeral elliptic-curve Diffie-Hellman key exchange.

The shared secrets are processed through a key derivation function to generate traffic encryption keys.

### 4.5 Finished Messages

Both participants verify the handshake transcript.

Successful verification confirms that the negotiated handshake has not been modified undetected.

### 4.6 Application Data

After handshake completion, application data is protected using the negotiated traffic keys and authenticated encryption.

TLS 1.3 encrypts application records using modern authenticated encryption algorithms.

## 5. Certificates and Public Key Infrastructure

A TLS certificate binds an identity to a public key through a digitally signed structure.

### 5.1 Certificate Components

| Component | Purpose |
|---|---|
| Subject | Certificate identity |
| Issuer | Entity that signed the certificate |
| Public key | Public cryptographic key |
| Serial number | Certificate identifier assigned by issuer |
| Validity period | Start and expiration dates |
| SAN | DNS names and other supported identities |
| Signature algorithm | Algorithm used for certificate signing |
| Fingerprint | Hash identifying the certificate |

### 5.2 Certificate Chain

A typical certificate chain is:

Root CA

↓

Intermediate CA

↓

Server Certificate

The client validates the certificate chain against its configured trust anchors.

A valid certificate signature does not independently establish that the certificate is appropriate for the requested hostname.

### 5.3 Certificate Validation

A reliable certificate validation process checks:

1. Certificate signature and chain.
2. Trusted certification authority.
3. Certificate validity period.
4. Requested hostname against SAN.
5. Certificate constraints and applicable key usage.
6. Revocation status according to the configured policy.

Certificate revocation can be checked using mechanisms such as:

- Certificate Revocation Lists (CRLs).
- Online Certificate Status Protocol (OCSP).
- OCSP stapling.

Revocation checking has operational limitations. Network failures, stale responses, and unavailable responders require explicit policy decisions.

### 5.4 Certificate Lifecycle

Certificate lifecycle management involves:

- Generation of private and public keys.
- Certificate Signing Request (CSR).
- Certificate issuance.
- Deployment.
- Expiration monitoring.
- Renewal.
- Revocation.
- Replacement.

Private keys must be protected from unauthorized access.

They should not be stored in source repositories, ordinary application logs, or unprotected configuration files.

## 6. Cipher Suites and Cryptographic Algorithms

A cipher suite defines cryptographic algorithms used by a TLS connection.

TLS 1.2 and TLS 1.3 use different cipher suite naming conventions and negotiation rules.

Examples of TLS 1.3 cipher suites include:

| Cipher suite | Encryption |
|---|---|
| TLS_AES_128_GCM_SHA256 | AES-128-GCM |
| TLS_AES_256_GCM_SHA384 | AES-256-GCM |
| TLS_CHACHA20_POLY1305_SHA256 | ChaCha20-Poly1305 |

### 6.1 Authenticated Encryption

Authenticated Encryption with Associated Data (AEAD) provides confidentiality and integrity together.

Examples include:

- AES-GCM.
- ChaCha20-Poly1305.

### 6.2 Forward Secrecy

Forward secrecy limits the impact of a later compromise of a server's long-term private authentication key.

With correctly implemented ephemeral key exchange, previously established session secrets cannot ordinarily be reconstructed solely from that long-term key.

### 6.3 Hash Functions

Cryptographic hash functions support handshake transcript processing and key derivation.

SHA-256 and SHA-384 are commonly used in TLS 1.3 cipher suites.

A hash function is not itself an encryption algorithm.

## 7. TLS 1.2 Versus TLS 1.3

| Feature | TLS 1.2 | TLS 1.3 |
|---|---|---|
| Handshake | More negotiation steps | Simplified |
| Cipher suites | Broader legacy options | Modern restricted set |
| Key exchange | Multiple mechanisms | Modern key exchange mechanisms |
| Forward secrecy | Depends on configuration | Ephemeral key exchange in standard certificate-based handshakes |
| Static RSA key exchange | Supported by legacy configurations | Removed |
| Session resumption | Supported | Supported |
| 0-RTT | Not supported | Supported with replay considerations |
| Compatibility | Broad | Requires modern clients |

TLS 1.3 reduces handshake latency in common connection-establishment scenarios.

Its 0-RTT capability allows certain early application data to be transmitted during resumed connections.

Early data can be replayed. Applications must avoid using it for operations where replay would cause harmful duplicate effects.

## 8. SNI, ALPN, and Session Resumption

### 8.1 Server Name Indication

SNI identifies the requested hostname during TLS negotiation.

A server can use this information to select an appropriate certificate.

### 8.2 Application-Layer Protocol Negotiation

ALPN allows the client and server to negotiate the application protocol.

Examples:

- `h2`: HTTP/2.
- `http/1.1`: HTTP/1.1.

ALPN negotiation does not independently establish application authorization.

### 8.3 Session Resumption

TLS supports session resumption to reduce the cost of establishing subsequent connections.

TLS 1.2 commonly uses session IDs and session tickets.

TLS 1.3 uses PSK-based resumption mechanisms.

Resumption ticket lifetimes, key rotation, and protection against ticket theft are important operational considerations.

## 9. Implementation Architecture

The five source files implement complementary views of TLS.

| File | Engineering perspective |
|---|---|
| Python | Handshake simulation, certificate validation, and live endpoint inspection |
| JavaScript | Event-driven connection monitoring and asynchronous error handling |
| C++17 | TLS security policy and endpoint governance engine |
| Java 17 | Enterprise domain modeling, immutable policy objects, and validation services |
| PostgreSQL | Relational certificate inventory, handshake telemetry, and compliance evaluation |

### 9.1 Python Implementation

The Python program defines:

- `TLSVersion`: Supported protocol versions.
- `HandshakeState`: Handshake lifecycle.
- `TLSConfig`: Security configuration.
- `Certificate`: Certificate metadata and validation.
- `TLSHandshake`: Handshake simulation.

The handshake simulation separates protocol negotiation, certificate validation, and key establishment.

The live endpoint inspector uses Python's standard `ssl` and `socket` libraries.

It creates a certificate-verifying client context and performs hostname validation.

The script supports two execution modes:

- Offline handshake simulation.
- Live TLS endpoint inspection.

The certificate simulator is deliberately simplified. It does not implement certificate signature verification, full SAN wildcard matching, or actual cryptographic key exchange. Those operations are delegated to the real TLS implementation during live inspection.

### 9.2 JavaScript Implementation

The JavaScript implementation uses Node.js event-driven networking.

Its principal components are:

- `TLSPolicy`
- `CertificateInspector`
- `TLSMonitor`
- `TLSHandshakeSimulator`

The monitor uses Promises and TLS socket events.

Connection lifecycle events include:

- Secure connection.
- Connection failure.
- Timeout.
- Connection cleanup.

The active socket collection allows outstanding connections to be terminated during shutdown.

The policy object is immutable after construction.

The live implementation delegates certificate-chain and hostname validation to Node.js TLS facilities.

The simulator demonstrates protocol negotiation without performing real cryptography.

### 9.3 C++17 Implementation

The C++ implementation emphasizes explicit domain modeling and policy evaluation.

Its components include:

- `Certificate`
- `TLSConfiguration`
- `HandshakeEngine`
- `Endpoint`
- `SecurityCheck`
- `SecurityPolicy`
- `GovernanceEngine`

The `HandshakeEngine` models the sequence of protocol negotiation and certificate verification.

The `GovernanceEngine` evaluates endpoint security requirements independently of the handshake simulation.

This distinction is important because a successful handshake does not necessarily establish compliance with every organizational security requirement.

The implementation uses STL sets, vectors, algorithms, enumerations, and exceptions.

It is a policy simulator rather than a production cryptographic TLS implementation.

### 9.4 Java 17 Implementation

The Java implementation adopts an enterprise-oriented architecture.

It uses records for immutable domain data:

- `TLSPolicy`
- `CertificateMetadata`
- `SecurityCheck`
- `Endpoint`
- `HandshakeEvent`

The `HandshakeService` manages handshake state transitions.

The `EndpointGovernanceService` evaluates policy violations and determines endpoint eligibility.

The `TLSClient` uses Java's standard JSSE implementation for actual TLS communication.

The live client enables:

- Certificate-chain verification.
- HTTPS hostname identification.
- SNI.
- ALPN.
- TLS 1.2 and TLS 1.3.

The simulation and live inspection are separate so that policy modeling is not confused with cryptographic protocol execution.

### 9.5 PostgreSQL Implementation

The database represents TLS security as an auditable enterprise workflow.

The principal relationship is:

Organizations

↓

TLS Policies

↓

TLS Endpoints

↓

Certificates

↓

Handshake Observations

↓

Security Checks

↓

Compliance Evaluation

The schema includes:

| Table | Responsibility |
|---|---|
| organizations | Organizational ownership |
| certificate_authorities | CA trust information |
| tls_policies | Security requirements |
| tls_endpoints | Registered network endpoints |
| certificates | Certificate inventory |
| handshake_observations | Connection outcomes |
| security_checks | Individual validation evidence |

The database uses:

- UUID primary keys.
- Foreign keys.
- Enumerated types.
- Check constraints.
- Partial indexes.
- JSON-independent relational evidence.
- PL/pgSQL functions.
- Triggers.
- Views.
- Common Table Expressions.

The `evaluate_endpoint()` function evaluates the latest handshake observation against the associated security policy.

The `endpoint_compliance` view exposes endpoint-level eligibility.

The certificate expiration report identifies active certificates and their remaining validity period.

The transactional example demonstrates certificate revocation and provides a savepoint for reversing the demonstration update.

The database is a compliance and monitoring model, not a replacement for a cryptographic TLS implementation.

## 10. Security Policy and Validation

TLS configuration must be evaluated as a complete security policy rather than as a single protocol-version setting.

A practical policy includes:

| Control | Required behavior |
|---|---|
| Protocol | TLS 1.2 minimum or TLS 1.3 where compatibility permits |
| Certificate trust | Reject untrusted certificate chains |
| Hostname verification | Verify the requested DNS identity |
| Validity | Reject certificates outside their validity period |
| Revocation | Apply an explicit revocation policy |
| Encryption | Use approved AEAD cipher suites |
| Key exchange | Prefer authenticated ephemeral key exchange |
| SNI | Supply the intended hostname |
| ALPN | Negotiate an approved application protocol |
| Private keys | Protect keys against unauthorized access |
| Monitoring | Record handshake outcomes and failures |

Disabling certificate verification creates a significant security risk.

Encrypted communication without proper authentication can still be vulnerable to man-in-the-middle attacks.

## 11. Common TLS Failure Conditions

| Failure | Cause | Operational response |
|---|---|---|
| Protocol version mismatch | No compatible TLS version | Align supported protocol versions |
| Untrusted certificate | Unknown CA | Verify the trust chain |
| Expired certificate | Validity period ended | Renew and deploy certificate |
| Hostname mismatch | SAN does not match requested hostname | Correct certificate or endpoint |
| Revoked certificate | Certificate revoked by issuer | Replace certificate |
| Cipher mismatch | No compatible cipher suite | Review cryptographic configuration |
| Handshake timeout | Network or server delay | Investigate connectivity and server load |
| Missing SNI | Incorrect hostname configuration | Configure SNI |
| ALPN mismatch | No acceptable application protocol | Align application protocol configuration |
| Incomplete certificate chain | Missing intermediate certificate | Configure the complete chain |

Error messages should provide enough information for troubleshooting without exposing private keys, session secrets, or sensitive authentication material.

## 12. Performance Considerations

TLS introduces computational and network overhead.

Important performance factors include:

- Handshake frequency.
- Certificate-chain size.
- Cryptographic algorithm selection.
- Key exchange operations.
- Session resumption.
- Connection pooling.
- Network latency.
- Hardware cryptographic acceleration.

Connection reuse can reduce repeated handshake costs.

Session resumption can reduce the computational cost of subsequent connections.

TLS termination at a load balancer can improve application-server efficiency, but the security of the connection between the load balancer and backend must also be evaluated.

## 13. Operational Monitoring

An enterprise TLS monitoring system should record:

- Endpoint hostname and port.
- Negotiated protocol.
- Cipher suite.
- ALPN protocol.
- Certificate fingerprint.
- Certificate issuer.
- Certificate expiration.
- Handshake result.
- Handshake duration.
- Validation failures.
- Revocation-check results.

Useful operational indicators include:

1. TLS handshake success rate.
2. Failed certificate validations.
3. Certificates expiring within 30 days.
4. Endpoints using deprecated protocols.
5. Endpoints with incomplete security evidence.
6. Average handshake duration.

Monitoring data should be protected through appropriate database access controls and retention policies.

## 14. Limitations of the Implementations

The implementations demonstrate different aspects of TLS but do not constitute a complete production security platform.

| Implementation | Limitation |
|---|---|
| Python simulator | Does not implement cryptographic handshake operations |
| JavaScript simulator | Models negotiation separately from real TLS |
| C++ program | Implements policy evaluation, not a TLS cryptographic stack |
| Java simulator | Uses synthetic certificate metadata for simulation |
| PostgreSQL model | Stores security observations but does not perform network certificate verification |

The actual endpoint inspection implementations delegate cryptographic operations to established TLS libraries.

The PostgreSQL model assumes that observations are supplied by a trusted monitoring process. A production deployment must authenticate that process, authorize database writes, and protect the integrity of collected evidence.

The sample SQL function checks certificate metadata and stored verification results. It does not independently verify X.509 signatures, retrieve CRLs, or query OCSP responders.

## 15. Practical Applications

TLS knowledge is relevant to:

- HTTPS website deployment.
- REST API security.
- Enterprise network communication.
- Secure database connectivity.
- Cloud infrastructure.
- Microservice communication.
- Reverse proxies.
- Load balancers.
- Identity and access management.
- Certificate lifecycle automation.
- Security compliance monitoring.

The key engineering distinction is between establishing an encrypted connection and establishing a properly authenticated, policy-compliant connection. Both are necessary for dependable TLS security.
