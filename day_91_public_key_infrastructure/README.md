# Public Key Infrastructure (PKI)

## 1. Introduction

Public Key Infrastructure is a framework of cryptographic technologies, certificate authorities, policies, operational procedures, and trust relationships used to establish and maintain digital identities.

PKI connects an identity to a public cryptographic key through a digitally signed certificate. A relying party can verify the certificate, establish whether its issuer is trusted, examine its validity period, and determine whether the certificate has been revoked.

PKI supports:

- Secure client-server communication.
- TLS certificate authentication.
- Mutual TLS authentication.
- Digital signatures.
- Code-signing verification.
- Secure email.
- Enterprise identity management.
- Device authentication.
- Public-key distribution.
- Certificate lifecycle governance.

The implementations in this project demonstrate certificate issuance, RSA key operations, issuer relationships, certificate validation, trust anchors, revocation, certificate inventories, audit events, and database-backed PKI administration.

## 2. PKI Architecture

A conventional hierarchical PKI uses a chain of certificate authorities.

    Root Certificate Authority
              |
              v
    Intermediate Certificate Authority
              |
              v
    Issuing Certificate Authority
              |
              v
       End-Entity Certificate
              |
              v
       Relying Party Validation

The Root CA is the trust anchor. Intermediate authorities receive their authority through certificates signed by their parent CA. An issuing CA creates end-entity certificates for servers, clients, applications, and other identities.

The certificate hierarchy separates trust management from routine certificate issuance.

A root private key is particularly sensitive. Organizations generally protect it through offline storage, hardware security modules, controlled ceremonies, and restricted administrative access.

## 3. Cryptographic Foundations

### 3.1 Public-key cryptography

Asymmetric cryptography uses two mathematically related keys:

| Key | Function |
|---|---|
| Private key | Used for signing or private-key operations |
| Public key | Distributed to parties that need verification or corresponding public-key operations |

The private key must remain confidential. The public key can be distributed through certificates.

RSA is one asymmetric cryptographic algorithm. Other commonly used algorithms include elliptic-curve cryptography and EdDSA.

### 3.2 Digital signatures

A digital signature provides cryptographic evidence that data was signed using the corresponding private key.

A simplified signing workflow is:

1. Calculate a cryptographic digest of the message.
2. Apply the signing algorithm using the private key.
3. Distribute the message and signature.
4. Verify the signature using the corresponding public key.

Signature verification establishes integrity and possession of the corresponding private key under the security assumptions of the algorithm.

A digital signature does not independently establish that the signer is a legitimate person or organization. Identity assurance depends on certificate issuance, identity verification, trust policy, and operational controls.

### 3.3 Cryptographic hashing

A cryptographic hash function maps arbitrary input to a fixed-length digest.

SHA-256 produces a 256-bit digest.

PKI uses hashing for:

- Certificate fingerprints.
- Digital-signature schemes.
- Certificate and key identification.
- Integrity checking.
- Audit correlation.

A fingerprint identifies a particular encoded public key or certificate representation. It does not establish trust by itself.

### 3.4 RSA

RSA is based on the mathematical difficulty of factoring large composite integers.

Its principal parameters include:

- `p` and `q`: large prime numbers.
- `n`: the modulus, calculated as `p × q`.
- `e`: public exponent.
- `d`: private exponent.

Modern RSA deployments use appropriately sized keys and secure signature padding, such as RSA-PSS.

The Python implementation uses a deliberately small educational RSA construction to demonstrate the relationship between signing and verification. It is not secure.

The JavaScript and Java implementations use real RSA key generation and SHA-256-based signatures through their standard cryptographic APIs.

The C++ implementation uses a deterministic demonstration digest to model signature-state transitions. It does not implement asymmetric cryptography.

These distinctions are important: a working certificate-management workflow does not automatically imply that its cryptographic operations are secure.

## 4. Certificates

A digital certificate binds a subject identity to a public key and contains information needed to evaluate its use and trust.

An X.509 certificate normally contains:

| Field | Purpose |
|---|---|
| Version | X.509 certificate format version |
| Serial number | Issuer-assigned certificate identifier |
| Issuer | Identity of the issuing CA |
| Subject | Identity represented by the certificate |
| Subject public key | Public-key information |
| Not Before | Start of certificate validity |
| Not After | End of certificate validity |
| Signature algorithm | Algorithm used by the issuer |
| Signature | Issuer's digital signature |
| Basic Constraints | Identifies CA certificates and path-length constraints |
| Key Usage | Restricts permitted cryptographic operations |
| Extended Key Usage | Restricts application purposes |
| Subject Alternative Name | Identifies DNS names, IP addresses, or other identities |

The implementations represent certificates as structured application objects. They demonstrate important certificate attributes but do not all create standards-compliant X.509 certificate files.

### 4.1 Certificate types

The project models several certificate categories.

| Type | Function |
|---|---|
| Root CA | Establishes a trust anchor |
| Intermediate CA | Delegates certificate issuance authority |
| Server | Identifies a server endpoint |
| Client | Identifies a client application or system |
| Code Signing | Identifies a software publisher |
| Email | Supports email identity and related cryptographic operations |

A CA certificate and an end-entity certificate have different privileges.

A CA certificate may authorize certificate issuance. An end-entity certificate generally identifies a particular service, user, or application.

## 5. Certificate Authority Operations

A Certificate Authority is responsible for issuing and managing certificates under defined policies.

Its major responsibilities include:

- Identity verification.
- Certificate issuance.
- Certificate signing.
- Certificate renewal.
- Certificate revocation.
- Certificate-status publication.
- Audit and record retention.
- Key protection.
- Policy enforcement.

### 5.1 Root CA

A root CA is normally self-signed and independently configured as a trust anchor.

Self-signing does not make a root certificate trusted automatically. Trust is established when a relying party or operating environment explicitly accepts that root.

### 5.2 Intermediate CA

An intermediate CA receives a certificate signed by a parent CA.

It allows organizations to separate root-key protection from operational certificate issuance.

An intermediate CA must satisfy the constraints imposed by its parent.

### 5.3 End-entity issuance

An end-entity certificate is issued to an identity such as:

- `payments.example.org`
- `api.example.org`
- `service-client-01`

The CA signs the certificate data with its private key.

The resulting certificate contains the subject public key and issuer signature.

The subject retains the corresponding private key separately.

## 6. Certificate Lifecycle

A certificate lifecycle generally follows this sequence:

    Identity Registration
            |
            v
       Key Generation
            |
            v
      Certificate Request
            |
            v
       Identity Validation
            |
            v
       Certificate Issuance
            |
            v
       Certificate Deployment
            |
            v
       Certificate Monitoring
            |
       +----+----+
       |         |
       v         v
     Renewal   Revocation
       |         |
       v         v
     Active    Invalidated

A certificate may also expire naturally when its validity period ends.

The Python, JavaScript, and Java programs demonstrate certificate issuance and revocation. The C++ program provides a governance-oriented lifecycle simulation. PostgreSQL persists certificate records and operational events.

### 6.1 Certificate validity

The validity period is defined by two timestamps:

- `notBefore`
- `notAfter`

A certificate must not be accepted before its validity begins or after its expiration.

Validation must also consider revocation, issuer trust, certificate purpose, and cryptographic signature verification.

Expiration and revocation are different conditions:

- Expiration occurs when the certificate validity period ends.
- Revocation is an explicit action taken before or during the certificate's remaining validity period.

## 7. Certificate Chain Validation

Certificate-chain validation determines whether an end-entity certificate can be linked to a trusted certificate authority through a valid chain.

A typical validation process includes:

1. Identify the certificate issuer.
2. Locate the issuer certificate.
3. Verify the certificate signature.
4. Check certificate validity dates.
5. Evaluate CA constraints.
6. Check key usage and extended key usage.
7. Evaluate name constraints where applicable.
8. Check certificate revocation status.
9. Continue toward a configured trust anchor.
10. Apply the relying party's certificate policy.

A successful signature check is not sufficient to establish a trusted chain.

A certificate can have a mathematically valid signature and still be rejected because:

- Its issuer is not trusted.
- The certificate has expired.
- The certificate has been revoked.
- Its intended usage is incorrect.
- A CA constraint is violated.
- The subject identity does not match the requested service.
- The chain cannot be completed.

The current examples concentrate on direct root-issuer validation. Full intermediate-chain construction and validation require additional processing.

## 8. Trust Anchors

A trust anchor is an explicitly trusted starting point for certificate-path validation.

Trust anchors may be maintained through:

- Operating-system certificate stores.
- Browser trust stores.
- Enterprise certificate stores.
- Application-specific trust stores.
- Managed device configurations.

The JavaScript and Java implementations use explicit trust-store objects.

The C++ implementation maintains a collection of trusted root CA references.

The PostgreSQL implementation maintains a `trust_anchors` table with purpose restrictions and activation information.

Trust should be established through controlled administration rather than accepting arbitrary certificates presented by remote systems.

## 9. Certificate Revocation

Certificate revocation invalidates a certificate before its natural expiration.

Typical revocation reasons include:

| Reason | Meaning |
|---|---|
| KEY_COMPROMISE | Subject private key may have been exposed |
| CA_COMPROMISE | Issuing CA key may have been compromised |
| SUPERSEDED | Certificate replaced by another certificate |
| AFFILIATION_CHANGED | Subject's organizational relationship changed |
| CESSATION_OF_OPERATION | Subject no longer requires the certificate |
| PRIVILEGE_WITHDRAWN | Certificate privileges have been withdrawn |

Revocation is especially important when private keys are compromised.

The CA must record the certificate identifier, revocation time, reason, and administrative actor.

The implementations maintain revocation records and reject certificates that have been revoked.

## 10. CRL and OCSP

Certificate Revocation Lists and Online Certificate Status Protocol are two approaches to distributing certificate-status information.

### 10.1 Certificate Revocation List

A CRL is a digitally signed list published by a CA.

It contains certificates that the CA has revoked.

Important CRL fields include:

- Issuer identity.
- CRL number.
- This Update.
- Next Update.
- Revoked certificate serial numbers.
- Revocation dates.
- Revocation reasons.
- Digital signature.

CRLs allow relying parties to retrieve and examine revocation information.

A major limitation is that clients must obtain and process updated lists. Large CRLs may also increase distribution and processing costs.

### 10.2 Online Certificate Status Protocol

OCSP provides an online mechanism for requesting certificate-status information.

A relying party sends a certificate identifier to an OCSP responder and receives a signed response.

Common status values are:

- Good.
- Revoked.
- Unknown.

OCSP responses have their own validity periods. Cached responses can become stale, so relying parties must enforce freshness policies.

The PostgreSQL model includes `certificate_revocation_lists` and `ocsp_responses` tables.

These tables demonstrate status storage and publication metadata. Actual CRL and OCSP cryptographic response construction and verification belong in the cryptographic application layer.

## 11. Certificate Policies and Constraints

Certificate validation must consider restrictions that determine how a certificate can be used.

### 11.1 Basic Constraints

Basic Constraints indicate whether a certificate belongs to a CA.

The `CA` flag distinguishes CA certificates from ordinary end-entity certificates.

The path-length constraint limits the number of subordinate CA certificates permitted in a certification path.

### 11.2 Key Usage

Key Usage specifies permitted cryptographic operations.

Examples include:

- Digital Signature.
- Key Encipherment.
- Key Agreement.
- Certificate Signing.
- CRL Signing.

### 11.3 Extended Key Usage

Extended Key Usage specifies application-level purposes.

Examples include:

- TLS Web Server Authentication.
- TLS Web Client Authentication.
- Code Signing.
- Email Protection.

A certificate should not be accepted for an unrelated purpose merely because its signature is valid.

## 12. Python Implementation

The Python file provides a self-contained educational PKI simulation.

### Implemented components

| Component | Responsibility |
|---|---|
| `RSAKeyPair` | Demonstrates RSA signing and verification |
| `Certificate` | Represents certificate identity and validity |
| `CertificateAuthority` | Creates CA certificates and issues end-entity certificates |
| `PKIValidator` | Checks issuer, validity, trust, and signatures |
| `CertificateRegistry` | Maintains certificate inventory and audit events |
| `CertificateStatus` | Defines certificate lifecycle states |
| `CertificateType` | Distinguishes CA and end-entity certificates |

### Important implementation decisions

The RSA implementation uses modular arithmetic and small randomly selected primes. It is intended to demonstrate public-key mathematics and must not be used for security-sensitive operations.

The certificate is represented by a dataclass. Its unsigned data is serialized deterministically before signing.

The CA maintains dictionaries for issued certificates and revocation records. This allows efficient average-case lookup by serial number.

The validator rejects expired, revoked, incorrectly issued, and untrusted certificates.

The registry maintains an audit history and certificate statistics.

The implementation also demonstrates error handling for duplicate records and invalid lifecycle operations.

### Execution

Requirements:

- Python 3.10 or later.
- Standard library only.

Run the script directly with Python.

## 13. JavaScript Implementation

The JavaScript implementation uses Node.js cryptographic facilities and event-driven certificate management.

### Implemented components

| Component | Responsibility |
|---|---|
| `Certificate` | Represents certificate metadata |
| `CertificateAuthority` | Issues, signs, and revokes certificates |
| `TrustStore` | Maintains configured trust anchors |
| `CertificateValidator` | Evaluates certificate validity |
| `CertificateRegistry` | Maintains inventory and audit events |
| `EventEmitter` | Publishes issuance and revocation events |

### Cryptographic operations

The implementation uses:

- `crypto.generateKeyPairSync()` for RSA key generation.
- `crypto.sign()` for digital signatures.
- `crypto.verify()` for signature verification.
- `crypto.createHash()` for SHA-256 fingerprints.
- `crypto.randomUUID()` for unique record identifiers.

RSA uses a 2048-bit modulus in the example.

### Event-driven behavior

The CA publishes events when certificates are issued or revoked.

The registry independently records audit events.

This separation allows other services to subscribe to lifecycle events without directly modifying CA internals.

The batch-validation operation uses promises and `Promise.allSettled()`.

Each certificate is evaluated independently, so a failed validation does not prevent the remaining certificates from being processed.

### Execution

Requirements:

- Node.js 18 or later.
- No external npm dependencies.

Run the file using Node.js.

## 14. C++17 Implementation

The C++ implementation concentrates on repository-style governance of PKI resources, certificate inventory, trust decisions, and lifecycle validation.

### Implemented components

| Component | Responsibility |
|---|---|
| `Certificate` | Stores certificate metadata |
| `CertificateAuthority` | Models CA issuance and revocation |
| `TrustStore` | Maintains trusted root authorities |
| `CertificateValidator` | Evaluates certificate eligibility |
| `CertificateInventory` | Stores and retrieves certificates |
| `DigitalSignatureDemo` | Demonstrates integrity-state evaluation |

The program uses:

- Enumerations for certificate and revocation types.
- Structures for certificate records.
- Maps for indexed certificate storage.
- Optional values for path-length constraints.
- Shared pointers for parent CA relationships.
- Exceptions for invalid operations.
- STL algorithms and containers for data management.

The demonstration digest is a non-cryptographic FNV-1a construction. The signature demonstration uses a shared identifier to simulate verification behavior.

It must not be interpreted as RSA or secure digital-signature functionality.

### Execution

Compile with a C++17-compatible compiler.

The implementation requires no third-party libraries.

## 15. Java 17 Implementation

The Java implementation provides an enterprise-oriented PKI domain model using Java Cryptography Architecture.

### Implemented components

| Component | Responsibility |
|---|---|
| `Certificate` | Immutable certificate representation |
| `CertificateAuthority` | CA lifecycle and issuance |
| `CryptoService` | RSA signatures and SHA-256 fingerprints |
| `TrustStore` | Trusted-root management |
| `ValidationService` | Certificate eligibility evaluation |
| `CertificateInventory` | Certificate records and audit events |
| `KeyMaterial` | Public and private key representation |
| `RevocationRecord` | Revocation metadata |
| `AuditEvent` | Administrative event record |

### Enterprise design decisions

The implementation uses records for immutable supporting data structures.

The certificate class stores final fields and returns defensive copies of signature bytes.

Concurrent maps support concurrent certificate lookups and lifecycle operations.

`putIfAbsent()` prevents duplicate revocation and inventory entries.

The cryptographic service uses RSA and SHA256withRSA.

The validation service separates certificate-state evaluation from the trust-store lookup.

### Execution

Requirements:

- Java 17.
- Standard JDK cryptographic providers.
- No third-party dependencies.

The source file can be compiled and executed as a standalone Java application.

## 16. PostgreSQL Implementation

The PostgreSQL script provides a relational model for an enterprise PKI management system.

### Database entities

| Table | Purpose |
|---|---|
| `certificate_authorities` | CA identities and hierarchy |
| `certificates` | Issued certificate inventory |
| `trust_anchors` | Explicit trust configuration |
| `certificate_revocations` | Revocation decisions |
| `certificate_revocation_lists` | CRL publication records |
| `ocsp_responses` | Certificate-status response records |
| `certificate_validation_events` | Validation history |
| `digital_signature_events` | Signature verification history |
| `pki_audit_events` | Administrative audit history |

### Relational structure

    certificate_authorities
             |
             +------ certificates
             |           |
             |           +------ certificate_revocations
             |           |
             |           +------ certificate_validation_events
             |           |
             |           +------ digital_signature_events
             |           |
             |           +------ ocsp_responses
             |
             +------ trust_anchors
             |
             +------ certificate_revocation_lists

The CA hierarchy is represented using a self-referencing foreign key.

Each certificate references its issuing CA.

A certificate can have at most one revocation record in this model.

### Integrity constraints

The database uses:

- Primary keys.
- Foreign keys.
- Unique serial numbers.
- Unique public-key fingerprints for CA records.
- Certificate validity checks.
- Minimum key-size constraints.
- CA path-length constraints.
- Valid CRL publication periods.
- Revocation actor validation.

Triggers enforce important relationships between parent CAs and subordinate CAs.

Certificate issuance checks that the issuer is active and that the issued certificate does not outlive its issuer.

Revocation triggers synchronize the certificate status and create audit records.

### Functions and procedures

`get_certificate_status()` evaluates stored certificate status and validity timestamps.

`validate_certificate_metadata()` performs database-level eligibility checks and records the outcome.

`publish_crl()` creates a new CRL publication record and calculates its sequence number and revocation count.

These database routines do not perform cryptographic signature verification. That responsibility remains with the application cryptographic layer.

### Indexing

Indexes support common operational queries:

- Certificate lookup by serial number.
- Issuer-based certificate retrieval.
- Certificate expiration monitoring.
- Revocation reporting.
- Trust-anchor lookup.
- Validation-history retrieval.
- Failed-signature investigation.
- Audit-event analysis.

Partial indexes reduce the index size for selected operational queries.

A GIN index supports searching structured audit-event JSONB values.

### Transaction handling

The SQL script uses a transaction to keep its schema creation and demonstration records consistent.

The revocation example demonstrates transactional processing and trigger-driven updates.

## 17. Distinction Between PKI Components

Several PKI mechanisms are related but perform different functions.

| Component | Main responsibility |
|---|---|
| Cryptographic key pair | Enables asymmetric cryptographic operations |
| Digital signature | Provides cryptographic integrity and signer-key evidence |
| Certificate | Associates an identity with a public key |
| Certificate Authority | Issues and signs certificates |
| Root CA | Establishes a trust anchor |
| Intermediate CA | Delegates certificate issuance |
| Trust store | Defines accepted trust anchors |
| Certificate validation | Determines whether a certificate can be accepted |
| CRL | Distributes certificate revocation information |
| OCSP | Provides online certificate-status information |
| Certificate policy | Defines acceptable issuance and usage conditions |
| Audit system | Records administrative and validation activity |

A digital signature is not a certificate.

A certificate is not a trust anchor.

A certificate authority does not automatically become trusted merely because it issues a valid signature.

A certificate can be correctly signed but still fail certificate-path validation.

## 18. Security Considerations

A production PKI requires substantially more than certificate metadata management.

### Private-key protection

Private keys must be protected against unauthorized access and extraction.

Appropriate controls include:

- Hardware Security Modules.
- Secure key storage.
- Restricted administrative privileges.
- Key rotation.
- Backup and recovery policies.
- Separation of duties.
- Audited key-generation ceremonies.

### Certificate issuance controls

Issuance must require identity verification and authorization.

A CA must not issue certificates solely because a requester supplies a public key and a subject name.

### Revocation availability

Revocation information must be distributed reliably.

Relying parties need explicit policies for unavailable or stale CRL and OCSP responses.

### Algorithm governance

Cryptographic algorithms and key sizes must follow current security policy.

Deprecated algorithms must be removed from issuance and verification workflows.

### Certificate monitoring

Organizations should monitor:

- Upcoming expirations.
- Unexpected certificates.
- Unauthorized CA creation.
- Duplicate certificate identifiers.
- Unexpected public-key reuse.
- Revocation events.
- Failed validation attempts.
- Compromised issuer keys.

### Audit protection

Audit records should be protected against unauthorized modification.

Production environments may require centralized logging, tamper-evident storage, access separation, and controlled retention.

## 19. Operational Failure Scenarios

| Scenario | Expected handling |
|---|---|
| Expired certificate | Reject |
| Revoked certificate | Reject |
| Unknown issuer | Reject |
| Invalid signature | Reject |
| Missing trust anchor | Reject |
| Invalid certificate purpose | Reject |
| CA key compromise | Revoke or distrust affected CA certificates and assess descendants |
| Expired intermediate CA | Reject affected chain |
| Duplicate serial number | Reject issuance |
| Unavailable OCSP responder | Apply explicit revocation-checking policy |
| Stale CRL | Obtain fresh status information or apply configured failure policy |
| Private-key loss | Follow controlled recovery or reissuance procedures |
| Certificate-name mismatch | Reject service authentication |

## 20. Implementation Limitations

The implementations are educational domain models rather than complete interoperable PKI products.

| Implementation | Main limitation |
|---|---|
| Python | Small educational RSA parameters; no X.509 encoding |
| JavaScript | Real RSA signatures, but application-level certificates rather than X.509 |
| C++17 | Non-cryptographic signature simulation |
| Java 17 | Real RSA signatures, but application-level certificates rather than X.509 |
| PostgreSQL | Stores PKI records and validation outcomes but does not perform cryptographic verification |

A production-grade implementation must support full X.509 certificate construction and parsing, certification-path validation, Basic Constraints, Name Constraints, Key Usage, Extended Key Usage, certificate policies, hostname verification, and revocation processing.

It should also support secure private-key storage, HSM integration, key rollover, CA recovery, certificate transparency where applicable, and controlled trust-store distribution.

## 21. Practical PKI Workflow

A representative enterprise deployment follows this sequence:

1. Establish a root CA and protect its private key.
2. Create intermediate issuing authorities.
3. Configure certificate issuance policies.
4. Generate subject key pairs.
5. Verify requester identity and authorization.
6. Create and sign certificate requests.
7. Issue certificates with appropriate extensions.
8. Distribute certificates and corresponding public-key information.
9. Configure relying parties with trusted root certificates.
10. Validate certificate chains during authentication.
11. Monitor validity and certificate usage.
12. Renew certificates before expiration.
13. Revoke compromised or unauthorized certificates.
14. Publish updated CRLs and OCSP responses.
15. Preserve administrative and validation audit records.

The central PKI security property is the controlled relationship between identity, public key, certificate issuer, trust anchor, and validation policy. Each relationship must be independently verified before a certificate is accepted.
