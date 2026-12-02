# How a Secure Website Connection Works

## 1. Introduction

A secure website connection protects communication between a web browser and a web server through HTTPS (Hypertext Transfer Protocol Secure).

HTTPS combines HTTP with TLS (Transport Layer Security). TLS provides encryption, authentication and message integrity.

When a user visits `https://www.example.com`, the browser must establish a trusted connection before exchanging protected application data.

A secure connection addresses three fundamental security requirements:

| Security property | Purpose |
|---|---|
| Confidentiality | Prevents unauthorized parties from reading transmitted information. |
| Integrity | Detects unauthorized modification of transmitted information. |
| Authentication | Verifies the identity of the server. |

HTTPS does not automatically establish that a website is honest, that its content is safe, or that its application has no vulnerabilities. It protects the communication channel.

## 2. Architecture of a Secure Website Connection

A typical HTTPS connection involves several independent mechanisms.

    User
      |
      v
    Web Browser
      |
      v
    URL and HTTPS Interpretation
      |
      v
    DNS Resolution
      |
      v
    TCP Connection
      |
      v
    TLS Handshake
      |
      +---- Protocol Negotiation
      |
      +---- Cipher Suite Selection
      |
      +---- Server Certificate
      |
      +---- Certificate Validation
      |
      +---- Key Exchange
      |
      +---- Traffic Key Establishment
      |
      v
    Encrypted HTTP Communication
      |
      v
    Web Server

The browser and server perform different responsibilities.

The browser validates the server identity and negotiates acceptable security parameters. The server demonstrates possession of the private key associated with its certificate and participates in establishing shared traffic keys.

## 3. DNS Resolution

DNS stands for Domain Name System.

A user enters a hostname rather than a numerical IP address. DNS resolves that hostname into an address that the browser can use to establish a network connection.

For example:

| Input | Example |
|---|---|
| Website | `www.example.com` |
| IPv4 address | `93.184.216.34` |
| Transport port | `443` |
| Protocol | HTTPS |

DNS resolution does not itself establish encryption or authenticate the website.

An attacker may attempt DNS manipulation to redirect a user to an unintended destination. DNSSEC can provide authentication of DNS data, while encrypted DNS transports can protect DNS queries from certain forms of observation and manipulation.

These mechanisms complement TLS rather than replace certificate verification.

## 4. TCP Connection Establishment

Traditional HTTPS over HTTP/1.1 and HTTP/2 generally uses TCP.

TCP establishes a reliable transport connection using a three-way handshake.

    Client                 Server
       |                      |
       |------ SYN ---------->|
       |                      |
       |<----- SYN-ACK -------|
       |                      |
       |------ ACK ---------->|
       |                      |
       |   TCP Established    |

The three stages are:

1. SYN: The client requests a TCP connection.
2. SYN-ACK: The server acknowledges the request.
3. ACK: The client acknowledges the server response.

The TCP connection provides reliable, ordered byte delivery.

TCP does not encrypt the transmitted data. Encryption is established by TLS.

HTTP/3 uses QUIC over UDP and integrates TLS 1.3 into its connection establishment. It does not use the traditional TCP handshake described above.

## 5. TLS and Its Responsibilities

TLS is the security protocol responsible for protecting application communication.

The commonly deployed versions are TLS 1.2 and TLS 1.3.

| Feature | TLS 1.2 | TLS 1.3 |
|---|---|---|
| Security design | Earlier TLS architecture | Revised and simplified handshake |
| Full handshake | Generally more network round trips | Generally fewer network round trips |
| Cipher selection | Broader historical cipher support | Restricted modern cipher design |
| Key exchange | Supports multiple historical mechanisms | Requires modern key establishment |
| Static RSA key exchange | Supported historically | Removed |
| Authenticated encryption | Supported | Required |
| Forward secrecy | Depends on selected key exchange | Provided by standard certificate-based full handshakes |

TLS 1.3 reduces handshake complexity and removes several outdated cryptographic mechanisms.

TLS 1.2 remains supported in many production environments, but its cipher configuration must be carefully restricted.

## 6. TLS Handshake

The TLS handshake establishes the security parameters required for protected communication.

### 6.1 ClientHello

The client begins the handshake by sending a ClientHello message.

It contains information such as:

- Supported TLS versions.
- Supported cipher suites.
- Cryptographic groups.
- Key-share information.
- Random values.
- Server Name Indication (SNI).
- Supported protocol extensions.
- Application-Layer Protocol Negotiation (ALPN) information.

SNI allows a client to indicate the hostname it wants to reach during TLS negotiation. This is useful when multiple websites share the same IP address.

### 6.2 ServerHello

The server responds with ServerHello.

It selects compatible parameters, including:

- TLS protocol version.
- Cipher suite.
- Cryptographic key share.

If the client and server cannot agree on acceptable security parameters, the handshake fails.

### 6.3 Certificate Transmission

The server sends its certificate chain.

The certificate identifies the website and contains its public key and identity information.

The chain generally contains:

    Website Certificate
          |
          v
    Intermediate CA Certificate
          |
          v
    Trusted Root CA Certificate

The root certificate is generally present in the browser or operating system trust store.

The server does not send its private key.

### 6.4 Certificate Verification

The browser checks whether the certificate can be trusted.

Important validation criteria include:

- Certificate-chain signatures.
- Trusted certificate authority.
- Certificate validity dates.
- Hostname matching.
- Subject Alternative Name (SAN).
- Key usage and extended key usage.
- Certificate revocation information where applicable.
- Applicable cryptographic security requirements.

Hostname verification is essential.

For example, a certificate issued for `shop.example.com` must not automatically be accepted for `bank.example.com`.

Modern browsers rely on Subject Alternative Name entries for hostname verification.

Wildcard certificates can cover certain subdomains, but a wildcard such as `*.example.com` does not automatically cover the root hostname `example.com` or deeper subdomains such as `shop.eu.example.com`.

A certificate that is expired, untrusted, revoked, or issued for another hostname must not be treated as valid.

### 6.5 Key Exchange

The client and server establish shared cryptographic secrets.

TLS 1.3 commonly uses ephemeral Diffie-Hellman key exchange, such as ECDHE.

The parties exchange public key-share information and independently calculate a shared secret.

The shared secret is not transmitted directly over the network.

The TLS key schedule derives cryptographic traffic secrets using HKDF (HMAC-based Key Derivation Function).

This process separates key establishment from subsequent application-data encryption.

### 6.6 Finished Messages

The handshake includes Finished messages.

These messages authenticate the handshake transcript using keys derived during negotiation.

Successful verification demonstrates that both parties have derived consistent handshake secrets and that the negotiated handshake has not been modified undetected.

After the required handshake processing, application communication can begin.

## 7. Encryption and Cipher Suites

A cipher suite describes cryptographic algorithms used to protect communication.

Modern TLS cipher suites use authenticated encryption with associated data (AEAD).

Examples include:

| Cipher suite | Protocol | Encryption mechanism |
|---|---|---|
| `TLS_AES_128_GCM_SHA256` | TLS 1.3 | AES-128-GCM |
| `TLS_AES_256_GCM_SHA384` | TLS 1.3 | AES-256-GCM |
| `TLS_CHACHA20_POLY1305_SHA256` | TLS 1.3 | ChaCha20-Poly1305 |
| `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` | TLS 1.2 | ECDHE and AES-256-GCM |

AES is a symmetric encryption algorithm.

Symmetric encryption uses the same secret key for encryption and decryption.

GCM and Poly1305 provide authenticated encryption, protecting confidentiality and integrity.

The SHA-256 and SHA-384 components identify hash functions used in relevant TLS cryptographic operations.

An important distinction exists between asymmetric and symmetric cryptography:

| Asymmetric cryptography | Symmetric cryptography |
|---|---|
| Uses public and private keys | Uses shared secret keys |
| Supports authentication and key establishment | Efficiently protects large amounts of data |
| Used in certificate-based authentication and digital signatures | Used for application traffic encryption |

Modern TLS uses asymmetric cryptographic mechanisms during authentication and key establishment, then symmetric traffic keys for application data.

## 8. Forward Secrecy

Forward secrecy protects previously established sessions against certain future private-key compromises.

With ephemeral Diffie-Hellman key exchange, session secrets are independently established using temporary key material.

If a server's long-term certificate private key is compromised later, previously recorded sessions cannot ordinarily be decrypted merely using that certificate private key.

Forward secrecy depends on appropriate ephemeral key exchange and secure handling of session secrets.

It does not protect against an attacker who has already compromised an endpoint or obtained the relevant session traffic keys.

## 9. HTTPS Application Data

After TLS establishment, HTTP messages are carried inside protected TLS records.

An application request might contain:

    GET /account HTTP/1.1
    Host: www.example.com
    Accept: application/json

The TLS layer protects the HTTP data before transmission.

The receiver authenticates and decrypts the protected records before processing the HTTP message.

This protection applies to:

- Login credentials.
- Session cookies.
- Personal information.
- API requests.
- Payment information.
- Application responses.

HTTPS does not prevent all metadata observation.

An observer may still learn information such as IP addresses, connection timing and traffic volume. DNS information and some handshake metadata may also be visible depending on the protocol and deployment.

## 10. Python Implementation

The Python implementation models the TLS lifecycle and also provides an optional live HTTPS inspection mechanism.

### Implemented components

| Component | Responsibility |
|---|---|
| `ConnectionState` | Represents connection lifecycle states. |
| `TLSVersion` | Defines supported protocol versions. |
| `Certificate` | Stores certificate identity and validity attributes. |
| `SecurityPolicy` | Defines minimum TLS and permitted cipher suites. |
| `Connection` | Tracks connection state and events. |
| `TLSHandshakeSimulator` | Evaluates a simulated handshake. |
| `Certificate.validate()` | Checks trust, hostname, dates and key usage. |
| `inspect_live_https()` | Establishes an actual verified TLS connection. |

### Simulation workflow

    NEW
     |
     v
    DNS_RESOLVED
     |
     v
    TCP_CONNECTED
     |
     v
    TLS_NEGOTIATING
     |
     v
    CERTIFICATE_VERIFIED
     |
     v
    SECURE

Any failed validation results in a rejected connection.

The simulator supports hostname matching, certificate validity checks, TLS-version selection and cipher-suite restrictions.

### Live inspection

The `inspect_live_https()` function uses Python's `ssl` and `socket` standard-library modules.

It:

- Resolves the hostname.
- Establishes a TCP connection.
- Uses the operating-system certificate trust store.
- Enforces certificate validation.
- Checks the requested hostname.
- Negotiates TLS.
- Retrieves the peer certificate.
- Calculates its SHA-256 fingerprint.
- Sends an HTTP HEAD request.

The connection does not disable certificate verification.

Example execution:

`python secure_connection.py`

Live inspection:

`python secure_connection.py --live example.com`

The live inspection depends on network availability, DNS resolution and the target server's response.

## 11. JavaScript Implementation

The JavaScript implementation adopts an event-driven architecture using Node.js.

### Main components

| Component | Purpose |
|---|---|
| `SecurityPolicy` | Defines protocol and response-size restrictions. |
| `SecureConnection` | Manages the connection lifecycle. |
| `EventEmitter` | Publishes connection state changes. |
| `dns.lookup()` | Resolves the hostname. |
| `tls.connect()` | Establishes a verified TLS socket. |
| `https.request()` | Performs an HTTPS application request. |
| `crypto.createHash()` | Calculates the certificate fingerprint. |

The implementation uses asynchronous operations and Promises.

This avoids blocking the JavaScript event loop while DNS and network operations are pending.

### Event-driven lifecycle

    DNS Lookup
       |
       v
    DNS_RESOLVED
       |
       v
    TCP_CONNECTED
       |
       v
    TLS_NEGOTIATING
       |
       v
    VERIFIED
       |
       v
    SECURE
       |
       v
    HTTPS Request

The event system records successful transitions and failures.

The implementation enforces response-size limits and network timeouts.

Certificate verification is enabled using `rejectUnauthorized: true`.

### Execution

`node secure_connection.js`

Specify a hostname:

`node secure_connection.js example.com`

The connection and HTTP request are separate operations. The first establishes and inspects a TLS session; the second creates a verified HTTPS request using Node.js's HTTPS implementation.

## 12. C++17 Implementation

The C++17 program provides a repository-independent security policy engine for evaluating connection eligibility.

Its domain model includes:

- `TLSVersion`
- `ConnectionState`
- `CipherMode`
- `FailureCode`
- `Certificate`
- `SecurityPolicy`
- `ConnectionRequest`
- `ConnectionReport`

### Certificate validation

The `CertificateValidator` checks:

- Certificate trust.
- Validity period.
- Subject Alternative Name matching.
- Digital-signature key usage.
- Server-authentication usage.

### Connection engine

`ConnectionEngine` evaluates a connection request against a security policy.

It performs:

1. Hostname validation.
2. DNS availability evaluation.
3. TCP availability evaluation.
4. TLS version negotiation.
5. Cipher-suite selection.
6. Ephemeral key-exchange prerequisite checks.
7. Certificate validation.
8. Secure-session state transition.

The engine uses STL containers and optional values to represent negotiated parameters that may not exist after a failed handshake.

### Failure scenarios

The program evaluates:

| Scenario | Expected outcome |
|---|---|
| Valid certificate | Accepted |
| Untrusted certificate | Rejected |
| Expired certificate | Rejected |
| Unsupported TLS version | Rejected |
| Weak cipher suite | Rejected |
| DNS failure | Rejected |

The implementation models policy evaluation rather than actual TLS cryptographic operations. It requires no external libraries.

Compile:

`g++ -std=c++17 -O2 -Wall -Wextra -pedantic secure_connection.cpp -o secure_connection`

Execute:

`./secure_connection`

## 13. Java 17 Implementation

The Java implementation models enterprise-oriented connection management.

It separates domain objects, certificate validation, TLS negotiation and connection eligibility.

### Domain types

Java records provide immutable representations of:

- `Certificate`
- `ClientCapabilities`
- `NetworkStatus`
- `SecurityPolicy`
- `AuditEvent`

Enums define the protocol versions, cipher suites, failure types and connection states.

### Service architecture

    ConnectionEligibilityService
             |
             +---- TLSNegotiationService
             |
             +---- CertificateTrustService
             |
             +---- SecureSession
                         |
                         v
                     AuditEvent

`ConnectionEligibilityService` coordinates the connection workflow.

`TLSNegotiationService` selects a mutually acceptable TLS version and cipher suite.

`CertificateTrustService` verifies certificate validity, trust, hostname and usage.

`SecureSession` manages session state and records audit events.

### Enterprise controls

The implementation includes:

- Explicit security policies.
- Immutable configuration objects.
- Custom security exceptions.
- Session identifiers.
- Timestamped audit records.
- Terminal-state restrictions.
- Certificate and cipher validation.
- Structured failure classification.

The audit history supports operational investigation of rejected connections.

### Execution

Compile:

`javac SecureWebsiteConnection.java`

Run:

`java SecureWebsiteConnection`

The Java implementation is a policy and lifecycle model, not a replacement for the Java TLS implementation provided by `SSLContext` and `SSLSocket`.

## 14. PostgreSQL Implementation

The PostgreSQL script models a relational system for recording and evaluating secure website connections.

### Database entities

| Table | Purpose |
|---|---|
| `certificate_authorities` | Stores certificate authority trust information. |
| `certificates` | Stores server certificate metadata. |
| `certificate_sans` | Stores certificate DNS names. |
| `cipher_suites` | Maintains available cipher suites. |
| `security_policies` | Defines TLS security requirements. |
| `policy_cipher_suites` | Associates permitted cipher suites with policies. |
| `website_connections` | Records network connection information. |
| `tls_sessions` | Stores negotiated TLS session information. |
| `handshake_events` | Records handshake stages and their outcomes. |
| `http_exchanges` | Records protected application exchanges. |
| `security_audit_log` | Maintains security-related audit information. |

### Relational structure

    Certificate Authorities
              |
              v
        Certificates
              |
              v
        Certificate SANs

    Security Policies
              |
              v
       Policy Cipher Suites
              |
              v
         Cipher Suites

    Website Connections
              |
              v
          TLS Sessions
              |
       +------+------+
       |      |      |
       v      v      v
    Events  HTTP   Audit
            Data   Records

### Integrity controls

Primary keys identify individual records.

Foreign keys preserve relationships between certificates, authorities, connections, sessions and security policies.

Check constraints enforce valid port numbers, response codes, timestamps and session states.

Indexes support:

- Hostname-based connection retrieval.
- Session-state reporting.
- Certificate validity searches.
- Handshake event retrieval.
- Security failure investigation.
- Time-based audit reporting.

### Database functions

`validate_server_certificate()` evaluates certificate trust, status, validity, hostname and key usage.

`evaluate_tls_session()` evaluates whether a recorded TLS session satisfies its configured security policy.

`enforce_session_state_transition()` prevents invalid terminal-state transitions.

`enforce_secure_http_session()` prevents recording an HTTP exchange against an unestablished TLS session.

`close_tls_session()` performs session closure and writes an audit record.

### Reporting

The database includes views and queries for:

- Successful and failed sessions.
- Certificate expiration.
- Untrusted issuers.
- Cipher-suite usage.
- Handshake performance.
- Connection security status.
- Policy eligibility.

The database stores security evidence and operational metadata. It does not independently perform certificate signature verification, TLS encryption or cryptographic key exchange.

## 15. Distinguishing Important Security Mechanisms

Several concepts work together but have different responsibilities.

| Mechanism | Main responsibility | What it does not provide by itself |
|---|---|---|
| DNS | Resolves domain names | TLS encryption |
| TCP | Reliable transport | Confidentiality |
| TLS | Protects communication | Application correctness |
| Certificate | Associates an identity with a public key | Proof that a website is trustworthy in every respect |
| Certificate authority | Issues and signs certificates | Protection against every endpoint compromise |
| Public-key cryptography | Authentication and key establishment | Efficient bulk-data encryption |
| Symmetric encryption | Protects application traffic | Independent server identity verification |
| Hash function | Produces a fixed-size digest | Encryption |
| Digital signature | Provides authenticity and integrity verification | Confidentiality |
| HSTS | Enforces HTTPS access through browser policy | Encryption of an initial insecure HTTP connection |

Understanding these distinctions is essential when investigating website security.

## 16. Important Failure Conditions

A secure connection should fail closed when required security conditions are not satisfied.

| Failure | Cause | Appropriate handling |
|---|---|---|
| DNS failure | Hostname cannot be resolved | Report resolution failure. |
| TCP failure | Network connection cannot be established | Apply controlled timeout and retry policies. |
| Unsupported TLS | No acceptable protocol version | Reject the connection. |
| Weak cipher | No permitted cipher suite | Reject negotiation. |
| Expired certificate | Certificate validity has ended | Reject the certificate. |
| Untrusted issuer | Certificate chain cannot be trusted | Reject the certificate. |
| Hostname mismatch | Certificate identity differs from requested host | Reject the certificate. |
| Revoked certificate | Certificate has been revoked | Reject according to applicable revocation policy. |
| Handshake failure | Cryptographic negotiation or verification fails | Terminate the connection. |
| Timeout | Network or server does not respond in time | Terminate the attempt safely. |

Users should not bypass certificate warnings to access a website.

Disabling certificate validation creates opportunities for interception and impersonation.

## 17. Security Considerations

### Certificate lifecycle

Certificates have defined validity periods.

Website administrators must monitor expiration, renew certificates and deploy the correct certificate chain.

Certificate revocation mechanisms include Certificate Revocation Lists (CRLs) and Online Certificate Status Protocol (OCSP).

Browser revocation handling varies by implementation and deployment.

### Private-key protection

The server's private key is sensitive cryptographic material.

It should be:

- Stored with restricted access.
- Protected against unauthorized extraction.
- Rotated when necessary.
- Excluded from source repositories.
- Protected by appropriate hardware-backed security where justified.

### Man-in-the-Middle Attacks

A Man-in-the-Middle (MITM) attacker attempts to intercept communication between two parties.

A properly validated TLS connection prevents an ordinary interception attempt from succeeding without the attacker possessing an appropriately trusted certificate or compromising an endpoint or trust mechanism.

### HSTS

HTTP Strict Transport Security (HSTS) instructs compatible browsers to use HTTPS for a website.

It reduces the risk of protocol downgrade and certain SSL-stripping attacks.

HSTS policies are delivered through HTTPS responses. Preloading can protect supported domains before the first policy response is received.

### Mixed Content

A secure HTTPS page may attempt to load resources over unencrypted HTTP.

This is known as mixed content.

Browsers restrict or block certain insecure resources because they can undermine the security of an otherwise encrypted page.

### Session security

TLS session resumption reduces repeated handshake overhead.

Session tickets and resumption mechanisms must be managed carefully because they involve sensitive cryptographic state.

Session resumption does not eliminate the need for appropriate authentication and security policy enforcement.

## 18. Performance Considerations

TLS security introduces computational and network overhead.

Important performance factors include:

- DNS lookup latency.
- TCP connection establishment.
- TLS handshake round trips.
- Certificate-chain size.
- Cryptographic operations.
- Network latency.
- Session resumption.
- HTTP connection reuse.

TLS 1.3 reduces handshake latency compared with a traditional full TLS 1.2 handshake.

HTTP/2 and HTTP/3 can improve application-level efficiency through multiplexing and other protocol features.

Performance improvements must not be achieved by disabling certificate verification or weakening encryption.

## 19. Practical Learning Outcomes

The five implementations provide complementary views of the same security process.

| Implementation | Primary engineering perspective |
|---|---|
| Python | Handshake simulation and real HTTPS inspection |
| JavaScript | Asynchronous networking and event-driven connection handling |
| C++17 | Connection policy evaluation and state management |
| Java 17 | Enterprise domain modeling and audit management |
| PostgreSQL | Persistent security records, integrity and reporting |

The implementations distinguish simulated protocol behavior from actual cryptographic processing.

Python and JavaScript demonstrate real TLS connections using their standard libraries. C++17 and Java 17 focus on policy evaluation and lifecycle modeling. PostgreSQL provides a structured record of connection evidence and policy decisions.

A production HTTPS connection requires a correctly configured TLS implementation, trusted certificate validation, secure private-key management, appropriate protocol settings and secure application behavior.
