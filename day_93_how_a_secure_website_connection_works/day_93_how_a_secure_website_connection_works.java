import java.net.IDN;
import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

/*
 * Enterprise Secure Website Connection Management.
 *
 * Provides:
 * - Explicit connection domain types
 * - TLS negotiation policies
 * - Certificate validation
 * - Certificate trust and expiry management
 * - Hostname verification
 * - Cipher-suite restrictions
 * - Session lifecycle
 * - Audit events
 * - Failure classification
 * - Connection eligibility service
 *
 * The program models TLS policy and state management.
 * It does not implement cryptographic primitives.
 */

public class SecureWebsiteConnection {

    enum TLSVersion {
        TLS_1_2(12),
        TLS_1_3(13);

        private final int level;

        TLSVersion(int level) {
            this.level = level;
        }

        public int level() {
            return level;
        }
    }

    enum ConnectionState {
        CREATED,
        DNS_RESOLVED,
        TCP_CONNECTED,
        NEGOTIATING,
        CERTIFICATE_VALIDATED,
        ESTABLISHED,
        FAILED
    }

    enum FailureType {
        DNS_FAILURE,
        TCP_FAILURE,
        TLS_NEGOTIATION_FAILURE,
        CERTIFICATE_UNTRUSTED,
        CERTIFICATE_EXPIRED,
        CERTIFICATE_NOT_YET_VALID,
        HOSTNAME_MISMATCH,
        INVALID_KEY_USAGE,
        INSECURE_CIPHER,
        POLICY_VIOLATION
    }

    enum CipherSuite {
        TLS_AES_128_GCM_SHA256(true, 13),
        TLS_AES_256_GCM_SHA384(true, 13),
        TLS_CHACHA20_POLY1305_SHA256(true, 13),
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384(true, 12),
        TLS_RSA_WITH_AES_128_CBC_SHA(false, 12);

        private final boolean authenticatedEncryption;
        private final int tlsLevel;

        CipherSuite(boolean authenticatedEncryption, int tlsLevel) {
            this.authenticatedEncryption = authenticatedEncryption;
            this.tlsLevel = tlsLevel;
        }

        public boolean secure() {
            return authenticatedEncryption;
        }

        public int tlsLevel() {
            return tlsLevel;
        }
    }

    static class SecurityException extends RuntimeException {
        private final FailureType failureType;

        SecurityException(FailureType failureType, String message) {
            super(message);
            this.failureType = failureType;
        }

        public FailureType failureType() {
            return failureType;
        }
    }

    record AuditEvent(
        long sequence,
        Instant timestamp,
        ConnectionState state,
        String description
    ) {}

    record Certificate(
        String subject,
        String issuer,
        String serialNumber,
        Set<String> subjectAlternativeNames,
        Instant validFrom,
        Instant validUntil,
        boolean trusted,
        boolean digitalSignatureAllowed,
        boolean serverAuthenticationAllowed
    ) {
        Certificate {
            Objects.requireNonNull(subject);
            Objects.requireNonNull(issuer);
            Objects.requireNonNull(serialNumber);
            subjectAlternativeNames = Set.copyOf(subjectAlternativeNames);
            Objects.requireNonNull(validFrom);
            Objects.requireNonNull(validUntil);

            if (!validUntil.isAfter(validFrom)) {
                throw new IllegalArgumentException(
                    "Certificate validity interval is invalid."
                );
            }
        }
    }

    record ClientCapabilities(
        List<TLSVersion> versions,
        List<CipherSuite> cipherSuites,
        boolean ephemeralKeyExchangeAvailable
    ) {
        ClientCapabilities {
            versions = List.copyOf(versions);
            cipherSuites = List.copyOf(cipherSuites);

            if (versions.isEmpty() || cipherSuites.isEmpty()) {
                throw new IllegalArgumentException(
                    "Client capabilities cannot be empty."
                );
            }
        }
    }

    record NetworkStatus(
        boolean dnsAvailable,
        boolean tcpAvailable
    ) {}

    record SecurityPolicy(
        TLSVersion minimumVersion,
        Set<CipherSuite> allowedCiphers,
        boolean requireTrustedCertificate,
        boolean requireDigitalSignature,
        boolean requireServerAuthentication
    ) {
        SecurityPolicy {
            Objects.requireNonNull(minimumVersion);
            allowedCiphers = Set.copyOf(allowedCiphers);

            if (allowedCiphers.isEmpty()) {
                throw new IllegalArgumentException(
                    "At least one cipher suite must be permitted."
                );
            }
        }

        static SecurityPolicy enterpriseDefault() {
            return new SecurityPolicy(
                TLSVersion.TLS_1_2,
                Set.of(
                    CipherSuite.TLS_AES_128_GCM_SHA256,
                    CipherSuite.TLS_AES_256_GCM_SHA384,
                    CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
                    CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                ),
                true,
                true,
                true
            );
        }
    }

    static final class SecureSession {
        private final UUID sessionId = UUID.randomUUID();
        private final String hostname;
        private final Instant createdAt = Instant.now();
        private final List<AuditEvent> audit = new ArrayList<>();
        private final AtomicLong sequence = new AtomicLong();

        private ConnectionState state = ConnectionState.CREATED;
        private TLSVersion negotiatedVersion;
        private CipherSuite negotiatedCipher;
        private FailureType failure;

        SecureSession(String hostname) {
            this.hostname = hostname;
            record(ConnectionState.CREATED, "Connection session created.");
        }

        synchronized void transition(
            ConnectionState next,
            String description
        ) {
            if (state == ConnectionState.ESTABLISHED ||
                state == ConnectionState.FAILED) {
                throw new IllegalStateException(
                    "Terminal session cannot transition."
                );
            }

            state = next;
            record(next, description);
        }

        synchronized void fail(SecurityException exception) {
            if (state == ConnectionState.ESTABLISHED ||
                state == ConnectionState.FAILED) {
                return;
            }

            failure = exception.failureType();
            state = ConnectionState.FAILED;

            record(
                ConnectionState.FAILED,
                exception.getMessage()
            );
        }

        private void record(
            ConnectionState eventState,
            String description
        ) {
            audit.add(new AuditEvent(
                sequence.incrementAndGet(),
                Instant.now(),
                eventState,
                description
            ));
        }

        void setNegotiatedVersion(TLSVersion version) {
            negotiatedVersion = version;
        }

        void setNegotiatedCipher(CipherSuite cipher) {
            negotiatedCipher = cipher;
        }

        ConnectionState state() {
            return state;
        }

        String hostname() {
            return hostname;
        }

        UUID sessionId() {
            return sessionId;
        }

        Instant createdAt() {
            return createdAt;
        }

        Optional<TLSVersion> negotiatedVersion() {
            return Optional.ofNullable(negotiatedVersion);
        }

        Optional<CipherSuite> negotiatedCipher() {
            return Optional.ofNullable(negotiatedCipher);
        }

        Optional<FailureType> failure() {
            return Optional.ofNullable(failure);
        }

        List<AuditEvent> audit() {
            return List.copyOf(audit);
        }
    }

    interface CertificateTrustService {
        void validate(Certificate certificate, String hostname);
    }

    static final class DefaultCertificateTrustService
        implements CertificateTrustService {

        @Override
        public void validate(
            Certificate certificate,
            String hostname
        ) {
            Instant now = Instant.now();

            if (!certificate.trusted()) {
                throw new SecurityException(
                    FailureType.CERTIFICATE_UNTRUSTED,
                    "Certificate chain is not trusted."
                );
            }

            if (now.isBefore(certificate.validFrom())) {
                throw new SecurityException(
                    FailureType.CERTIFICATE_NOT_YET_VALID,
                    "Certificate validity has not started."
                );
            }

            if (now.isAfter(certificate.validUntil())) {
                throw new SecurityException(
                    FailureType.CERTIFICATE_EXPIRED,
                    "Certificate has expired."
                );
            }

            if (!certificate.digitalSignatureAllowed()) {
                throw new SecurityException(
                    FailureType.INVALID_KEY_USAGE,
                    "Certificate cannot be used for digital signatures."
                );
            }

            if (!certificate.serverAuthenticationAllowed()) {
                throw new SecurityException(
                    FailureType.INVALID_KEY_USAGE,
                    "Certificate is not valid for server authentication."
                );
            }

            boolean matches = certificate.subjectAlternativeNames()
                .stream()
                .anyMatch(name -> matchesHostname(name, hostname));

            if (!matches) {
                throw new SecurityException(
                    FailureType.HOSTNAME_MISMATCH,
                    "Certificate SAN does not match the requested hostname."
                );
            }
        }

        private boolean matchesHostname(
            String pattern,
            String hostname
        ) {
            String normalizedPattern = pattern.toLowerCase();
            String normalizedHost = hostname.toLowerCase();

            if (normalizedPattern.equals(normalizedHost)) {
                return true;
            }

            if (!normalizedPattern.startsWith("*.")) {
                return false;
            }

            String suffix = normalizedPattern.substring(1);

            if (!normalizedHost.endsWith(suffix)) {
                return false;
            }

            String prefix = normalizedHost.substring(
                0,
                normalizedHost.length() - suffix.length()
            );

            return !prefix.isEmpty() && !prefix.contains(".");
        }
    }

    static final class TLSNegotiationService {

        private final SecurityPolicy policy;

        TLSNegotiationService(SecurityPolicy policy) {
            this.policy = policy;
        }

        void negotiate(
            SecureSession session,
            ClientCapabilities capabilities
        ) {
            Optional<TLSVersion> version = capabilities.versions()
                .stream()
                .filter(v -> v.level() >= policy.minimumVersion().level())
                .max(Comparator.comparingInt(TLSVersion::level));

            if (version.isEmpty()) {
                throw new SecurityException(
                    FailureType.TLS_NEGOTIATION_FAILURE,
                    "No acceptable TLS protocol version."
                );
            }

            Optional<CipherSuite> cipher = capabilities.cipherSuites()
                .stream()
                .filter(policy.allowedCiphers()::contains)
                .filter(CipherSuite::secure)
                .filter(c -> c.tlsLevel() <= version.get().level())
                .findFirst();

            if (cipher.isEmpty()) {
                throw new SecurityException(
                    FailureType.INSECURE_CIPHER,
                    "No acceptable authenticated-encryption cipher suite."
                );
            }

            if (!capabilities.ephemeralKeyExchangeAvailable()) {
                throw new SecurityException(
                    FailureType.TLS_NEGOTIATION_FAILURE,
                    "Ephemeral key exchange is unavailable."
                );
            }

            session.setNegotiatedVersion(version.get());
            session.setNegotiatedCipher(cipher.get());
        }
    }

    static final class ConnectionEligibilityService {

        private final SecurityPolicy policy;
        private final CertificateTrustService trustService;
        private final TLSNegotiationService negotiationService;

        ConnectionEligibilityService(
            SecurityPolicy policy,
            CertificateTrustService trustService
        ) {
            this.policy = policy;
            this.trustService = trustService;
            this.negotiationService = new TLSNegotiationService(policy);
        }

        SecureSession establish(
            String hostname,
            NetworkStatus network,
            ClientCapabilities capabilities,
            Certificate certificate
        ) {
            validateHostname(hostname);

            SecureSession session = new SecureSession(hostname);

            try {
                if (!network.dnsAvailable()) {
                    throw new SecurityException(
                        FailureType.DNS_FAILURE,
                        "DNS lookup failed."
                    );
                }

                session.transition(
                    ConnectionState.DNS_RESOLVED,
                    "Hostname resolved."
                );

                if (!network.tcpAvailable()) {
                    throw new SecurityException(
                        FailureType.TCP_FAILURE,
                        "TCP connection failed."
                    );
                }

                session.transition(
                    ConnectionState.TCP_CONNECTED,
                    "TCP connection established."
                );

                session.transition(
                    ConnectionState.NEGOTIATING,
                    "TLS ClientHello initiated."
                );

                negotiationService.negotiate(
                    session,
                    capabilities
                );

                trustService.validate(certificate, hostname);

                session.transition(
                    ConnectionState.CERTIFICATE_VALIDATED,
                    "Certificate and hostname verified."
                );

                session.transition(
                    ConnectionState.ESTABLISHED,
                    "Secure TLS session established."
                );

            } catch (SecurityException exception) {
                session.fail(exception);
            }

            return session;
        }

        private void validateHostname(String hostname) {
            try {
                String normalized = IDN.toASCII(
                    Objects.requireNonNull(hostname)
                );

                if (normalized.isBlank() ||
                    normalized.length() > 253 ||
                    normalized.startsWith(".") ||
                    normalized.endsWith(".")) {
                    throw new IllegalArgumentException();
                }

                if (normalized.contains("/") ||
                    normalized.contains(":") ||
                    normalized.contains("@")) {
                    throw new IllegalArgumentException();
                }

            } catch (RuntimeException exception) {
                throw new IllegalArgumentException(
                    "Invalid website hostname."
                );
            }
        }
    }

    static Certificate validCertificate() {
        return new Certificate(
            "CN=www.example.com",
            "Example Root CA",
            "A102938475",
            Set.of("www.example.com", "*.example.org"),
            Instant.parse("2025-01-01T00:00:00Z"),
            Instant.parse("2028-01-01T00:00:00Z"),
            true,
            true,
            true
        );
    }

    static ClientCapabilities standardClient() {
        return new ClientCapabilities(
            List.of(TLSVersion.TLS_1_2, TLSVersion.TLS_1_3),
            List.of(
                CipherSuite.TLS_AES_256_GCM_SHA384,
                CipherSuite.TLS_AES_128_GCM_SHA256,
                CipherSuite.TLS_CHACHA20_POLY1305_SHA256
            ),
            true
        );
    }

    static void printSession(
        String label,
        SecureSession session
    ) {
        System.out.println("\n=== " + label + " ===");

        System.out.println("Session: " + session.sessionId());
        System.out.println("Hostname: " + session.hostname());
        System.out.println("State: " + session.state());

        session.negotiatedVersion().ifPresent(
            version -> System.out.println("TLS: " + version)
        );

        session.negotiatedCipher().ifPresent(
            cipher -> System.out.println("Cipher: " + cipher)
        );

        session.failure().ifPresent(
            failure -> System.out.println("Failure: " + failure)
        );

        System.out.println("Audit trail:");

        session.audit().forEach(event ->
            System.out.println(
                event.sequence() + " | " +
                event.timestamp() + " | " +
                event.state() + " | " +
                event.description()
            )
        );
    }

    public static void main(String[] args) {
        SecurityPolicy policy = SecurityPolicy.enterpriseDefault();

        ConnectionEligibilityService service =
            new ConnectionEligibilityService(
                policy,
                new DefaultCertificateTrustService()
            );

        NetworkStatus healthyNetwork = new NetworkStatus(true, true);

        SecureSession successful = service.establish(
            "www.example.com",
            healthyNetwork,
            standardClient(),
            validCertificate()
        );

        printSession("Successful secure connection", successful);

        Certificate expired = new Certificate(
            "CN=www.example.com",
            "Example Root CA",
            "EXPIRED01",
            Set.of("www.example.com"),
            Instant.parse("2020-01-01T00:00:00Z"),
            Instant.parse("2021-01-01T00:00:00Z"),
            true,
            true,
            true
        );

        SecureSession rejected = service.establish(
            "www.example.com",
            healthyNetwork,
            standardClient(),
            expired
        );

        printSession("Expired certificate", rejected);

        ClientCapabilities weakClient = new ClientCapabilities(
            List.of(TLSVersion.TLS_1_2),
            List.of(CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA),
            true
        );

        SecureSession weakCipher = service.establish(
            "www.example.com",
            healthyNetwork,
            weakClient,
            validCertificate()
        );

        printSession("Insecure cipher suite", weakCipher);

        SecureSession dnsFailure = service.establish(
            "www.example.com",
            new NetworkStatus(false, true),
            standardClient(),
            validCertificate()
        );

        printSession("DNS failure", dnsFailure);

        long successfulCount = List.of(
            successful, rejected, weakCipher, dnsFailure
        ).stream()
            .filter(s -> s.state() == ConnectionState.ESTABLISHED)
            .count();

        System.out.println(
            "\nSuccessfully established sessions: " + successfulCount
        );
    }
}
