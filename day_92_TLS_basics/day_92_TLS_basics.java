
import javax.net.ssl.*;
import java.net.Socket;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * TLS Basics: Enterprise TLS security management.
 *
 * Java 17 implementation featuring:
 * - Immutable domain records
 * - TLS policy evaluation
 * - Certificate validation
 * - Protocol negotiation simulation
 * - Security assessment
 * - Real TLS endpoint inspection
 */

public class TLSBasics {

    enum Protocol {
        TLS_1_2(12, "TLSv1.2"),
        TLS_1_3(13, "TLSv1.3");

        private final int rank;
        private final String javaName;

        Protocol(int rank, String javaName) {
            this.rank = rank;
            this.javaName = javaName;
        }

        public int rank() {
            return rank;
        }

        public String javaName() {
            return javaName;
        }
    }

    enum HandshakeState {
        INITIAL,
        CLIENT_HELLO,
        SERVER_HELLO,
        CERTIFICATE_VALIDATED,
        KEY_ESTABLISHED,
        SECURE,
        FAILED
    }

    enum CheckResult {
        PASS,
        FAIL,
        PENDING
    }

    static class TLSException extends Exception {
        public TLSException(String message) {
            super(message);
        }
    }

    record TLSPolicy(
        Protocol minimum,
        Protocol maximum,
        boolean certificateVerification,
        boolean hostnameVerification,
        Set<String> requiredALPN
    ) {
        public TLSPolicy {
            Objects.requireNonNull(minimum);
            Objects.requireNonNull(maximum);

            requiredALPN = Set.copyOf(requiredALPN);

            if (minimum.rank() > maximum.rank()) {
                throw new IllegalArgumentException(
                    "Invalid TLS protocol range."
                );
            }

            if (!certificateVerification || !hostnameVerification) {
                throw new IllegalArgumentException(
                    "Certificate and hostname verification are mandatory."
                );
            }

            if (requiredALPN.isEmpty()) {
                throw new IllegalArgumentException(
                    "At least one ALPN protocol is required."
                );
            }
        }

        boolean accepts(Protocol protocol) {
            return protocol.rank() >= minimum.rank()
                && protocol.rank() <= maximum.rank();
        }
    }

    record CertificateMetadata(
        String hostname,
        String issuer,
        Instant validFrom,
        Instant validUntil,
        boolean trusted,
        boolean revoked,
        boolean hostnameMatches
    ) {
        public CertificateMetadata {
            Objects.requireNonNull(hostname);
            Objects.requireNonNull(issuer);
            Objects.requireNonNull(validFrom);
            Objects.requireNonNull(validUntil);

            if (!validFrom.isBefore(validUntil)) {
                throw new IllegalArgumentException(
                    "Invalid certificate validity period."
                );
            }
        }

        void validate() throws TLSException {
            Instant now = Instant.now();

            if (!trusted) {
                throw new TLSException("Untrusted certificate.");
            }

            if (revoked) {
                throw new TLSException("Certificate revoked.");
            }

            if (!hostnameMatches) {
                throw new TLSException("Hostname mismatch.");
            }

            if (now.isBefore(validFrom) || now.isAfter(validUntil)) {
                throw new TLSException(
                    "Certificate is outside its validity period."
                );
            }
        }
    }

    record SecurityCheck(
        String name,
        CheckResult result,
        String evidence
    ) {
        public SecurityCheck {
            Objects.requireNonNull(name);
            Objects.requireNonNull(result);
            Objects.requireNonNull(evidence);
        }
    }

    record Endpoint(
        String hostname,
        int port,
        Protocol protocol,
        CertificateMetadata certificate,
        List<SecurityCheck> checks
    ) {
        public Endpoint {
            Objects.requireNonNull(hostname);
            Objects.requireNonNull(protocol);
            Objects.requireNonNull(certificate);

            checks = List.copyOf(checks);

            if (hostname.isBlank() || hostname.length() > 253) {
                throw new IllegalArgumentException("Invalid hostname.");
            }

            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("Invalid port.");
            }
        }
    }

    record HandshakeEvent(
        HandshakeState state,
        String description,
        Instant timestamp
    ) {}

    static class HandshakeService {

        private final TLSPolicy policy;
        private final List<HandshakeEvent> events = new ArrayList<>();

        HandshakeService(TLSPolicy policy) {
            this.policy = Objects.requireNonNull(policy);
        }

        private void transition(
            HandshakeState state,
            String description
        ) {
            events.add(new HandshakeEvent(
                state,
                description,
                Instant.now()
            ));
        }

        Protocol negotiate(
            Set<Protocol> clientVersions,
            Set<Protocol> serverVersions,
            CertificateMetadata certificate
        ) throws TLSException {

            try {
                transition(
                    HandshakeState.CLIENT_HELLO,
                    "Client sends supported protocols, cipher suites, "
                    + "SNI, ALPN and key shares."
                );

                Protocol selected = clientVersions.stream()
                    .filter(serverVersions::contains)
                    .filter(policy::accepts)
                    .max(Comparator.comparingInt(Protocol::rank))
                    .orElseThrow(() ->
                        new TLSException("No mutually acceptable protocol.")
                    );

                transition(
                    HandshakeState.SERVER_HELLO,
                    "Server selects " + selected.javaName()
                );

                certificate.validate();

                transition(
                    HandshakeState.CERTIFICATE_VALIDATED,
                    "Certificate chain and hostname verified."
                );

                transition(
                    HandshakeState.KEY_ESTABLISHED,
                    "Authenticated key exchange completed."
                );

                transition(
                    HandshakeState.SECURE,
                    "Handshake integrity confirmed."
                );

                return selected;

            } catch (TLSException | RuntimeException error) {
                transition(
                    HandshakeState.FAILED,
                    error.getMessage()
                );

                throw error;
            }
        }

        List<HandshakeEvent> events() {
            return List.copyOf(events);
        }
    }

    static class EndpointGovernanceService {

        private final TLSPolicy policy;

        EndpointGovernanceService(TLSPolicy policy) {
            this.policy = Objects.requireNonNull(policy);
        }

        List<String> evaluate(Endpoint endpoint) {
            List<String> violations = new ArrayList<>();

            if (!policy.accepts(endpoint.protocol())) {
                violations.add("TLS protocol violates policy.");
            }

            try {
                endpoint.certificate().validate();
            } catch (TLSException error) {
                violations.add(error.getMessage());
            }

            Map<CheckResult, List<SecurityCheck>> grouped =
                endpoint.checks().stream()
                    .collect(Collectors.groupingBy(SecurityCheck::result));

            grouped.getOrDefault(CheckResult.FAIL, List.of())
                .forEach(check ->
                    violations.add("Failed: " + check.name())
                );

            grouped.getOrDefault(CheckResult.PENDING, List.of())
                .forEach(check ->
                    violations.add("Pending: " + check.name())
                );

            return List.copyOf(violations);
        }

        boolean isEligible(Endpoint endpoint) {
            return evaluate(endpoint).isEmpty();
        }
    }

    static class TLSClient {

        static void inspect(String hostname, int port)
            throws Exception {

            if (hostname == null || hostname.isBlank()) {
                throw new IllegalArgumentException("Invalid hostname.");
            }

            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("Invalid port.");
            }

            SSLContext context = SSLContext.getDefault();

            try (SSLSocket socket = (SSLSocket)
                context.getSocketFactory().createSocket()) {

                socket.connect(
                    new java.net.InetSocketAddress(hostname, port),
                    5000
                );

                socket.setSoTimeout(5000);

                SSLParameters parameters = socket.getSSLParameters();

                parameters.setEndpointIdentificationAlgorithm("HTTPS");

                parameters.setServerNames(
                    List.of(new SNIHostName(hostname))
                );

                parameters.setApplicationProtocols(
                    new String[]{"h2", "http/1.1"}
                );

                parameters.setProtocols(
                    new String[]{"TLSv1.3", "TLSv1.2"}
                );

                socket.setSSLParameters(parameters);
                socket.startHandshake();

                SSLSession session = socket.getSession();

                System.out.println("\nLive TLS Inspection");
                System.out.println("Hostname: " + hostname);
                System.out.println("Protocol: " + session.getProtocol());
                System.out.println("Cipher: " + session.getCipherSuite());
                System.out.println(
                    "ALPN: " + socket.getApplicationProtocol()
                );

                for (Certificate certificate :
                    session.getPeerCertificates()) {

                    if (certificate instanceof X509Certificate x509) {
                        System.out.println(
                            "Subject: " +
                            x509.getSubjectX500Principal()
                        );

                        System.out.println(
                            "Issuer: " +
                            x509.getIssuerX500Principal()
                        );

                        System.out.println(
                            "Valid until: " + x509.getNotAfter()
                        );

                        System.out.println(
                            "Serial: " + x509.getSerialNumber()
                        );
                    }
                }
            }
        }
    }

    public static void main(String[] args) {

        try {
            TLSPolicy policy = new TLSPolicy(
                Protocol.TLS_1_2,
                Protocol.TLS_1_3,
                true,
                true,
                Set.of("h2", "http/1.1")
            );

            Instant now = Instant.now();

            CertificateMetadata certificate =
                new CertificateMetadata(
                    "api.example.com",
                    "Example Root CA",
                    now.minusSeconds(86400),
                    now.plusSeconds(31536000),
                    true,
                    false,
                    true
                );

            HandshakeService handshake = new HandshakeService(policy);

            Protocol negotiated = handshake.negotiate(
                Set.of(Protocol.TLS_1_2, Protocol.TLS_1_3),
                Set.of(Protocol.TLS_1_2, Protocol.TLS_1_3),
                certificate
            );

            System.out.println("TLS Enterprise Demonstration");
            System.out.println("=============================");
            System.out.println(
                "Negotiated: " + negotiated.javaName()
            );

            handshake.events().forEach(event ->
                System.out.println(
                    event.state() + ": " + event.description()
                )
            );

            Endpoint endpoint = new Endpoint(
                "api.example.com",
                443,
                Protocol.TLS_1_3,
                certificate,
                List.of(
                    new SecurityCheck(
                        "Protocol compliance",
                        CheckResult.PASS,
                        "TLS 1.3"
                    ),
                    new SecurityCheck(
                        "Certificate verification",
                        CheckResult.PASS,
                        "Trusted CA"
                    ),
                    new SecurityCheck(
                        "Cipher policy",
                        CheckResult.PASS,
                        "AEAD"
                    )
                )
            );

            EndpointGovernanceService governance =
                new EndpointGovernanceService(policy);

            System.out.println(
                "\nEndpoint eligible: " +
                governance.isEligible(endpoint)
            );

            Endpoint failedEndpoint = new Endpoint(
                "api.example.com",
                443,
                Protocol.TLS_1_3,
                certificate,
                List.of(
                    new SecurityCheck(
                        "Certificate revocation check",
                        CheckResult.PENDING,
                        "Not completed"
                    )
                )
            );

            System.out.println(
                "Endpoint with pending check eligible: " +
                governance.isEligible(failedEndpoint)
            );

            if (args.length > 0) {
                TLSClient.inspect(args[0], 443);
            }

            System.out.println("\nTLS policy assertions");

            if (!policy.accepts(Protocol.TLS_1_3)) {
                throw new IllegalStateException("TLS 1.3 rejected.");
            }

            if (governance.isEligible(failedEndpoint)) {
                throw new IllegalStateException(
                    "Pending security check was incorrectly accepted."
                );
            }

            System.out.println("All assertions passed.");

        } catch (Exception error) {
            System.err.println(
                "TLS operation failed: " + error.getMessage()
            );

            System.exit(1);
        }
    }
}
