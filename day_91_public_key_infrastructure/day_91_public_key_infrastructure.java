import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/*
 * Public Key Infrastructure (PKI)
 *
 * Java 17 enterprise-oriented PKI lifecycle model.
 *
 * Uses JCA for real RSA key generation, SHA-256 fingerprints,
 * and RSA digital signatures.
 *
 * Certificates are application-level signed objects, not X.509 DER.
 * Certificate-chain validation is demonstrated for a directly trusted
 * root issuer. Production systems require full X.509 path validation.
 */

public class PKIEnterprise {

    enum CertificateType {
        ROOT_CA,
        INTERMEDIATE_CA,
        SERVER,
        CLIENT,
        CODE_SIGNING
    }

    enum CertificateStatus {
        ACTIVE,
        REVOKED,
        EXPIRED,
        NOT_YET_VALID
    }

    enum RevocationReason {
        KEY_COMPROMISE,
        CA_COMPROMISE,
        SUPERSEDED,
        CESSATION_OF_OPERATION,
        PRIVILEGE_WITHDRAWN
    }

    static class PKIException extends RuntimeException {
        PKIException(String message) {
            super(message);
        }
    }

    record KeyMaterial(
        PublicKey publicKey,
        PrivateKey privateKey
    ) {}

    record RevocationRecord(
        String serial,
        RevocationReason reason,
        Instant revokedAt,
        String actor
    ) {}

    record AuditEvent(
        UUID id,
        Instant timestamp,
        String action,
        String subject,
        String details
    ) {}

    static class CryptoService {

        static KeyMaterial generateRSA() {
            try {
                KeyPairGenerator generator =
                    KeyPairGenerator.getInstance("RSA");

                generator.initialize(2048);

                KeyPair pair = generator.generateKeyPair();

                return new KeyMaterial(
                    pair.getPublic(),
                    pair.getPrivate()
                );

            } catch (NoSuchAlgorithmException exception) {
                throw new PKIException(
                    "RSA implementation unavailable"
                );
            }
        }

        static byte[] sign(
            byte[] data,
            PrivateKey privateKey
        ) {
            try {
                Signature signer =
                    Signature.getInstance("SHA256withRSA");

                signer.initSign(privateKey);
                signer.update(data);

                return signer.sign();

            } catch (Exception exception) {
                throw new PKIException(
                    "Digital signature operation failed: "
                    + exception.getMessage()
                );
            }
        }

        static boolean verify(
            byte[] data,
            byte[] signature,
            PublicKey publicKey
        ) {
            try {
                Signature verifier =
                    Signature.getInstance("SHA256withRSA");

                verifier.initVerify(publicKey);
                verifier.update(data);

                return verifier.verify(signature);

            } catch (Exception exception) {
                throw new PKIException(
                    "Signature verification failed: "
                    + exception.getMessage()
                );
            }
        }

        static String fingerprint(PublicKey publicKey) {
            try {
                byte[] digest = MessageDigest
                    .getInstance("SHA-256")
                    .digest(publicKey.getEncoded());

                StringBuilder result = new StringBuilder();

                for (byte value : digest) {
                    result.append(
                        String.format("%02X", value)
                    );
                }

                return result.toString();

            } catch (NoSuchAlgorithmException exception) {
                throw new PKIException("SHA-256 unavailable");
            }
        }
    }

    static final class Certificate {

        private final String serial;
        private final String subject;
        private final String issuer;
        private final CertificateType type;
        private final PublicKey publicKey;
        private final Instant notBefore;
        private final Instant notAfter;
        private final boolean certificateAuthority;
        private final Integer pathLength;
        private final byte[] signature;

        Certificate(
            String serial,
            String subject,
            String issuer,
            CertificateType type,
            PublicKey publicKey,
            Instant notBefore,
            Instant notAfter,
            boolean certificateAuthority,
            Integer pathLength,
            byte[] signature
        ) {
            this.serial = Objects.requireNonNull(serial);
            this.subject = Objects.requireNonNull(subject);
            this.issuer = Objects.requireNonNull(issuer);
            this.type = Objects.requireNonNull(type);
            this.publicKey = Objects.requireNonNull(publicKey);
            this.notBefore = Objects.requireNonNull(notBefore);
            this.notAfter = Objects.requireNonNull(notAfter);
            this.certificateAuthority = certificateAuthority;
            this.pathLength = pathLength;
            this.signature = signature.clone();

            if (subject.isBlank() || issuer.isBlank()) {
                throw new PKIException(
                    "Subject and issuer cannot be blank"
                );
            }

            if (!notAfter.isAfter(notBefore)) {
                throw new PKIException(
                    "Invalid certificate validity interval"
                );
            }

            if (pathLength != null && pathLength < 0) {
                throw new PKIException(
                    "Invalid CA path-length constraint"
                );
            }
        }

        byte[] unsignedData() {
            String value = String.join("|",
                serial,
                subject,
                issuer,
                type.name(),
                CryptoService.fingerprint(publicKey),
                notBefore.toString(),
                notAfter.toString(),
                Boolean.toString(certificateAuthority),
                String.valueOf(pathLength)
            );

            return value.getBytes(StandardCharsets.UTF_8);
        }

        String serial() {
            return serial;
        }

        String subject() {
            return subject;
        }

        String issuer() {
            return issuer;
        }

        CertificateType type() {
            return type;
        }

        PublicKey publicKey() {
            return publicKey;
        }

        Instant notBefore() {
            return notBefore;
        }

        Instant notAfter() {
            return notAfter;
        }

        boolean isCA() {
            return certificateAuthority;
        }

        Integer pathLength() {
            return pathLength;
        }

        byte[] signature() {
            return signature.clone();
        }

        String fingerprint() {
            return CryptoService.fingerprint(publicKey);
        }
    }

    interface CertificateIssuer {
        Certificate issue(
            String subject,
            CertificateType type,
            int validityDays
        );

        void revoke(
            String serial,
            RevocationReason reason,
            String actor
        );
    }

    static final class CertificateAuthority
        implements CertificateIssuer {

        private final String name;
        private final KeyMaterial keys;
        private final CertificateAuthority parent;
        private final Certificate certificate;

        private final Map<String, Certificate> issued =
            new ConcurrentHashMap<>();

        private final Map<String, RevocationRecord> revocations =
            new ConcurrentHashMap<>();

        CertificateAuthority(
            String name,
            CertificateType type,
            CertificateAuthority parent,
            int validityDays,
            Integer pathLength
        ) {
            if (name == null || name.isBlank()) {
                throw new PKIException("CA name is required");
            }

            if (validityDays <= 0) {
                throw new PKIException("Invalid CA validity");
            }

            if (type != CertificateType.ROOT_CA &&
                type != CertificateType.INTERMEDIATE_CA) {
                throw new PKIException("Invalid CA certificate type");
            }

            if (type == CertificateType.ROOT_CA && parent != null) {
                throw new PKIException(
                    "Root CA cannot have a parent"
                );
            }

            if (type == CertificateType.INTERMEDIATE_CA &&
                parent == null) {
                throw new PKIException(
                    "Intermediate CA requires a parent"
                );
            }

            if (pathLength != null && pathLength < 0) {
                throw new PKIException("Invalid path length");
            }

            this.name = name;
            this.parent = parent;
            this.keys = CryptoService.generateRSA();

            Instant now = Instant.now();

            String serial = UUID.randomUUID().toString();

            Certificate unsigned = new Certificate(
                serial,
                name,
                parent == null ? name : parent.name,
                type,
                keys.publicKey(),
                now,
                now.plus(validityDays, ChronoUnit.DAYS),
                true,
                pathLength,
                new byte[] {0}
            );

            CertificateAuthority signer =
                parent == null ? this : parent;

            byte[] signature = CryptoService.sign(
                unsigned.unsignedData(),
                signer.keys.privateKey()
            );

            this.certificate = new Certificate(
                serial,
                name,
                parent == null ? name : parent.name,
                type,
                keys.publicKey(),
                now,
                now.plus(validityDays, ChronoUnit.DAYS),
                true,
                pathLength,
                signature
            );

            if (parent != null) {
                parent.issued.put(serial, certificate);
            }
        }

        String name() {
            return name;
        }

        Certificate certificate() {
            return certificate;
        }

        boolean isRoot() {
            return parent == null;
        }

        @Override
        public Certificate issue(
            String subject,
            CertificateType type,
            int validityDays
        ) {
            if (subject == null || subject.isBlank()) {
                throw new PKIException("Subject is required");
            }

            if (type == CertificateType.ROOT_CA ||
                type == CertificateType.INTERMEDIATE_CA) {
                throw new PKIException(
                    "Use a dedicated CA creation workflow"
                );
            }

            if (validityDays <= 0) {
                throw new PKIException("Validity must be positive");
            }

            Instant now = Instant.now();
            KeyMaterial subjectKeys = CryptoService.generateRSA();

            String serial = UUID.randomUUID().toString();

            Certificate unsigned = new Certificate(
                serial,
                subject,
                name,
                type,
                subjectKeys.publicKey(),
                now,
                now.plus(validityDays, ChronoUnit.DAYS),
                false,
                null,
                new byte[] {0}
            );

            byte[] signature = CryptoService.sign(
                unsigned.unsignedData(),
                keys.privateKey()
            );

            Certificate certificate = new Certificate(
                serial,
                subject,
                name,
                type,
                subjectKeys.publicKey(),
                now,
                now.plus(validityDays, ChronoUnit.DAYS),
                false,
                null,
                signature
            );

            issued.put(serial, certificate);
            return certificate;
        }

        @Override
        public void revoke(
            String serial,
            RevocationReason reason,
            String actor
        ) {
            if (!issued.containsKey(serial)) {
                throw new PKIException(
                    "Certificate was not issued by this CA"
                );
            }

            if (actor == null || actor.isBlank()) {
                throw new PKIException(
                    "Revocation actor is required"
                );
            }

            RevocationRecord record = new RevocationRecord(
                serial,
                Objects.requireNonNull(reason),
                Instant.now(),
                actor
            );

            RevocationRecord previous = revocations.putIfAbsent(
                serial,
                record
            );

            if (previous != null) {
                throw new PKIException(
                    "Certificate already revoked"
                );
            }
        }

        boolean isRevoked(String serial) {
            return revocations.containsKey(serial);
        }

        Optional<RevocationRecord> getRevocation(String serial) {
            return Optional.ofNullable(revocations.get(serial));
        }

        boolean verifySignature(Certificate target) {
            return CryptoService.verify(
                target.unsignedData(),
                target.signature(),
                keys.publicKey()
            );
        }

        int issuedCount() {
            return issued.size();
        }
    }

    static final class TrustStore {

        private final Map<String, CertificateAuthority> roots =
            new ConcurrentHashMap<>();

        void addRoot(CertificateAuthority ca) {
            if (!ca.isRoot()) {
                throw new PKIException(
                    "Trust anchor must be a root CA"
                );
            }

            roots.put(ca.name(), ca);
        }

        boolean trusts(CertificateAuthority ca) {
            return roots.get(ca.name()) == ca;
        }
    }

    static final class ValidationService {

        private final TrustStore trustStore;

        ValidationService(TrustStore trustStore) {
            this.trustStore = trustStore;
        }

        CertificateStatus determineStatus(
            Certificate certificate,
            CertificateAuthority issuer,
            Instant now
        ) {
            if (issuer.isRevoked(certificate.serial())) {
                return CertificateStatus.REVOKED;
            }

            if (now.isBefore(certificate.notBefore())) {
                return CertificateStatus.NOT_YET_VALID;
            }

            if (now.isAfter(certificate.notAfter())) {
                return CertificateStatus.EXPIRED;
            }

            return CertificateStatus.ACTIVE;
        }

        void validate(
            Certificate certificate,
            CertificateAuthority issuer
        ) {
            Objects.requireNonNull(certificate);
            Objects.requireNonNull(issuer);

            if (!certificate.issuer().equals(issuer.name())) {
                throw new PKIException("Issuer mismatch");
            }

            CertificateStatus status = determineStatus(
                certificate,
                issuer,
                Instant.now()
            );

            if (status != CertificateStatus.ACTIVE) {
                throw new PKIException(
                    "Certificate status: " + status
                );
            }

            if (!issuer.verifySignature(certificate)) {
                throw new PKIException(
                    "Certificate signature verification failed"
                );
            }

            if (!trustStore.trusts(issuer)) {
                throw new PKIException(
                    "Issuer is not a configured trust anchor"
                );
            }

            if (certificate.isCA() &&
                certificate.pathLength() != null &&
                certificate.pathLength() < 0) {
                throw new PKIException(
                    "CA path-length constraint violated"
                );
            }
        }
    }

    static final class CertificateInventory {

        private final Map<String, Certificate> records =
            new ConcurrentHashMap<>();

        private final List<AuditEvent> audit =
            Collections.synchronizedList(new ArrayList<>());

        void register(Certificate certificate) {
            Certificate previous = records.putIfAbsent(
                certificate.serial(),
                certificate
            );

            if (previous != null) {
                throw new PKIException(
                    "Duplicate certificate serial"
                );
            }

            audit.add(new AuditEvent(
                UUID.randomUUID(),
                Instant.now(),
                "REGISTER",
                certificate.subject(),
                certificate.serial()
            ));
        }

        Optional<Certificate> find(String serial) {
            return Optional.ofNullable(records.get(serial));
        }

        Map<CertificateType, Long> statistics() {
            Map<CertificateType, Long> result =
                new EnumMap<>(CertificateType.class);

            for (CertificateType type : CertificateType.values()) {
                long count = records.values()
                    .stream()
                    .filter(certificate -> certificate.type() == type)
                    .count();

                result.put(type, count);
            }

            return Collections.unmodifiableMap(result);
        }

        List<AuditEvent> auditEvents() {
            synchronized (audit) {
                return List.copyOf(audit);
            }
        }
    }

    static void demonstrateSignatures(Certificate certificate) {
        KeyMaterial signingKeys = CryptoService.generateRSA();

        byte[] message = "Authenticated enterprise transaction"
            .getBytes(StandardCharsets.UTF_8);

        byte[] signature = CryptoService.sign(
            message,
            signingKeys.privateKey()
        );

        boolean valid = CryptoService.verify(
            message,
            signature,
            signingKeys.publicKey()
        );

        boolean tampered = CryptoService.verify(
            "Modified transaction".getBytes(StandardCharsets.UTF_8),
            signature,
            signingKeys.publicKey()
        );

        System.out.println("Signature verified: " + valid);
        System.out.println("Tampering rejected: " + !tampered);
        System.out.println(
            "Certificate fingerprint: " + certificate.fingerprint()
        );
    }

    public static void main(String[] args) {
        try {
            System.out.println("PUBLIC KEY INFRASTRUCTURE");
            System.out.println("========================================");

            CertificateAuthority root = new CertificateAuthority(
                "Enterprise Root CA",
                CertificateType.ROOT_CA,
                null,
                3650,
                1
            );

            TrustStore trustStore = new TrustStore();
            trustStore.addRoot(root);

            ValidationService validator =
                new ValidationService(trustStore);

            CertificateInventory inventory =
                new CertificateInventory();

            System.out.println("\n1. Certificate issuance");

            Certificate server = root.issue(
                "payments.example.org",
                CertificateType.SERVER,
                365
            );

            Certificate client = root.issue(
                "payment-service-client",
                CertificateType.CLIENT,
                180
            );

            inventory.register(server);
            inventory.register(client);

            System.out.println("Subject: " + server.subject());
            System.out.println("Issuer: " + server.issuer());
            System.out.println("Serial: " + server.serial());

            System.out.println("\n2. Certificate validation");

            validator.validate(server, root);
            System.out.println("Server certificate is valid");

            System.out.println("\n3. Digital signature");

            demonstrateSignatures(server);

            System.out.println("\n4. Certificate revocation");

            root.revoke(
                server.serial(),
                RevocationReason.KEY_COMPROMISE,
                "security-administrator"
            );

            try {
                validator.validate(server, root);
            } catch (PKIException exception) {
                System.out.println(
                    "Expected rejection: " + exception.getMessage()
                );
            }

            System.out.println("\n5. Revocation record");

            root.getRevocation(server.serial()).ifPresent(record ->
                System.out.println(
                    record.reason() + " at " + record.revokedAt()
                )
            );

            System.out.println("\n6. Certificate statistics");

            inventory.statistics().forEach((type, count) ->
                System.out.println(type + ": " + count)
            );

            System.out.println("\n7. Expiration validation");

            try {
                CertificateStatus status =
                    validator.determineStatus(
                        client,
                        root,
                        client.notAfter().plusSeconds(1)
                    );

                System.out.println("Status: " + status);
            } catch (PKIException exception) {
                System.out.println(exception.getMessage());
            }

            System.out.println("\n8. Audit events");

            inventory.auditEvents().forEach(event ->
                System.out.println(
                    event.timestamp() + " | " +
                    event.action() + " | " +
                    event.subject()
                )
            );

            System.out.println("\n9. CA issuance count");
            System.out.println(root.issuedCount());

        } catch (Exception exception) {
            System.err.println(
                "PKI operation failed: " + exception.getMessage()
            );
            System.exit(1);
        }
    }
}
