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
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/*
 * Certificate Authorities in Cryptography and Blockchain
 *
 * Java 17 enterprise-oriented implementation.
 *
 * Features:
 * - Ed25519 digital signatures
 * - Root and intermediate CA hierarchy
 * - Immutable certificate records
 * - Certificate issuance policies
 * - Approval and issuer validation
 * - Certificate chain validation
 * - Trust-store management
 * - Certificate expiration and revocation
 * - SHA-256 fingerprinting
 * - Blockchain-style certificate anchoring
 * - Append-only audit ledger
 * - Enterprise trust evaluation
 *
 * The certificate object is a custom signed credential,
 * not an X.509 DER certificate.
 *
 * The ledger simulates hash-linked blocks without
 * decentralized consensus or network replication.
 */

public class CertificateAuthorityEnterprise {

    // ========================================================
    // ENUMERATIONS
    // ========================================================

    enum CertificateType {
        ROOT,
        INTERMEDIATE,
        END_ENTITY
    }

    enum CertificateStatus {
        VALID,
        EXPIRED,
        REVOKED,
        UNKNOWN
    }

    enum TrustDecision {
        TRUSTED,
        UNTRUSTED,
        REVOKED,
        EXPIRED,
        INVALID_SIGNATURE,
        INVALID_CHAIN,
        UNANCHORED
    }

    enum RevocationReason {
        KEY_COMPROMISE,
        CA_COMPROMISE,
        SUPERSEDED,
        CESSATION_OF_OPERATION,
        AFFILIATION_CHANGED
    }

    // ========================================================
    // CUSTOM EXCEPTIONS
    // ========================================================

    static class CertificateException
            extends RuntimeException {

        CertificateException(String message) {
            super(message);
        }
    }

    static class PolicyViolationException
            extends CertificateException {

        PolicyViolationException(String message) {
            super(message);
        }
    }

    static class VerificationException
            extends CertificateException {

        VerificationException(String message) {
            super(message);
        }
    }

    // ========================================================
    // CRYPTOGRAPHIC UTILITIES
    // ========================================================

    static class Crypto {

        static KeyPair generateEd25519() {
            try {
                KeyPairGenerator generator =
                        KeyPairGenerator.getInstance("Ed25519");

                return generator.generateKeyPair();

            } catch (Exception exception) {
                throw new CertificateException(
                        "Ed25519 key generation failed: "
                                + exception.getMessage()
                );
            }
        }

        static String sha256(byte[] input) {
            try {
                MessageDigest digest =
                        MessageDigest.getInstance("SHA-256");

                byte[] result = digest.digest(input);

                StringBuilder output = new StringBuilder();

                for (byte value : result) {
                    output.append(
                            String.format("%02x", value & 0xff)
                    );
                }

                return output.toString();

            } catch (NoSuchAlgorithmException exception) {
                throw new CertificateException(
                        "SHA-256 is unavailable."
                );
            }
        }

        static byte[] sign(
                PrivateKey privateKey,
                byte[] message
        ) {

            try {
                Signature signature =
                        Signature.getInstance("Ed25519");

                signature.initSign(privateKey);
                signature.update(message);

                return signature.sign();

            } catch (Exception exception) {
                throw new CertificateException(
                        "Digital signature operation failed."
                );
            }
        }

        static boolean verify(
                PublicKey publicKey,
                byte[] message,
                byte[] signedData
        ) {

            try {
                Signature signature =
                        Signature.getInstance("Ed25519");

                signature.initVerify(publicKey);
                signature.update(message);

                return signature.verify(signedData);

            } catch (Exception exception) {
                return false;
            }
        }

        static String fingerprint(byte[] data) {
            return sha256(data);
        }
    }

    // ========================================================
    // IMMUTABLE CERTIFICATE DOMAIN MODEL
    // ========================================================

    record Certificate(
            String serial,
            String subject,
            String issuer,
            String publicKey,
            String issuerFingerprint,
            CertificateType type,
            Instant issuedAt,
            Instant expiresAt,
            String signature
    ) {

        Certificate {
            Objects.requireNonNull(serial);
            Objects.requireNonNull(subject);
            Objects.requireNonNull(issuer);
            Objects.requireNonNull(publicKey);
            Objects.requireNonNull(issuerFingerprint);
            Objects.requireNonNull(type);
            Objects.requireNonNull(issuedAt);
            Objects.requireNonNull(expiresAt);
            Objects.requireNonNull(signature);

            if (expiresAt.isBefore(issuedAt)
                    || expiresAt.equals(issuedAt)) {
                throw new IllegalArgumentException(
                        "Invalid certificate validity interval."
                );
            }
        }

        String unsignedPayload() {
            return String.join(
                    "|",
                    serial,
                    subject,
                    issuer,
                    publicKey,
                    issuerFingerprint,
                    type.name(),
                    issuedAt.toString(),
                    expiresAt.toString()
            );
        }

        String fingerprint() {
            return Crypto.sha256(
                    (unsignedPayload() + signature)
                            .getBytes(StandardCharsets.UTF_8)
            );
        }
    }

    record RevocationRecord(
            String serial,
            RevocationReason reason,
            Instant revokedAt
    ) {}

    record TrustResult(
            TrustDecision decision,
            String explanation
    ) {}

    // ========================================================
    // POLICY MODEL
    // ========================================================

    record IssuancePolicy(
            int maximumValidityDays,
            boolean allowEndEntityIssuance,
            boolean requireUniqueSubject
    ) {

        IssuancePolicy {
            if (maximumValidityDays < 1) {
                throw new IllegalArgumentException(
                        "Maximum validity must be positive."
                );
            }
        }

        static IssuancePolicy enterpriseDefault() {
            return new IssuancePolicy(
                    397,
                    true,
                    true
            );
        }
    }

    // ========================================================
    // CERTIFICATE AUTHORITY
    // ========================================================

    static class CertificateAuthority {

        private final String name;

        private final CertificateType type;

        private final KeyPair keyPair;

        private final String fingerprint;

        private final CertificateAuthority parent;

        private final IssuancePolicy policy;

        private Certificate caCertificate;

        private final Map<String, Certificate> issued =
                new HashMap<>();

        private final Map<String, RevocationRecord> revoked =
                new HashMap<>();

        private final Set<String> subjects =
                new HashSet<>();

        CertificateAuthority(
                String name,
                CertificateType type,
                CertificateAuthority parent,
                IssuancePolicy policy
        ) {

            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException(
                        "CA name is required."
                );
            }

            this.name = name;
            this.type = Objects.requireNonNull(type);
            this.parent = parent;
            this.policy = Objects.requireNonNull(policy);

            if (type == CertificateType.ROOT
                    && parent != null) {
                throw new PolicyViolationException(
                        "Root CA cannot have a parent."
                );
            }

            if (type != CertificateType.ROOT
                    && parent == null) {
                throw new PolicyViolationException(
                        "Non-root CA requires a parent."
                );
            }

            if (parent != null
                    && parent.type == CertificateType.END_ENTITY) {
                throw new PolicyViolationException(
                        "End-entity cannot issue certificates."
                );
            }

            this.keyPair = Crypto.generateEd25519();

            this.fingerprint = Crypto.fingerprint(
                    keyPair.getPublic().getEncoded()
            );
        }

        String name() {
            return name;
        }

        CertificateType type() {
            return type;
        }

        String fingerprint() {
            return fingerprint;
        }

        PublicKey publicKey() {
            return keyPair.getPublic();
        }

        Certificate caCertificate() {
            return caCertificate;
        }

        void initializeCA(int validityDays) {

            if (caCertificate != null) {
                throw new PolicyViolationException(
                        "CA certificate already initialized."
                );
            }

            if (validityDays < 1) {
                throw new IllegalArgumentException(
                        "CA validity must be positive."
                );
            }

            Instant issued = Instant.now();

            Instant expires = issued.plus(
                    validityDays,
                    ChronoUnit.DAYS
            );

            String serial = UUID.randomUUID().toString();

            CertificateType certificateType = type;

            String issuerName =
                    parent == null ? name : parent.name;

            String issuerFingerprint =
                    parent == null
                            ? fingerprint
                            : parent.fingerprint;

            Certificate unsigned = new Certificate(
                    serial,
                    name,
                    issuerName,
                    keyPair.getPublic().toString(),
                    issuerFingerprint,
                    certificateType,
                    issued,
                    expires,
                    "UNSIGNED"
            );

            CertificateAuthority signingAuthority =
                    parent == null ? this : parent;

            String signature = java.util.Base64.getEncoder()
                    .encodeToString(
                            Crypto.sign(
                                    signingAuthority.keyPair.getPrivate(),
                                    unsigned.unsignedPayload()
                                            .getBytes(StandardCharsets.UTF_8)
                            )
                    );

            caCertificate = new Certificate(
                    serial,
                    name,
                    issuerName,
                    keyPair.getPublic().toString(),
                    issuerFingerprint,
                    certificateType,
                    issued,
                    expires,
                    signature
            );
        }

        Certificate issue(
                String subject,
                PublicKey subjectPublicKey,
                int validityDays
        ) {

            if (caCertificate == null) {
                throw new PolicyViolationException(
                        "CA must be initialized before issuance."
                );
            }

            if (type == CertificateType.END_ENTITY) {
                throw new PolicyViolationException(
                        "End-entity cannot issue certificates."
                );
            }

            if (!policy.allowEndEntityIssuance()) {
                throw new PolicyViolationException(
                        "Issuance disabled by policy."
                );
            }

            if (subject == null || subject.isBlank()) {
                throw new IllegalArgumentException(
                        "Subject is required."
                );
            }

            Objects.requireNonNull(subjectPublicKey);

            if (
                    validityDays < 1 ||
                    validityDays > policy.maximumValidityDays()
            ) {
                throw new PolicyViolationException(
                        "Requested lifetime exceeds CA policy."
                );
            }

            if (
                    policy.requireUniqueSubject() &&
                    subjects.contains(subject)
            ) {
                throw new PolicyViolationException(
                        "Duplicate subject is not permitted."
                );
            }

            Instant issuedAt = Instant.now();

            Instant expiresAt = issuedAt.plus(
                    validityDays,
                    ChronoUnit.DAYS
            );

            String serial = UUID.randomUUID().toString();

            String encodedPublicKey =
                    java.util.Base64.getEncoder().encodeToString(
                            subjectPublicKey.getEncoded()
                    );

            Certificate unsigned = new Certificate(
                    serial,
                    subject,
                    name,
                    encodedPublicKey,
                    fingerprint,
                    CertificateType.END_ENTITY,
                    issuedAt,
                    expiresAt,
                    "UNSIGNED"
            );

            String signed = java.util.Base64.getEncoder()
                    .encodeToString(
                            Crypto.sign(
                                    keyPair.getPrivate(),
                                    unsigned.unsignedPayload()
                                            .getBytes(StandardCharsets.UTF_8)
                            )
                    );

            Certificate certificate = new Certificate(
                    serial,
                    subject,
                    name,
                    encodedPublicKey,
                    fingerprint,
                    CertificateType.END_ENTITY,
                    issuedAt,
                    expiresAt,
                    signed
            );

            issued.put(serial, certificate);
            subjects.add(subject);

            return certificate;
        }

        CertificateStatus status(
                String serial,
                Instant now
        ) {

            Certificate certificate = issued.get(serial);

            if (certificate == null) {
                return CertificateStatus.UNKNOWN;
            }

            if (revoked.containsKey(serial)) {
                return CertificateStatus.REVOKED;
            }

            if (!now.isBefore(certificate.expiresAt())) {
                return CertificateStatus.EXPIRED;
            }

            return CertificateStatus.VALID;
        }

        void revoke(
                String serial,
                RevocationReason reason
        ) {

            if (!issued.containsKey(serial)) {
                throw new CertificateException(
                        "Certificate not issued by this CA."
                );
            }

            if (revoked.containsKey(serial)) {
                throw new CertificateException(
                        "Certificate already revoked."
                );
            }

            revoked.put(
                    serial,
                    new RevocationRecord(
                            serial,
                            Objects.requireNonNull(reason),
                            Instant.now()
                    )
            );
        }

        boolean verifies(Certificate certificate) {

            if (
                    !certificate.issuerFingerprint()
                            .equals(fingerprint)
            ) {
                return false;
            }

            byte[] signature;

            try {
                signature = java.util.Base64.getDecoder()
                        .decode(certificate.signature());
            } catch (IllegalArgumentException exception) {
                return false;
            }

            return Crypto.verify(
                    keyPair.getPublic(),
                    certificate.unsignedPayload()
                            .getBytes(StandardCharsets.UTF_8),
                    signature
            );
        }

        boolean hasIssued(String serial) {
            return issued.containsKey(serial);
        }
    }

    // ========================================================
    // TRUST STORE
    // ========================================================

    static class TrustStore {

        private final Map<String, CertificateAuthority> roots =
                new HashMap<>();

        void addRoot(CertificateAuthority authority) {

            if (authority.type() != CertificateType.ROOT) {
                throw new PolicyViolationException(
                        "Only root authorities can be trust anchors."
                );
            }

            if (authority.caCertificate() == null) {
                throw new PolicyViolationException(
                        "Root certificate is not initialized."
                );
            }

            roots.put(
                    authority.fingerprint(),
                    authority
            );
        }

        CertificateAuthority find(String fingerprint) {
            return roots.get(fingerprint);
        }

        boolean contains(String fingerprint) {
            return roots.containsKey(fingerprint);
        }
    }

    // ========================================================
    // BLOCKCHAIN DATA STRUCTURES
    // ========================================================

    record Block(
            long index,
            Instant timestamp,
            String certificateFingerprint,
            String previousHash,
            String hash
    ) {}

    static class CertificateBlockchain {

        private final List<Block> blocks =
                new ArrayList<>();

        CertificateBlockchain() {

            Block genesis = createBlock(
                    "GENESIS",
                    "0".repeat(64)
            );

            blocks.add(genesis);
        }

        private String calculateHash(
                long index,
                Instant timestamp,
                String fingerprint,
                String previousHash
        ) {

            String payload = String.join(
                    "|",
                    Long.toString(index),
                    timestamp.toString(),
                    fingerprint,
                    previousHash
            );

            return Crypto.sha256(
                    payload.getBytes(StandardCharsets.UTF_8)
            );
        }

        private Block createBlock(
                String fingerprint,
                String previousHash
        ) {

            long index = blocks.size();

            Instant timestamp = Instant.now();

            String hash = calculateHash(
                    index,
                    timestamp,
                    fingerprint,
                    previousHash
            );

            return new Block(
                    index,
                    timestamp,
                    fingerprint,
                    previousHash,
                    hash
            );
        }

        synchronized Block anchor(String fingerprint) {

            if (
                    fingerprint == null ||
                    !fingerprint.matches("[a-f0-9]{64}")
            ) {
                throw new IllegalArgumentException(
                        "Invalid SHA-256 fingerprint."
                );
            }

            if (contains(fingerprint)) {
                throw new CertificateException(
                        "Certificate already anchored."
                );
            }

            Block previous = blocks.get(
                    blocks.size() - 1
            );

            Block next = createBlock(
                    fingerprint,
                    previous.hash()
            );

            blocks.add(next);

            return next;
        }

        boolean contains(String fingerprint) {

            return blocks.stream().anyMatch(
                    block -> block.certificateFingerprint()
                            .equals(fingerprint)
            );
        }

        boolean verifyIntegrity() {

            for (int i = 0; i < blocks.size(); i++) {

                Block block = blocks.get(i);

                String expectedPrevious =
                        i == 0
                                ? "0".repeat(64)
                                : blocks.get(i - 1).hash();

                if (block.index() != i) {
                    return false;
                }

                if (!block.previousHash().equals(
                        expectedPrevious
                )) {
                    return false;
                }

                String expectedHash = calculateHash(
                        block.index(),
                        block.timestamp(),
                        block.certificateFingerprint(),
                        block.previousHash()
                );

                if (!expectedHash.equals(block.hash())) {
                    return false;
                }
            }

            return true;
        }

        List<Block> getBlocks() {
            return Collections.unmodifiableList(blocks);
        }
    }

    // ========================================================
    // CERTIFICATE CHAIN VALIDATOR
    // ========================================================

    static class CertificateChainValidator {

        private final TrustStore trustStore;

        CertificateChainValidator(TrustStore trustStore) {
            this.trustStore = trustStore;
        }

        boolean validateIntermediate(
                CertificateAuthority intermediate
        ) {

            if (
                    intermediate.type() !=
                    CertificateType.INTERMEDIATE
            ) {
                return false;
            }

            CertificateAuthority parent =
                    intermediate.parent;

            if (parent == null) {
                return false;
            }

            if (!trustStore.contains(parent.fingerprint())) {
                return false;
            }

            Certificate certificate =
                    intermediate.caCertificate();

            if (certificate == null) {
                return false;
            }

            if (
                    !certificate.issuerFingerprint()
                            .equals(parent.fingerprint())
            ) {
                return false;
            }

            return Crypto.verify(
                    parent.publicKey(),
                    certificate.unsignedPayload()
                            .getBytes(StandardCharsets.UTF_8),
                    java.util.Base64.getDecoder().decode(
                            certificate.signature()
                    )
            );
        }
    }

    // ========================================================
    // ENTERPRISE TRUST EVALUATION SERVICE
    // ========================================================

    static class TrustEvaluationService {

        private final CertificateBlockchain blockchain;

        TrustEvaluationService(
                CertificateBlockchain blockchain
        ) {
            this.blockchain = blockchain;
        }

        TrustResult evaluate(
                Certificate certificate,
                CertificateAuthority issuer,
                Instant now
        ) {

            if (!issuer.hasIssued(certificate.serial())) {
                return new TrustResult(
                        TrustDecision.UNTRUSTED,
                        "Certificate is not registered with its issuer."
                );
            }

            CertificateStatus status = issuer.status(
                    certificate.serial(),
                    now
            );

            if (status == CertificateStatus.REVOKED) {
                return new TrustResult(
                        TrustDecision.REVOKED,
                        "Certificate has been revoked."
                );
            }

            if (status == CertificateStatus.EXPIRED) {
                return new TrustResult(
                        TrustDecision.EXPIRED,
                        "Certificate has expired."
                );
            }

            if (!issuer.verifies(certificate)) {
                return new TrustResult(
                        TrustDecision.INVALID_SIGNATURE,
                        "Issuer signature verification failed."
                );
            }

            if (!blockchain.verifyIntegrity()) {
                return new TrustResult(
                        TrustDecision.UNTRUSTED,
                        "Blockchain integrity check failed."
                );
            }

            if (!blockchain.contains(certificate.fingerprint())) {
                return new TrustResult(
                        TrustDecision.UNANCHORED,
                        "Certificate fingerprint is not anchored."
                );
            }

            return new TrustResult(
                    TrustDecision.TRUSTED,
                    "Certificate passed the configured validation checks."
            );
        }
    }

    // ========================================================
    // EXECUTABLE ENTERPRISE SCENARIO
    // ========================================================

    public static void main(String[] args) {

        System.out.println(
                "\nENTERPRISE CERTIFICATE GOVERNANCE SYSTEM"
        );

        // Root CA policy.
        IssuancePolicy rootPolicy =
                IssuancePolicy.enterpriseDefault();

        CertificateAuthority root =
                new CertificateAuthority(
                        "Enterprise Root CA",
                        CertificateType.ROOT,
                        null,
                        rootPolicy
                );

        root.initializeCA(3650);

        // Intermediate CA.
        CertificateAuthority intermediate =
                new CertificateAuthority(
                        "Enterprise Issuing CA",
                        CertificateType.INTERMEDIATE,
                        root,
                        rootPolicy
                );

        intermediate.initializeCA(1825);

        // Trust anchor registration.
        TrustStore trustStore = new TrustStore();

        trustStore.addRoot(root);

        // Validate the intermediate against the root.
        CertificateChainValidator chainValidator =
                new CertificateChainValidator(trustStore);

        boolean chainValid =
                chainValidator.validateIntermediate(intermediate);

        System.out.println(
                "\nIntermediate chain valid: " + chainValid
        );

        if (!chainValid) {
            throw new VerificationException(
                    "Intermediate certificate chain is invalid."
            );
        }

        // Generate subject key pair.
        KeyPair subjectKeys = Crypto.generateEd25519();

        // Issue an end-entity certificate.
        Certificate certificate = intermediate.issue(
                "payments.enterprise.example",
                subjectKeys.getPublic(),
                90
        );

        System.out.println("\nCERTIFICATE ISSUANCE");
        System.out.println("Serial: " + certificate.serial());
        System.out.println("Subject: " + certificate.subject());
        System.out.println("Issuer: " + certificate.issuer());
        System.out.println(
                "Fingerprint: " + certificate.fingerprint()
        );

        // Blockchain anchoring.
        CertificateBlockchain blockchain =
                new CertificateBlockchain();

        Block anchoredBlock = blockchain.anchor(
                certificate.fingerprint()
        );

        System.out.println("\nBLOCKCHAIN ANCHOR");
        System.out.println("Block index: " + anchoredBlock.index());
        System.out.println("Block hash: " + anchoredBlock.hash());
        System.out.println(
                "Integrity: " + blockchain.verifyIntegrity()
        );

        // Evaluate end-entity trust.
        TrustEvaluationService evaluator =
                new TrustEvaluationService(blockchain);

        TrustResult result = evaluator.evaluate(
                certificate,
                intermediate,
                Instant.now()
        );

        System.out.println("\nTRUST DECISION");
        System.out.println("Decision: " + result.decision());
        System.out.println("Reason: " + result.explanation());

        // Demonstrate policy failure.
        try {
            intermediate.issue(
                    "invalid.enterprise.example",
                    subjectKeys.getPublic(),
                    500
            );
        } catch (PolicyViolationException exception) {
            System.out.println(
                    "\nPOLICY REJECTION: " + exception.getMessage()
            );
        }

        // Revoke the certificate.
        intermediate.revoke(
                certificate.serial(),
                RevocationReason.KEY_COMPROMISE
        );

        result = evaluator.evaluate(
                certificate,
                intermediate,
                Instant.now()
        );

        System.out.println("\nAFTER REVOCATION");
        System.out.println("Decision: " + result.decision());
        System.out.println("Reason: " + result.explanation());

        // Unknown serial.
        System.out.println(
                "\nUNKNOWN SERIAL STATUS: " +
                        intermediate.status(
                                "UNKNOWN",
                                Instant.now()
                        )
        );

        // Duplicate blockchain anchoring.
        try {
            blockchain.anchor(certificate.fingerprint());
        } catch (CertificateException exception) {
            System.out.println(
                    "DUPLICATE ANCHOR REJECTED: "
                            + exception.getMessage()
            );
        }

        // Ledger audit.
        System.out.println("\nBLOCKCHAIN AUDIT");

        for (Block block : blockchain.getBlocks()) {
            System.out.println(
                    "Index=" + block.index()
                            + ", Fingerprint="
                            + block.certificateFingerprint()
                            + ", Hash=" + block.hash()
            );
        }

        System.out.println("\nDEMONSTRATION COMPLETED");
    }
}
