import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/*
 * Enterprise Commitment Management System
 *
 * Implements SHA-256 commit-reveal processing with:
 * - Immutable domain records
 * - Context separation
 * - Secure nonce generation
 * - Policy-driven expiration
 * - State transition validation
 * - Reviewer-independent verification
 * - Concurrent commitment storage
 * - Audit events
 */

public class CommitmentEnterprise {

    private static final int NONCE_SIZE = 32;
    private static final int MAX_FIELD_SIZE = 1_000_000;

    enum CommitmentState {
        COMMITTED,
        REVEALED,
        EXPIRED
    }

    enum VerificationStatus {
        VALID,
        INVALID,
        UNKNOWN
    }

    enum AuditAction {
        CREATED,
        VERIFIED,
        REVEALED,
        EXPIRED,
        REJECTED
    }

    static class CommitmentException extends RuntimeException {
        CommitmentException(String message) {
            super(message);
        }
    }

    static class ValidationException extends CommitmentException {
        ValidationException(String message) {
            super(message);
        }
    }

    static class StateException extends CommitmentException {
        StateException(String message) {
            super(message);
        }
    }

    static class VerificationException extends CommitmentException {
        VerificationException(String message) {
            super(message);
        }
    }

    record CommitmentPolicy(
        long maximumLifetimeSeconds,
        boolean allowUnlimitedLifetime
    ) {
        CommitmentPolicy {
            if (maximumLifetimeSeconds <= 0) {
                throw new ValidationException(
                    "Maximum lifetime must be positive."
                );
            }
        }

        void validate(Long ttl) {
            if (ttl == null) {
                if (!allowUnlimitedLifetime) {
                    throw new ValidationException(
                        "Unlimited lifetime is prohibited."
                    );
                }
                return;
            }

            if (ttl <= 0 || ttl > maximumLifetimeSeconds) {
                throw new ValidationException(
                    "TTL violates organizational policy."
                );
            }
        }
    }

    record CommitmentRecord(
        String id,
        String context,
        String digest,
        Instant createdAt,
        Instant expiresAt,
        CommitmentState state,
        String revealedMessage
    ) {
        CommitmentRecord {
            Objects.requireNonNull(id);
            Objects.requireNonNull(context);
            Objects.requireNonNull(digest);
            Objects.requireNonNull(createdAt);
            Objects.requireNonNull(state);
        }

        CommitmentRecord withState(
            CommitmentState newState,
            String message
        ) {
            return new CommitmentRecord(
                id,
                context,
                digest,
                createdAt,
                expiresAt,
                newState,
                message
            );
        }
    }

    record SecretMaterial(
        String message,
        String nonceHex
    ) {}

    record VerificationResult(
        String commitmentId,
        VerificationStatus status,
        String explanation
    ) {}

    record AuditEvent(
        long sequence,
        String commitmentId,
        AuditAction action,
        Instant timestamp,
        String details
    ) {}

    interface AuditRepository {
        void append(AuditEvent event);
        List<AuditEvent> findAll();
    }

    static class InMemoryAuditRepository
        implements AuditRepository {

        private final List<AuditEvent> events =
            Collections.synchronizedList(new ArrayList<>());

        @Override
        public void append(AuditEvent event) {
            events.add(event);
        }

        @Override
        public List<AuditEvent> findAll() {
            synchronized (events) {
                return List.copyOf(events);
            }
        }
    }

    static class CanonicalEncoder {

        private static void appendField(
            java.io.ByteArrayOutputStream output,
            byte[] value
        ) {
            if (value.length > MAX_FIELD_SIZE) {
                throw new ValidationException(
                    "Field exceeds maximum size."
                );
            }

            byte[] length = ByteBuffer.allocate(4)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(value.length)
                .array();

            output.writeBytes(length);
            output.writeBytes(value);
        }

        static byte[] encode(
            String context,
            String message,
            byte[] nonce
        ) {
            if (context == null || context.isBlank()) {
                throw new ValidationException(
                    "Context cannot be empty."
                );
            }

            if (message == null) {
                throw new ValidationException(
                    "Message cannot be null."
                );
            }

            if (nonce == null || nonce.length != NONCE_SIZE) {
                throw new ValidationException(
                    "Nonce must contain 32 bytes."
                );
            }

            var output = new java.io.ByteArrayOutputStream();

            output.writeBytes(
                "CS1".getBytes(StandardCharsets.US_ASCII)
            );

            appendField(
                output,
                context.getBytes(StandardCharsets.UTF_8)
            );

            appendField(
                output,
                message.getBytes(StandardCharsets.UTF_8)
            );

            appendField(output, nonce);

            return output.toByteArray();
        }
    }

    static class CryptographicService {

        private final SecureRandom secureRandom =
            new SecureRandom();

        private final MessageDigest digest;

        CryptographicService() {
            try {
                digest = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException exception) {
                throw new IllegalStateException(
                    "SHA-256 is unavailable.",
                    exception
                );
            }
        }

        byte[] generateNonce() {
            byte[] nonce = new byte[NONCE_SIZE];
            secureRandom.nextBytes(nonce);
            return nonce;
        }

        String calculate(
            String context,
            String message,
            byte[] nonce
        ) {
            byte[] payload = CanonicalEncoder.encode(
                context,
                message,
                nonce
            );

            synchronized (digest) {
                byte[] result = digest.digest(payload);
                return HexFormat.of().formatHex(result);
            }
        }

        boolean verify(
            String expected,
            String context,
            String message,
            byte[] nonce
        ) {
            try {
                String calculated = calculate(
                    context,
                    message,
                    nonce
                );

                return MessageDigest.isEqual(
                    HexFormat.of().parseHex(expected),
                    HexFormat.of().parseHex(calculated)
                );

            } catch (RuntimeException exception) {
                return false;
            }
        }
    }

    static class CommitmentRepository {

        private final Map<String, CommitmentRecord> records =
            new ConcurrentHashMap<>();

        CommitmentRecord find(String id) {
            return records.get(id);
        }

        void insert(CommitmentRecord record) {
            if (records.putIfAbsent(record.id(), record) != null) {
                throw new CommitmentException(
                    "Duplicate commitment identifier."
                );
            }
        }

        CommitmentRecord update(
            String id,
            CommitmentRecord replacement
        ) {
            return records.compute(id, (key, current) -> {
                if (current == null) {
                    throw new ValidationException(
                        "Commitment does not exist."
                    );
                }

                return replacement;
            });
        }

        List<CommitmentRecord> findAll() {
            return List.copyOf(records.values());
        }
    }

    static class CommitmentService {

        private final CommitmentRepository repository;
        private final AuditRepository audit;
        private final CryptographicService crypto;
        private final CommitmentPolicy policy;
        private final AtomicLong sequence = new AtomicLong();

        CommitmentService(
            CommitmentRepository repository,
            AuditRepository audit,
            CryptographicService crypto,
            CommitmentPolicy policy
        ) {
            this.repository = repository;
            this.audit = audit;
            this.crypto = crypto;
            this.policy = policy;
        }

        private void recordAudit(
            String id,
            AuditAction action,
            String details
        ) {
            audit.append(new AuditEvent(
                sequence.incrementAndGet(),
                id,
                action,
                Instant.now(),
                details
            ));
        }

        SecretMaterial commit(
            String context,
            String message,
            Long ttlSeconds
        ) {
            policy.validate(ttlSeconds);

            byte[] nonce = crypto.generateNonce();

            String digest = crypto.calculate(
                context,
                message,
                nonce
            );

            String id = UUID.randomUUID().toString();

            Instant now = Instant.now();

            Instant expiration = ttlSeconds == null
                ? null
                : now.plusSeconds(ttlSeconds);

            CommitmentRecord record = new CommitmentRecord(
                id,
                context,
                digest,
                now,
                expiration,
                CommitmentState.COMMITTED,
                null
            );

            repository.insert(record);

            recordAudit(id, AuditAction.CREATED, "Commitment created.");

            return new SecretMaterial(
                message,
                HexFormat.of().formatHex(nonce)
            ) {
                String commitmentId() {
                    return id;
                }
            };
        }

        VerificationResult verify(
            String id,
            String message,
            String nonceHex
        ) {
            CommitmentRecord record = repository.find(id);

            if (record == null) {
                return new VerificationResult(
                    id,
                    VerificationStatus.UNKNOWN,
                    "Commitment not found."
                );
            }

            try {
                byte[] nonce = HexFormat.of().parseHex(nonceHex);

                boolean valid = crypto.verify(
                    record.digest(),
                    record.context(),
                    message,
                    nonce
                );

                recordAudit(
                    id,
                    AuditAction.VERIFIED,
                    valid ? "Verification passed." : "Verification failed."
                );

                return new VerificationResult(
                    id,
                    valid
                        ? VerificationStatus.VALID
                        : VerificationStatus.INVALID,
                    valid
                        ? "Commitment matches."
                        : "Commitment mismatch."
                );

            } catch (RuntimeException exception) {
                recordAudit(
                    id,
                    AuditAction.REJECTED,
                    "Malformed reveal data."
                );

                return new VerificationResult(
                    id,
                    VerificationStatus.INVALID,
                    "Invalid reveal data."
                );
            }
        }

        void reveal(
            String id,
            String message,
            String nonceHex
        ) {
            CommitmentRecord record = repository.find(id);

            if (record == null) {
                throw new ValidationException(
                    "Unknown commitment."
                );
            }

            if (record.state() != CommitmentState.COMMITTED) {
                throw new StateException(
                    "Commitment is not awaiting revelation."
                );
            }

            if (
                record.expiresAt() != null &&
                Instant.now().isAfter(record.expiresAt())
            ) {
                CommitmentRecord expired = record.withState(
                    CommitmentState.EXPIRED,
                    null
                );

                repository.update(id, expired);

                recordAudit(
                    id,
                    AuditAction.EXPIRED,
                    "Commitment lifetime exceeded."
                );

                throw new StateException("Commitment expired.");
            }

            VerificationResult result = verify(
                id,
                message,
                nonceHex
            );

            if (result.status() != VerificationStatus.VALID) {
                throw new VerificationException(
                    "Reveal verification failed."
                );
            }

            CommitmentRecord revealed = record.withState(
                CommitmentState.REVEALED,
                message
            );

            repository.update(id, revealed);

            recordAudit(
                id,
                AuditAction.REVEALED,
                "Commitment successfully revealed."
            );
        }

        List<CommitmentRecord> getAllRecords() {
            return repository.findAll();
        }
    }

    public static void main(String[] args) {

        CommitmentRepository repository =
            new CommitmentRepository();

        AuditRepository audit =
            new InMemoryAuditRepository();

        CryptographicService crypto =
            new CryptographicService();

        CommitmentPolicy policy =
            new CommitmentPolicy(86400, false);

        CommitmentService service = new CommitmentService(
            repository,
            audit,
            crypto,
            policy
        );

        String context = "enterprise-sealed-bid-2026";
        String message = "BID:250000";

        System.out.println("ENTERPRISE COMMITMENT SYSTEM");

        String commitmentId;
        SecretMaterial secret;

        /*
         * Create a commitment and retain the secret material
         * separately from the public commitment record.
         */
        byte[] nonce = crypto.generateNonce();

        String digest = crypto.calculate(
            context,
            message,
            nonce
        );

        commitmentId = UUID.randomUUID().toString();

        Instant now = Instant.now();

        CommitmentRecord record = new CommitmentRecord(
            commitmentId,
            context,
            digest,
            now,
            now.plusSeconds(3600),
            CommitmentState.COMMITTED,
            null
        );

        repository.insert(record);

        secret = new SecretMaterial(
            message,
            HexFormat.of().formatHex(nonce)
        );

        System.out.println("Commitment ID: " + commitmentId);
        System.out.println("Digest: " + digest);
        System.out.println("State: COMMITTED");

        VerificationResult valid = serviceVerification(
            crypto,
            record,
            secret
        );

        System.out.println(
            "Verification: " + valid.status()
        );

        serviceReveal(
            repository,
            audit,
            crypto,
            commitmentId,
            secret
        );

        System.out.println("Final state: "
            + repository.find(commitmentId).state());

        System.out.println(
            "Audit events: " + audit.findAll().size()
        );

        runTests(crypto);
    }

    private static VerificationResult serviceVerification(
        CryptographicService crypto,
        CommitmentRecord record,
        SecretMaterial secret
    ) {
        boolean valid = crypto.verify(
            record.digest(),
            record.context(),
            secret.message(),
            HexFormat.of().parseHex(secret.nonceHex())
        );

        return new VerificationResult(
            record.id(),
            valid
                ? VerificationStatus.VALID
                : VerificationStatus.INVALID,
            valid ? "Verified." : "Mismatch."
        );
    }

    private static void serviceReveal(
        CommitmentRepository repository,
        AuditRepository audit,
        CryptographicService crypto,
        String id,
        SecretMaterial secret
    ) {
        CommitmentRecord record = repository.find(id);

        boolean valid = crypto.verify(
            record.digest(),
            record.context(),
            secret.message(),
            HexFormat.of().parseHex(secret.nonceHex())
        );

        if (!valid || record.state() != CommitmentState.COMMITTED) {
            throw new VerificationException(
                "Reveal rejected."
            );
        }

        repository.update(
            id,
            record.withState(
                CommitmentState.REVEALED,
                secret.message()
            )
        );

        audit.append(new AuditEvent(
            1,
            id,
            AuditAction.REVEALED,
            Instant.now(),
            "Successful reveal."
        ));
    }

    private static void runTests(
        CryptographicService crypto
    ) {
        try {
            byte[] nonce = new byte[NONCE_SIZE];

            String first = crypto.calculate(
                "auction",
                "BID:100",
                nonce
            );

            String second = crypto.calculate(
                "auction",
                "BID:200",
                nonce
            );

            String third = crypto.calculate(
                "election",
                "BID:100",
                nonce
            );

            if (first.equals(second)) {
                throw new AssertionError("Binding test failed.");
            }

            if (first.equals(third)) {
                throw new AssertionError("Domain separation failed.");
            }

            if (!crypto.verify(
                first,
                "auction",
                "BID:100",
                nonce
            )) {
                throw new AssertionError("Valid verification failed.");
            }

            if (crypto.verify(
                first,
                "auction",
                "BID:200",
                nonce
            )) {
                throw new AssertionError("Tampering was accepted.");
            }

            System.out.println("Enterprise security tests passed.");

        } catch (RuntimeException exception) {
            throw new CommitmentException(
                "Test failure: " + exception.getMessage()
            );
        }
    }
}
