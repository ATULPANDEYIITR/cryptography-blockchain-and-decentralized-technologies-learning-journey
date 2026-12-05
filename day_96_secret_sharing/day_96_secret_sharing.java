import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Shamir Secret Sharing
 *
 * Enterprise-oriented threshold secret management.
 *
 * Java 17 features:
 * - Records for immutable domain objects.
 * - Interfaces for policy abstraction.
 * - SecureRandom for coefficient generation.
 * - Finite-field arithmetic.
 * - Lagrange interpolation.
 * - Explicit lifecycle transitions.
 * - Validation and custom exceptions.
 * - Immutable collections.
 * - Service-based architecture.
 *
 * Compile:
 *   javac SecretSharing.java
 *
 * Run:
 *   java SecretSharing
 */
public class SecretSharing {

    private static final long PRIME = 2_147_483_647L;

    public enum SessionStatus {
        CREATED,
        DISTRIBUTED,
        RECOVERY_REQUESTED,
        RECOVERED,
        FAILED
    }

    public enum ParticipantRole {
        CUSTODIAN,
        SECURITY_OFFICER,
        SYSTEM_ADMINISTRATOR,
        AUDITOR
    }

    public static class SecretSharingException
            extends RuntimeException {

        public SecretSharingException(String message) {
            super(message);
        }
    }

    public static class InvalidConfigurationException
            extends SecretSharingException {

        public InvalidConfigurationException(String message) {
            super(message);
        }
    }

    public static class InsufficientSharesException
            extends SecretSharingException {

        public InsufficientSharesException(String message) {
            super(message);
        }
    }

    public static class InvalidShareException
            extends SecretSharingException {

        public InvalidShareException(String message) {
            super(message);
        }
    }

    public static class UnauthorizedRecoveryException
            extends SecretSharingException {

        public UnauthorizedRecoveryException(String message) {
            super(message);
        }
    }

    public record Share(long x, long y) {

        public Share {
            if (x <= 0 || x >= PRIME) {
                throw new InvalidShareException(
                    "Invalid share coordinate."
                );
            }

            if (y < 0 || y >= PRIME) {
                throw new InvalidShareException(
                    "Invalid share value."
                );
            }
        }
    }

    public record Participant(
        String identifier,
        ParticipantRole role,
        boolean active
    ) {

        public Participant {
            if (
                identifier == null ||
                identifier.isBlank() ||
                identifier.length() > 100
            ) {
                throw new InvalidConfigurationException(
                    "Invalid participant identifier."
                );
            }

            Objects.requireNonNull(role);
        }
    }

    public record SharingPolicy(
        int threshold,
        int participantCount,
        Set<ParticipantRole> eligibleRoles,
        boolean requireDistinctParticipants
    ) {

        public SharingPolicy {
            if (
                threshold < 2 ||
                threshold > participantCount ||
                participantCount >= PRIME
            ) {
                throw new InvalidConfigurationException(
                    "Invalid threshold configuration."
                );
            }

            if (
                eligibleRoles == null ||
                eligibleRoles.isEmpty()
            ) {
                throw new InvalidConfigurationException(
                    "At least one eligible role is required."
                );
            }

            eligibleRoles = Set.copyOf(eligibleRoles);
        }
    }

    public record Distribution(
        String sessionId,
        SharingPolicy policy,
        List<Share> shares,
        List<Participant> participants,
        SessionStatus status
    ) {

        public Distribution {
            Objects.requireNonNull(sessionId);
            Objects.requireNonNull(policy);
            Objects.requireNonNull(status);

            shares = List.copyOf(shares);
            participants = List.copyOf(participants);
        }

        public Distribution withStatus(SessionStatus newStatus) {
            return new Distribution(
                sessionId,
                policy,
                shares,
                participants,
                newStatus
            );
        }
    }

    public interface RandomCoefficientProvider {
        long nextCoefficient();
    }

    public static final class SecureCoefficientProvider
            implements RandomCoefficientProvider {

        private final SecureRandom random = new SecureRandom();

        @Override
        public long nextCoefficient() {
            return random.nextInt((int) PRIME);
        }
    }

    public static final class FiniteField {

        private FiniteField() {}

        public static long mod(long value) {
            return Math.floorMod(value, PRIME);
        }

        public static long add(long a, long b) {
            return mod(a + b);
        }

        public static long subtract(long a, long b) {
            return mod(a - b);
        }

        public static long multiply(long a, long b) {
            // Maximum intermediate product fits in signed long.
            return (a * b) % PRIME;
        }

        public static long power(long base, long exponent) {
            if (exponent < 0) {
                throw new InvalidShareException(
                    "Negative exponent."
                );
            }

            long result = 1;
            base = mod(base);

            while (exponent > 0) {
                if ((exponent & 1L) != 0) {
                    result = multiply(result, base);
                }

                base = multiply(base, base);
                exponent >>= 1;
            }

            return result;
        }

        public static long inverse(long value) {
            value = mod(value);

            if (value == 0) {
                throw new InvalidShareException(
                    "Zero has no multiplicative inverse."
                );
            }

            return power(value, PRIME - 2);
        }
    }

    public static final class Polynomial {

        private final List<Long> coefficients;

        public Polynomial(List<Long> coefficients) {
            if (
                coefficients == null ||
                coefficients.size() < 2
            ) {
                throw new InvalidConfigurationException(
                    "Polynomial degree must be at least one."
                );
            }

            this.coefficients = List.copyOf(coefficients);

            for (long coefficient : coefficients) {
                if (coefficient < 0 || coefficient >= PRIME) {
                    throw new InvalidConfigurationException(
                        "Polynomial coefficient outside field."
                    );
                }
            }
        }

        public long evaluate(long x) {
            long result = 0;

            for (
                int i = coefficients.size() - 1;
                i >= 0;
                i--
            ) {
                result = FiniteField.add(
                    FiniteField.multiply(result, x),
                    coefficients.get(i)
                );
            }

            return result;
        }
    }

    public static final class ParticipantAuthorizationService {

        public void validateParticipants(
            List<Participant> participants,
            SharingPolicy policy
        ) {
            if (participants == null) {
                throw new InvalidConfigurationException(
                    "Participant list is required."
                );
            }

            if (participants.size() != policy.participantCount()) {
                throw new InvalidConfigurationException(
                    "Participant count does not match policy."
                );
            }

            Set<String> identifiers = new HashSet<>();

            for (Participant participant : participants) {
                Objects.requireNonNull(participant);

                if (!participant.active()) {
                    throw new UnauthorizedRecoveryException(
                        "Inactive participant: "
                            + participant.identifier()
                    );
                }

                if (
                    !policy.eligibleRoles().contains(
                        participant.role()
                    )
                ) {
                    throw new UnauthorizedRecoveryException(
                        "Participant has an ineligible role: "
                            + participant.identifier()
                    );
                }

                if (
                    policy.requireDistinctParticipants() &&
                    !identifiers.add(participant.identifier())
                ) {
                    throw new InvalidConfigurationException(
                        "Participant identifiers must be unique."
                    );
                }
            }
        }

        public void authorizeRecovery(
            List<Participant> custodians,
            SharingPolicy policy
        ) {
            if (custodians.size() < policy.threshold()) {
                throw new InsufficientSharesException(
                    "Insufficient authorized custodians."
                );
            }

            Set<String> identifiers = custodians.stream()
                .map(Participant::identifier)
                .collect(Collectors.toSet());

            if (identifiers.size() != custodians.size()) {
                throw new UnauthorizedRecoveryException(
                    "A participant cannot authorize recovery twice."
                );
            }

            for (Participant participant : custodians) {
                if (
                    !participant.active() ||
                    !policy.eligibleRoles().contains(
                        participant.role()
                    )
                ) {
                    throw new UnauthorizedRecoveryException(
                        "Unauthorized recovery participant."
                    );
                }
            }
        }
    }

    public static final class SecretDistributionService {

        private final RandomCoefficientProvider randomProvider;

        private final ParticipantAuthorizationService authorization;

        public SecretDistributionService(
            RandomCoefficientProvider randomProvider,
            ParticipantAuthorizationService authorization
        ) {
            this.randomProvider = Objects.requireNonNull(
                randomProvider
            );

            this.authorization = Objects.requireNonNull(
                authorization
            );
        }

        public Distribution distribute(
            String sessionId,
            long secret,
            SharingPolicy policy,
            List<Participant> participants
        ) {
            if (
                sessionId == null ||
                sessionId.isBlank() ||
                sessionId.length() > 100
            ) {
                throw new InvalidConfigurationException(
                    "Invalid session identifier."
                );
            }

            if (secret < 0 || secret >= PRIME) {
                throw new InvalidConfigurationException(
                    "Secret outside finite field."
                );
            }

            authorization.validateParticipants(
                participants,
                policy
            );

            List<Long> coefficients = new ArrayList<>();

            coefficients.add(secret);

            for (int i = 1; i < policy.threshold(); i++) {
                coefficients.add(
                    randomProvider.nextCoefficient()
                );
            }

            Polynomial polynomial = new Polynomial(coefficients);

            List<Share> shares = new ArrayList<>();

            for (
                int i = 1;
                i <= policy.participantCount();
                i++
            ) {
                shares.add(
                    new Share(i, polynomial.evaluate(i))
                );
            }

            return new Distribution(
                sessionId,
                policy,
                shares,
                participants,
                SessionStatus.DISTRIBUTED
            );
        }
    }

    public static final class RecoveryService {

        public long reconstruct(
            List<Share> shares,
            int threshold
        ) {
            if (threshold < 2) {
                throw new InvalidConfigurationException(
                    "Invalid recovery threshold."
                );
            }

            if (shares == null || shares.size() < threshold) {
                throw new InsufficientSharesException(
                    "Insufficient shares for recovery."
                );
            }

            Set<Long> coordinates = new HashSet<>();

            for (Share share : shares) {
                Objects.requireNonNull(share);

                if (!coordinates.add(share.x())) {
                    throw new InvalidShareException(
                        "Duplicate share coordinate."
                    );
                }
            }

            long secret = 0;

            for (Share current : shares) {
                long numerator = 1;
                long denominator = 1;

                for (Share other : shares) {
                    if (current.x() == other.x()) {
                        continue;
                    }

                    numerator = FiniteField.multiply(
                        numerator,
                        FiniteField.mod(-other.x())
                    );

                    denominator = FiniteField.multiply(
                        denominator,
                        FiniteField.subtract(
                            current.x(),
                            other.x()
                        )
                    );
                }

                long basis = FiniteField.multiply(
                    numerator,
                    FiniteField.inverse(denominator)
                );

                secret = FiniteField.add(
                    secret,
                    FiniteField.multiply(current.y(), basis)
                );
            }

            return secret;
        }
    }

    public static final class RepositoryKeyManagementService {

        private final SecretDistributionService distributionService;
        private final RecoveryService recoveryService;
        private final ParticipantAuthorizationService authorization;

        public RepositoryKeyManagementService() {
            this.authorization =
                new ParticipantAuthorizationService();

            this.distributionService =
                new SecretDistributionService(
                    new SecureCoefficientProvider(),
                    authorization
                );

            this.recoveryService = new RecoveryService();
        }

        public Distribution createRepositoryKeyDistribution(
            long secret,
            List<Participant> custodians
        ) {
            SharingPolicy policy = new SharingPolicy(
                3,
                5,
                Set.of(
                    ParticipantRole.CUSTODIAN,
                    ParticipantRole.SECURITY_OFFICER
                ),
                true
            );

            return distributionService.distribute(
                "REPOSITORY-KEY-001",
                secret,
                policy,
                custodians
            );
        }

        public long recoverRepositoryKey(
            Distribution distribution,
            List<Share> submittedShares,
            List<Participant> authorizingCustodians
        ) {
            if (
                distribution.status() != SessionStatus.DISTRIBUTED
            ) {
                throw new InvalidConfigurationException(
                    "Distribution is not available for recovery."
                );
            }

            authorization.authorizeRecovery(
                authorizingCustodians,
                distribution.policy()
            );

            if (
                submittedShares.size() !=
                authorizingCustodians.size()
            ) {
                throw new UnauthorizedRecoveryException(
                    "Each authorizing custodian must supply one share."
                );
            }

            // Verify submitted shares belong to the distribution.
            Set<Share> issuedShares = new HashSet<>(
                distribution.shares()
            );

            for (Share submitted : submittedShares) {
                if (!issuedShares.contains(submitted)) {
                    throw new UnauthorizedRecoveryException(
                        "Unrecognized or altered share submitted."
                    );
                }
            }

            return recoveryService.reconstruct(
                submittedShares,
                distribution.policy().threshold()
            );
        }
    }

    private static List<Participant> createParticipants() {
        return List.of(
            new Participant(
                "CUSTODIAN-01",
                ParticipantRole.CUSTODIAN,
                true
            ),
            new Participant(
                "CUSTODIAN-02",
                ParticipantRole.CUSTODIAN,
                true
            ),
            new Participant(
                "SECURITY-03",
                ParticipantRole.SECURITY_OFFICER,
                true
            ),
            new Participant(
                "CUSTODIAN-04",
                ParticipantRole.CUSTODIAN,
                true
            ),
            new Participant(
                "SECURITY-05",
                ParticipantRole.SECURITY_OFFICER,
                true
            )
        );
    }

    private static void runTests(
        RepositoryKeyManagementService service
    ) {
        long originalSecret = 123456789L;

        Distribution distribution =
            service.createRepositoryKeyDistribution(
                originalSecret,
                createParticipants()
            );

        List<Share> shares = distribution.shares();

        // Verify all threshold combinations.
        for (int i = 0; i < shares.size(); i++) {
            for (int j = i + 1; j < shares.size(); j++) {
                for (int k = j + 1; k < shares.size(); k++) {
                    long recovered = service.recoverRepositoryKey(
                        distribution,
                        List.of(
                            shares.get(i),
                            shares.get(j),
                            shares.get(k)
                        ),
                        List.of(
                            distribution.participants().get(i),
                            distribution.participants().get(j),
                            distribution.participants().get(k)
                        )
                    );

                    if (recovered != originalSecret) {
                        throw new AssertionError(
                            "Threshold reconstruction failed."
                        );
                    }
                }
            }
        }

        try {
            new RecoveryService().reconstruct(
                shares.subList(0, 2),
                3
            );

            throw new AssertionError(
                "Insufficient-share validation failed."
            );
        } catch (InsufficientSharesException expected) {
            // Expected failure.
        }

        try {
            new RecoveryService().reconstruct(
                List.of(shares.get(0), shares.get(0), shares.get(1)),
                3
            );

            throw new AssertionError(
                "Duplicate-share validation failed."
            );
        } catch (InvalidShareException expected) {
            // Expected failure.
        }

        System.out.println("All Java 17 tests passed.");
    }

    public static void main(String[] args) {
        try {
            RepositoryKeyManagementService service =
                new RepositoryKeyManagementService();

            long originalSecret = 123456789L;

            Distribution distribution =
                service.createRepositoryKeyDistribution(
                    originalSecret,
                    createParticipants()
                );

            System.out.println("ENTERPRISE SECRET MANAGEMENT");
            System.out.println("=============================");

            System.out.println(
                "Session: " + distribution.sessionId()
            );

            System.out.println(
                "Threshold: " +
                distribution.policy().threshold()
            );

            System.out.println(
                "Participants: " +
                distribution.policy().participantCount()
            );

            System.out.println("\nDistributed shares:");

            for (int i = 0; i < distribution.shares().size(); i++) {
                System.out.println(
                    distribution.participants().get(i).identifier()
                    + " -> "
                    + distribution.shares().get(i)
                );
            }

            List<Share> recoveryShares = List.of(
                distribution.shares().get(0),
                distribution.shares().get(2),
                distribution.shares().get(4)
            );

            List<Participant> recoveryCustodians = List.of(
                distribution.participants().get(0),
                distribution.participants().get(2),
                distribution.participants().get(4)
            );

            long recovered = service.recoverRepositoryKey(
                distribution,
                recoveryShares,
                recoveryCustodians
            );

            System.out.println("\nRecovered secret: " + recovered);

            System.out.println(
                "Verification: " +
                (recovered == originalSecret ? "PASS" : "FAIL")
            );

            runTests(service);

        } catch (SecretSharingException error) {
            System.err.println(
                "Governance failure: " + error.getMessage()
            );

            System.exit(1);
        }
    }
}
