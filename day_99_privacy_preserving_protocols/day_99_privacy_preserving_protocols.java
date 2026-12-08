import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/*
 * Privacy-Preserving Protocols
 *
 * Enterprise-oriented protocol model:
 * - Typed domain objects
 * - Consent enforcement
 * - Pseudonymous identifiers
 * - Contribution clipping
 * - Secure aggregation simulation
 * - Differential privacy
 * - Privacy-budget governance
 * - Explicit lifecycle transitions
 *
 * This is an educational simulation, not a production
 * cryptographic secure-aggregation implementation.
 */

public class PrivacyProtocolDemo {

    enum SessionState {
        CREATED,
        COLLECTING,
        AGGREGATED,
        RELEASED,
        ABORTED
    }

    enum ConsentStatus {
        GRANTED,
        WITHDRAWN,
        NOT_GRANTED
    }

    static class ProtocolException extends RuntimeException {
        ProtocolException(String message) {
            super(message);
        }
    }

    static class ConsentException extends ProtocolException {
        ConsentException(String message) {
            super(message);
        }
    }

    static class BudgetException extends ProtocolException {
        BudgetException(String message) {
            super(message);
        }
    }

    static class CohortException extends ProtocolException {
        CohortException(String message) {
            super(message);
        }
    }

    record PrivacyPolicy(
        int minimumParticipants,
        double clippingBound,
        double epsilon,
        double delta,
        double maximumBudget
    ) {
        PrivacyPolicy {
            if (minimumParticipants < 2 ||
                !Double.isFinite(clippingBound) ||
                !Double.isFinite(epsilon) ||
                !Double.isFinite(delta) ||
                !Double.isFinite(maximumBudget) ||
                clippingBound <= 0 ||
                epsilon <= 0 ||
                delta < 0 ||
                delta >= 1 ||
                maximumBudget < epsilon) {
                throw new IllegalArgumentException(
                    "Invalid privacy policy"
                );
            }
        }
    }

    record ParticipantId(String value) {
        ParticipantId {
            Objects.requireNonNull(value);

            if (value.isBlank() || value.length() > 256) {
                throw new IllegalArgumentException(
                    "Invalid participant identifier"
                );
            }
        }
    }

    record Contribution(ParticipantId participant, double value) {
        Contribution {
            Objects.requireNonNull(participant);

            if (!Double.isFinite(value)) {
                throw new IllegalArgumentException(
                    "Contribution must be finite"
                );
            }
        }
    }

    record ReleaseRecord(
        UUID releaseId,
        UUID sessionId,
        double noisySum,
        double epsilon,
        double delta,
        int cohortSize,
        Instant releasedAt
    ) {}

    interface ConsentRepository {
        ConsentStatus statusOf(ParticipantId participant);
    }

    static final class InMemoryConsentRepository
        implements ConsentRepository {

        private final Map<ParticipantId, ConsentStatus> statuses =
            new HashMap<>();

        void grant(ParticipantId participant) {
            statuses.put(participant, ConsentStatus.GRANTED);
        }

        void withdraw(ParticipantId participant) {
            statuses.put(participant, ConsentStatus.WITHDRAWN);
        }

        @Override
        public ConsentStatus statusOf(ParticipantId participant) {
            return statuses.getOrDefault(
                participant,
                ConsentStatus.NOT_GRANTED
            );
        }
    }

    static final class PseudonymService {

        private final byte[] secret;
        private final SecureRandom random = new SecureRandom();

        PseudonymService() {
            secret = new byte[32];
            random.nextBytes(secret);
        }

        ParticipantId identify(String identity) {
            if (identity == null || identity.isBlank() ||
                identity.length() > 256) {
                throw new IllegalArgumentException(
                    "Invalid identity"
                );
            }

            try {
                javax.crypto.Mac mac =
                    javax.crypto.Mac.getInstance("HmacSHA256");

                mac.init(new javax.crypto.spec.SecretKeySpec(
                    secret,
                    "HmacSHA256"
                ));

                byte[] digest = mac.doFinal(
                    identity.getBytes(
                        java.nio.charset.StandardCharsets.UTF_8
                    )
                );

                return new ParticipantId(
                    java.util.HexFormat.of().formatHex(digest)
                );

            } catch (java.security.GeneralSecurityException error) {
                throw new IllegalStateException(
                    "Pseudonym generation failed",
                    error
                );
            }
        }
    }

    static final class PrivacyLedger {

        private final double maximumBudget;
        private double spent = 0;
        private final List<ReleaseRecord> records =
            new ArrayList<>();

        PrivacyLedger(double maximumBudget) {
            this.maximumBudget = maximumBudget;
        }

        synchronized void reserve(double epsilon) {
            if (epsilon <= 0 ||
                spent + epsilon > maximumBudget + 1e-12) {
                throw new BudgetException(
                    "Privacy budget exhausted"
                );
            }

            spent += epsilon;
        }

        synchronized void rollback(double epsilon) {
            spent = Math.max(0, spent - epsilon);
        }

        synchronized void record(ReleaseRecord record) {
            records.add(record);
        }

        synchronized double remaining() {
            return maximumBudget - spent;
        }

        synchronized List<ReleaseRecord> history() {
            return Collections.unmodifiableList(
                new ArrayList<>(records)
            );
        }
    }

    static final class SecureAggregationService {

        private static final long PRIME =
            (1L << 61) - 1;

        private final SecureRandom random = new SecureRandom();

        private long randomMask() {
            long candidate;

            do {
                candidate = random.nextLong() & Long.MAX_VALUE;
            } while (candidate >= PRIME);

            return candidate;
        }

        private long encode(double value) {
            if (!Double.isFinite(value)) {
                throw new IllegalArgumentException(
                    "Non-finite contribution"
                );
            }

            double scaled = Math.round(value * 1000.0);

            if (Math.abs(scaled) >= PRIME / 4.0) {
                throw new IllegalArgumentException(
                    "Field range exceeded"
                );
            }

            return Math.floorMod((long) scaled, PRIME);
        }

        double aggregate(List<Double> values) {
            if (values.size() < 2) {
                throw new CohortException(
                    "At least two participants required"
                );
            }

            List<Long> masked = new ArrayList<>();

            for (double value : values) {
                masked.add(encode(value));
            }

            /*
             * Pairwise masks cancel modulo PRIME.
             * All data is visible to this in-process demonstration.
             */
            for (int i = 0; i < masked.size(); i++) {
                for (int j = i + 1; j < masked.size(); j++) {
                    long mask = randomMask();

                    masked.set(
                        i,
                        addMod(masked.get(i), mask)
                    );

                    masked.set(
                        j,
                        subtractMod(masked.get(j), mask)
                    );
                }
            }

            long total = 0;

            for (long value : masked) {
                total = addMod(total, value);
            }

            if (total > PRIME / 2) {
                total -= PRIME;
            }

            return total / 1000.0;
        }

        private long addMod(long a, long b) {
            return a >= PRIME - b
                ? a - (PRIME - b)
                : a + b;
        }

        private long subtractMod(long a, long b) {
            return a >= b
                ? a - b
                : PRIME - (b - a);
        }
    }

    static final class DifferentialPrivacyService {

        private final SecureRandom random = new SecureRandom();

        double applyLaplace(
            double value,
            double sensitivity,
            double epsilon
        ) {
            if (!Double.isFinite(value) ||
                sensitivity <= 0 ||
                epsilon <= 0) {
                throw new IllegalArgumentException(
                    "Invalid differential privacy parameters"
                );
            }

            double u = random.nextDouble() - 0.5;

            double noise =
                -(sensitivity / epsilon) *
                Math.signum(u) *
                Math.log1p(-2 * Math.abs(u));

            return value + noise;
        }
    }

    static final class PrivacySession {

        private final UUID sessionId = UUID.randomUUID();
        private final PrivacyPolicy policy;
        private final ConsentRepository consentRepository;
        private final SecureAggregationService aggregator;
        private final DifferentialPrivacyService differentialPrivacy;
        private final PrivacyLedger ledger;

        private final Map<ParticipantId, Double> contributions =
            new HashMap<>();

        private SessionState state = SessionState.CREATED;
        private Double aggregate;
        private ReleaseRecord release;

        PrivacySession(
            PrivacyPolicy policy,
            ConsentRepository consentRepository,
            SecureAggregationService aggregator,
            DifferentialPrivacyService differentialPrivacy
        ) {
            this.policy = Objects.requireNonNull(policy);
            this.consentRepository =
                Objects.requireNonNull(consentRepository);
            this.aggregator = Objects.requireNonNull(aggregator);
            this.differentialPrivacy =
                Objects.requireNonNull(differentialPrivacy);
            this.ledger = new PrivacyLedger(policy.maximumBudget());
        }

        synchronized SessionState state() {
            return state;
        }

        synchronized void register(ParticipantId participant) {
            if (state != SessionState.CREATED &&
                state != SessionState.COLLECTING) {
                throw new ProtocolException(
                    "Registration is closed"
                );
            }

            if (consentRepository.statusOf(participant)
                != ConsentStatus.GRANTED) {
                throw new ConsentException(
                    "Current consent is not granted"
                );
            }

            if (contributions.containsKey(participant)) {
                throw new ProtocolException(
                    "Duplicate participant"
                );
            }

            contributions.put(participant, null);
            state = SessionState.COLLECTING;
        }

        synchronized void submit(Contribution contribution) {
            if (state != SessionState.COLLECTING) {
                throw new ProtocolException(
                    "Session is not collecting"
                );
            }

            if (consentRepository.statusOf(
                contribution.participant()
            ) != ConsentStatus.GRANTED) {
                throw new ConsentException(
                    "Consent is missing or withdrawn"
                );
            }

            if (!contributions.containsKey(
                contribution.participant()
            )) {
                throw new ProtocolException(
                    "Participant is not registered"
                );
            }

            if (contributions.get(
                contribution.participant()
            ) != null) {
                throw new ProtocolException(
                    "Duplicate contribution"
                );
            }

            double clipped = Math.max(
                -policy.clippingBound(),
                Math.min(
                    policy.clippingBound(),
                    contribution.value()
                )
            );

            contributions.put(
                contribution.participant(),
                clipped
            );
        }

        synchronized double aggregate() {
            if (state != SessionState.COLLECTING) {
                throw new ProtocolException(
                    "Invalid aggregation state"
                );
            }

            List<Double> values = contributions.values()
                .stream()
                .filter(Objects::nonNull)
                .toList();

            if (values.size() < policy.minimumParticipants()) {
                abort();

                throw new CohortException(
                    "Minimum cohort not reached"
                );
            }

            aggregate = aggregator.aggregate(values);
            state = SessionState.AGGREGATED;

            return aggregate;
        }

        synchronized ReleaseRecord release() {
            if (state != SessionState.AGGREGATED) {
                throw new ProtocolException(
                    "Aggregation must precede release"
                );
            }

            double epsilon = policy.epsilon();
            ledger.reserve(epsilon);

            try {
                double sensitivity =
                    2 * policy.clippingBound();

                double noisySum =
                    differentialPrivacy.applyLaplace(
                        aggregate,
                        sensitivity,
                        epsilon
                    );

                int cohortSize = (int) contributions.values()
                    .stream()
                    .filter(Objects::nonNull)
                    .count();

                ReleaseRecord record = new ReleaseRecord(
                    UUID.randomUUID(),
                    sessionId,
                    noisySum,
                    epsilon,
                    policy.delta(),
                    cohortSize,
                    Instant.now()
                );

                ledger.record(record);
                release = record;
                state = SessionState.RELEASED;

                return release;

            } catch (RuntimeException error) {
                ledger.rollback(epsilon);
                abort();
                throw error;
            }
        }

        synchronized void abort() {
            if (state == SessionState.RELEASED) {
                throw new ProtocolException(
                    "Released session cannot be aborted"
                );
            }

            aggregate = null;
            contributions.replaceAll((key, value) -> null);
            state = SessionState.ABORTED;
        }

        synchronized double remainingBudget() {
            return ledger.remaining();
        }

        synchronized List<ReleaseRecord> auditHistory() {
            return ledger.history();
        }
    }

    public static void main(String[] args) {

        PrivacyPolicy policy = new PrivacyPolicy(
            3,
            10.0,
            0.5,
            0.0,
            1.5
        );

        PseudonymService pseudonyms = new PseudonymService();
        InMemoryConsentRepository consent =
            new InMemoryConsentRepository();

        PrivacySession session = new PrivacySession(
            policy,
            consent,
            new SecureAggregationService(),
            new DifferentialPrivacyService()
        );

        Map<String, Double> input = Map.of(
            "employee-101", 4.5,
            "employee-102", 8.2,
            "employee-103", 12.0,
            "employee-104", -3.0
        );

        List<ParticipantId> participants = new ArrayList<>();

        input.forEach((identity, value) -> {
            ParticipantId participant =
                pseudonyms.identify(identity);

            consent.grant(participant);
            session.register(participant);
            participants.add(participant);
            session.submit(new Contribution(participant, value));
        });

        double aggregate = session.aggregate();

        System.out.println("PRIVACY-PRESERVING PROTOCOL");
        System.out.println("Aggregate before noise: " + aggregate);

        ReleaseRecord record = session.release();

        System.out.println("Release ID: " + record.releaseId());
        System.out.println("Noisy sum: " + record.noisySum());
        System.out.println("Epsilon: " + record.epsilon());
        System.out.println("Cohort size: " + record.cohortSize());
        System.out.println("State: " + session.state());
        System.out.println(
            "Remaining budget: " + session.remainingBudget()
        );

        try {
            PrivacySession invalid = new PrivacySession(
                policy,
                consent,
                new SecureAggregationService(),
                new DifferentialPrivacyService()
            );

            ParticipantId unconsented =
                new ParticipantId("unconsented");

            invalid.register(unconsented);

        } catch (ConsentException error) {
            System.out.println(
                "Consent enforcement: " + error.getMessage()
            );
        }

        try {
            session.release();
        } catch (ProtocolException error) {
            System.out.println(
                "Duplicate release rejected: " + error.getMessage()
            );
        }
    }
}
