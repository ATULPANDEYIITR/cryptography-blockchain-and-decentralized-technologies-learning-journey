import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/*
 * Secure Multi-Party Computation
 *
 * Enterprise-oriented implementation:
 * - 2-of-3 Shamir secret sharing
 * - Beaver preprocessing
 * - Policy-controlled computation
 * - Explicit state transitions
 * - Immutable share records
 * - Audit events
 *
 * Java 17
 *
 * Educational protocol simulator, not production cryptography.
 */

public class SecureMPC {

    static final long PRIME = 2_147_483_647L;
    static final int PARTY_COUNT = 3;
    static final int THRESHOLD = 2;

    static final SecureRandom RANDOM = new SecureRandom();

    enum SessionState {
        CREATED,
        SHARING,
        COMPUTING,
        COMPLETED,
        FAILED
    }

    enum ReviewStatus {
        PENDING,
        APPROVED,
        REJECTED
    }

    static class MPCException extends RuntimeException {
        MPCException(String message) {
            super(message);
        }
    }

    static class ValidationException extends MPCException {
        ValidationException(String message) {
            super(message);
        }
    }

    static class ProtocolException extends MPCException {
        ProtocolException(String message) {
            super(message);
        }
    }

    record Share(int partyId, long x, long y) {
        Share {
            if (partyId < 1 || partyId > PARTY_COUNT) {
                throw new ValidationException("Invalid party ID");
            }

            if (x < 1 || x > PARTY_COUNT) {
                throw new ValidationException("Invalid coordinate");
            }

            if (y < 0 || y >= PRIME) {
                throw new ValidationException("Invalid share value");
            }
        }
    }

    record MPCPolicy(
        int minimumParties,
        int minimumApprovals,
        boolean requireAuthenticatedParties,
        boolean allowOutputReconstruction
    ) {
        MPCPolicy {
            if (minimumParties < THRESHOLD ||
                minimumParties > PARTY_COUNT) {
                throw new ValidationException("Invalid party threshold");
            }

            if (minimumApprovals < 1 ||
                minimumApprovals > PARTY_COUNT) {
                throw new ValidationException("Invalid approval count");
            }
        }
    }

    record AuditEvent(
        String event,
        String details,
        long timestamp
    ) {}

    static final class Field {

        static long normalize(long value) {
            return ((value % PRIME) + PRIME) % PRIME;
        }

        static long add(long a, long b) {
            return normalize(a + b);
        }

        static long subtract(long a, long b) {
            return normalize(a - b);
        }

        static long multiply(long a, long b) {
            return normalize(a * b);
        }

        static long inverse(long value) {
            value = normalize(value);

            if (value == 0) {
                throw new ValidationException("Zero has no inverse");
            }

            return power(value, PRIME - 2);
        }

        static long power(long base, long exponent) {
            long result = 1;
            base = normalize(base);

            while (exponent > 0) {
                if ((exponent & 1) == 1) {
                    result = multiply(result, base);
                }

                base = multiply(base, base);
                exponent >>= 1;
            }

            return result;
        }

        static long randomElement() {
            return RANDOM.nextLong(PRIME);
        }
    }

    static final class ShamirSharing {

        List<Share> split(long secret) {
            if (secret < 0 || secret >= PRIME) {
                throw new ValidationException(
                    "Secret outside finite field"
                );
            }

            long coefficient = Field.randomElement();

            List<Share> shares = new ArrayList<>();

            for (int i = 1; i <= PARTY_COUNT; i++) {
                long value = Field.add(
                    secret,
                    Field.multiply(coefficient, i)
                );

                shares.add(new Share(i, i, value));
            }

            return List.copyOf(shares);
        }

        long reconstruct(List<Share> shares) {
            if (shares == null || shares.size() < THRESHOLD) {
                throw new ValidationException("Insufficient shares");
            }

            List<Share> selected = shares.subList(0, THRESHOLD);

            Set<Long> coordinates = new HashSet<>();

            for (Share share : selected) {
                if (!coordinates.add(share.x())) {
                    throw new ValidationException("Duplicate coordinate");
                }
            }

            long result = 0;

            for (int i = 0; i < THRESHOLD; i++) {
                Share current = selected.get(i);

                long numerator = 1;
                long denominator = 1;

                for (int j = 0; j < THRESHOLD; j++) {
                    if (i == j) continue;

                    numerator = Field.multiply(
                        numerator,
                        Field.subtract(0, selected.get(j).x())
                    );

                    denominator = Field.multiply(
                        denominator,
                        Field.subtract(
                            current.x(),
                            selected.get(j).x()
                        )
                    );
                }

                long coefficient = Field.multiply(
                    numerator,
                    Field.inverse(denominator)
                );

                result = Field.add(
                    result,
                    Field.multiply(current.y(), coefficient)
                );
            }

            return result;
        }
    }

    static final class BeaverTriple {

        private final String id;
        private final List<Share> a;
        private final List<Share> b;
        private final List<Share> c;
        private final AtomicBoolean consumed = new AtomicBoolean(false);

        BeaverTriple(
            String id,
            List<Share> a,
            List<Share> b,
            List<Share> c
        ) {
            this.id = id;
            this.a = List.copyOf(a);
            this.b = List.copyOf(b);
            this.c = List.copyOf(c);
        }

        boolean reserve() {
            return consumed.compareAndSet(false, true);
        }

        String id() {
            return id;
        }

        Share a(int index) {
            return a.get(index);
        }

        Share b(int index) {
            return b.get(index);
        }

        Share c(int index) {
            return c.get(index);
        }
    }

    static final class TripleService {

        private final ShamirSharing sharing;

        TripleService(ShamirSharing sharing) {
            this.sharing = sharing;
        }

        BeaverTriple generate() {
            long a = Field.randomElement();
            long b = Field.randomElement();
            long c = Field.multiply(a, b);

            return new BeaverTriple(
                UUID.randomUUID().toString(),
                sharing.split(a),
                sharing.split(b),
                sharing.split(c)
            );
        }
    }

    static final class MPCParty {

        private final int id;
        private final Map<String, Share> shares = new HashMap<>();

        MPCParty(int id) {
            this.id = id;
        }

        void store(String name, Share share) {
            if (shares.putIfAbsent(name, share) != null) {
                throw new ValidationException("Duplicate share");
            }
        }

        Share get(String name) {
            Share share = shares.get(name);

            if (share == null) {
                throw new ProtocolException("Unknown shared input: " + name);
            }

            return share;
        }

        int id() {
            return id;
        }
    }

    static final class ReviewService {

        private final Map<String, ReviewStatus> decisions = new HashMap<>();

        void registerReviewer(String reviewer) {
            if (reviewer == null || reviewer.isBlank()) {
                throw new ValidationException("Invalid reviewer");
            }

            if (decisions.containsKey(reviewer)) {
                throw new ValidationException("Reviewer already registered");
            }

            decisions.put(reviewer, ReviewStatus.PENDING);
        }

        void decide(String reviewer, ReviewStatus status) {
            if (!decisions.containsKey(reviewer)) {
                throw new ValidationException("Unauthorized reviewer");
            }

            if (status == ReviewStatus.PENDING) {
                throw new ValidationException("Decision cannot be pending");
            }

            decisions.put(reviewer, status);
        }

        long approvalCount() {
            return decisions.values().stream()
                .filter(status -> status == ReviewStatus.APPROVED)
                .count();
        }

        boolean approved(MPCPolicy policy) {
            return approvalCount() >= policy.minimumApprovals();
        }
    }

    static final class MPCSession {

        private final String sessionId;
        private final MPCPolicy policy;
        private final ShamirSharing sharing;
        private final TripleService tripleService;

        private final List<MPCParty> parties;
        private final List<AuditEvent> audit = new ArrayList<>();

        private SessionState state = SessionState.CREATED;

        MPCSession(String sessionId, MPCPolicy policy) {
            if (sessionId == null || sessionId.isBlank() ||
                sessionId.length() > 100) {
                throw new ValidationException("Invalid session ID");
            }

            this.sessionId = sessionId;
            this.policy = Objects.requireNonNull(policy);

            sharing = new ShamirSharing();
            tripleService = new TripleService(sharing);

            parties = new ArrayList<>();

            for (int i = 1; i <= PARTY_COUNT; i++) {
                parties.add(new MPCParty(i));
            }
        }

        private void transition(SessionState next) {
            boolean allowed = switch (state) {
                case CREATED ->
                    next == SessionState.SHARING ||
                    next == SessionState.FAILED;

                case SHARING ->
                    next == SessionState.COMPUTING ||
                    next == SessionState.COMPLETED ||
                    next == SessionState.FAILED;

                case COMPUTING ->
                    next == SessionState.SHARING ||
                    next == SessionState.FAILED;

                case COMPLETED, FAILED -> false;
            };

            if (!allowed) {
                throw new ProtocolException(
                    "Invalid transition: " + state + " -> " + next
                );
            }

            state = next;
        }

        private void log(String event, String details) {
            audit.add(new AuditEvent(
                event,
                details,
                System.currentTimeMillis()
            ));
        }

        private void validateInputName(String name) {
            if (name == null ||
                !name.matches("[A-Za-z][A-Za-z0-9_]{0,49}")) {
                throw new ValidationException("Invalid input name");
            }
        }

        private List<Share> getShares(String name) {
            return parties.stream()
                .map(party -> party.get(name))
                .toList();
        }

        void shareInput(String name, long value) {
            if (state != SessionState.CREATED &&
                state != SessionState.SHARING) {
                throw new ProtocolException("Input sharing unavailable");
            }

            validateInputName(name);

            List<Share> shares = sharing.split(value);

            for (int i = 0; i < PARTY_COUNT; i++) {
                parties.get(i).store(name, shares.get(i));
            }

            if (state == SessionState.CREATED) {
                transition(SessionState.SHARING);
            }

            log("INPUT_SHARED", name);
        }

        void secureAdd(String aName, String bName, String output) {
            if (state != SessionState.SHARING) {
                throw new ProtocolException("Invalid addition state");
            }

            validateInputName(output);

            List<Share> a = getShares(aName);
            List<Share> b = getShares(bName);

            for (int i = 0; i < PARTY_COUNT; i++) {
                parties.get(i).store(
                    output,
                    new Share(
                        i + 1,
                        a.get(i).x(),
                        Field.add(
                            a.get(i).y(),
                            b.get(i).y()
                        )
                    )
                );
            }

            log("SECURE_ADDITION", output);
        }

        void secureMultiply(
            String aName,
            String bName,
            String output,
            BeaverTriple triple
        ) {
            if (state != SessionState.SHARING) {
                throw new ProtocolException("Invalid multiplication state");
            }

            validateInputName(output);

            Objects.requireNonNull(triple);

            List<Share> x = getShares(aName);
            List<Share> y = getShares(bName);

            transition(SessionState.COMPUTING);

            try {
                if (!triple.reserve()) {
                    throw new ProtocolException("Triple already consumed");
                }

                List<Share> dShares = new ArrayList<>();
                List<Share> eShares = new ArrayList<>();

                for (int i = 0; i < PARTY_COUNT; i++) {
                    dShares.add(new Share(
                        i + 1,
                        x.get(i).x(),
                        Field.subtract(
                            x.get(i).y(),
                            triple.a(i).y()
                        )
                    ));

                    eShares.add(new Share(
                        i + 1,
                        y.get(i).x(),
                        Field.subtract(
                            y.get(i).y(),
                            triple.b(i).y()
                        )
                    ));
                }

                // Only masked differences are reconstructed.
                long d = sharing.reconstruct(dShares);
                long e = sharing.reconstruct(eShares);

                for (int i = 0; i < PARTY_COUNT; i++) {
                    long z = Field.add(
                        triple.c(i).y(),
                        Field.multiply(d, triple.b(i).y())
                    );

                    z = Field.add(
                        z,
                        Field.multiply(e, triple.a(i).y())
                    );

                    z = Field.add(z, Field.multiply(d, e));

                    parties.get(i).store(
                        output,
                        new Share(i + 1, i + 1, z)
                    );
                }

                log("BEAVER_MULTIPLICATION", triple.id());

                transition(SessionState.SHARING);

            } catch (RuntimeException exception) {
                transition(SessionState.FAILED);
                throw exception;
            }
        }

        BeaverTriple generateTriple() {
            if (state != SessionState.SHARING) {
                throw new ProtocolException("Invalid preprocessing state");
            }

            return tripleService.generate();
        }

        long reveal(String name, ReviewService reviewService) {
            if (!policy.allowOutputReconstruction()) {
                throw new ProtocolException("Output reconstruction disabled");
            }

            if (state != SessionState.SHARING &&
                state != SessionState.COMPLETED) {
                throw new ProtocolException("Session cannot reveal");
            }

            if (!reviewService.approved(policy)) {
                throw new ProtocolException("Approval policy not satisfied");
            }

            return sharing.reconstruct(
                getShares(name).subList(0, policy.minimumParties())
            );
        }

        void complete() {
            if (state != SessionState.SHARING) {
                throw new ProtocolException("Invalid completion state");
            }

            transition(SessionState.COMPLETED);
            log("SESSION_COMPLETED", sessionId);
        }

        void report() {
            System.out.println("\nSession: " + sessionId);
            System.out.println("State: " + state);

            for (AuditEvent event : audit) {
                System.out.printf(
                    "%s | %s | %s%n",
                    event.timestamp(),
                    event.event(),
                    event.details()
                );
            }
        }
    }

    public static void main(String[] args) {
        try {
            MPCPolicy policy = new MPCPolicy(
                2,
                2,
                true,
                true
            );

            MPCSession session = new MPCSession(
                "ENTERPRISE-MPC-001",
                policy
            );

            ReviewService reviews = new ReviewService();

            reviews.registerReviewer("security_officer");
            reviews.registerReviewer("data_governance_officer");

            reviews.decide(
                "security_officer",
                ReviewStatus.APPROVED
            );

            reviews.decide(
                "data_governance_officer",
                ReviewStatus.APPROVED
            );

            session.shareInput("department_a", 1200);
            session.shareInput("department_b", 800);

            session.secureAdd(
                "department_a",
                "department_b",
                "combined"
            );

            BeaverTriple triple = session.generateTriple();

            session.secureMultiply(
                "department_a",
                "department_b",
                "product",
                triple
            );

            long addition = session.reveal("combined", reviews);
            long multiplication = session.reveal("product", reviews);

            if (addition != 2000 || multiplication != 960000) {
                throw new MPCException("Verification failed");
            }

            System.out.println("Secure addition: " + addition);
            System.out.println("Secure multiplication: " + multiplication);

            session.complete();
            session.report();

            System.out.println("\nAll enterprise MPC tests passed.");

        } catch (MPCException exception) {
            System.err.println("MPC failure: " + exception.getMessage());
            System.exit(1);
        }
    }
}
