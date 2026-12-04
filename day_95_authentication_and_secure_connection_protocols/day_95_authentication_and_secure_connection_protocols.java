import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/*
 * Authentication and Secure Communication Protocols
 *
 * Java 17 enterprise security model.
 *
 * Features:
 * - Identity lifecycle
 * - PBKDF2 password derivation
 * - Multi-factor authentication using TOTP
 * - Authentication policy objects
 * - Session state management
 * - Role-based access control
 * - TLS connection validation
 * - HMAC-SHA256 message authentication
 * - Replay protection
 * - Immutable audit records
 * - Explicit domain exceptions
 *
 * Production deployments should use a vetted Argon2id or scrypt
 * password implementation and a properly configured TLS stack.
 */

public class SecureAuthentication {

    enum AccountStatus {
        ACTIVE,
        LOCKED,
        DISABLED
    }

    enum SessionStatus {
        ACTIVE,
        REVOKED,
        EXPIRED
    }

    enum Role {
        USER,
        ADMIN,
        SERVICE
    }

    enum ReviewResult {
        ALLOW,
        DENY
    }

    static class AuthenticationException extends RuntimeException {
        AuthenticationException(String message) {
            super(message);
        }
    }

    static class AuthorizationException extends RuntimeException {
        AuthorizationException(String message) {
            super(message);
        }
    }

    static class SecurityPolicyException extends RuntimeException {
        SecurityPolicyException(String message) {
            super(message);
        }
    }

    record PasswordCredential(
        String salt,
        String passwordHash,
        int iterations
    ) {}

    record AuditEvent(
        Instant timestamp,
        String identity,
        String operation,
        String outcome,
        String detail
    ) {}

    record AuthenticationResult(
        String identityId,
        String sessionId,
        Role role
    ) {}

    record TlsPeer(
        String protocol,
        boolean certificateValid,
        boolean hostnameValid,
        boolean trusted,
        boolean peerAuthenticated,
        boolean forwardSecrecy,
        boolean secureCipher,
        boolean revocationChecked
    ) {}

    record SecureMessage(
        String messageId,
        String payload,
        String nonce,
        String signature
    ) {}

    static final class SecurityPolicy {

        private final int minimumPasswordIterations;
        private final int minimumTlsVersion;
        private final int sessionLifetimeSeconds;
        private final int maximumFailedAttempts;
        private final boolean requireMfa;
        private final boolean requireForwardSecrecy;

        SecurityPolicy(
            int minimumPasswordIterations,
            int minimumTlsVersion,
            int sessionLifetimeSeconds,
            int maximumFailedAttempts,
            boolean requireMfa,
            boolean requireForwardSecrecy
        ) {
            if (minimumPasswordIterations < 100_000 ||
                minimumTlsVersion < 12 ||
                sessionLifetimeSeconds <= 0 ||
                maximumFailedAttempts <= 0) {
                throw new IllegalArgumentException(
                    "Invalid security policy."
                );
            }

            this.minimumPasswordIterations = minimumPasswordIterations;
            this.minimumTlsVersion = minimumTlsVersion;
            this.sessionLifetimeSeconds = sessionLifetimeSeconds;
            this.maximumFailedAttempts = maximumFailedAttempts;
            this.requireMfa = requireMfa;
            this.requireForwardSecrecy = requireForwardSecrecy;
        }
    }

    static final class Identity {

        private final String id;
        private final String username;
        private final Role role;
        private final PasswordCredential credential;
        private final byte[] totpSecret;

        private AccountStatus status = AccountStatus.ACTIVE;
        private int failedAttempts;
        private boolean passwordVerified;
        private boolean mfaVerified;

        Identity(
            String username,
            Role role,
            PasswordCredential credential,
            byte[] totpSecret
        ) {
            this.id = UUID.randomUUID().toString();
            this.username = username;
            this.role = role;
            this.credential = credential;
            this.totpSecret = totpSecret.clone();
        }

        String id() {
            return id;
        }

        Role role() {
            return role;
        }

        byte[] totpSecret() {
            return totpSecret.clone();
        }
    }

    static final class IdentityRepository {

        private final Map<String, Identity> byUsername =
            new HashMap<>();

        private final Map<String, Identity> byId =
            new HashMap<>();

        synchronized void add(Identity identity) {
            if (byUsername.containsKey(identity.username)) {
                throw new SecurityPolicyException(
                    "Username already registered."
                );
            }

            byUsername.put(identity.username, identity);
            byId.put(identity.id, identity);
        }

        synchronized Identity findByUsername(String username) {
            return byUsername.get(username);
        }

        synchronized Identity findById(String id) {
            Identity identity = byId.get(id);

            if (identity == null) {
                throw new AuthenticationException(
                    "Identity not found."
                );
            }

            return identity;
        }
    }

    static final class PasswordService {

        private static final SecureRandom RANDOM =
            new SecureRandom();

        static PasswordCredential create(
            String password,
            int iterations
        ) {
            validate(password);

            byte[] salt = new byte[16];
            RANDOM.nextBytes(salt);

            byte[] hash = derive(password, salt, iterations);

            return new PasswordCredential(
                Base64.getEncoder().encodeToString(salt),
                Base64.getEncoder().encodeToString(hash),
                iterations
            );
        }

        static boolean verify(
            String password,
            PasswordCredential credential
        ) {
            if (password == null || password.length() > 1024) {
                return false;
            }

            byte[] salt = Base64.getDecoder().decode(
                credential.salt()
            );

            byte[] expected = Base64.getDecoder().decode(
                credential.passwordHash()
            );

            if (salt.length != 16 || expected.length != 32) {
                return false;
            }

            byte[] actual = derive(
                password,
                salt,
                credential.iterations()
            );

            return MessageDigest.isEqual(expected, actual);
        }

        private static byte[] derive(
            String password,
            byte[] salt,
            int iterations
        ) {
            PBEKeySpec spec = new PBEKeySpec(
                password.toCharArray(),
                salt,
                iterations,
                256
            );

            try {
                SecretKeyFactory factory =
                    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

                return factory.generateSecret(spec).getEncoded();

            } catch (GeneralSecurityException exception) {
                throw new SecurityPolicyException(
                    "Password derivation failed."
                );

            } finally {
                spec.clearPassword();
            }
        }

        private static void validate(String password) {
            if (password == null ||
                password.length() < 12 ||
                password.length() > 1024 ||
                !password.matches("(?s).*[a-z].*") ||
                !password.matches("(?s).*[A-Z].*") ||
                !password.matches("(?s).*\\d.*") ||
                !password.matches("(?s).*[^a-zA-Z0-9].*")) {
                throw new IllegalArgumentException(
                    "Password does not satisfy security requirements."
                );
            }
        }
    }

    static final class TotpService {

        private static final SecureRandom RANDOM =
            new SecureRandom();

        static byte[] generateSecret() {
            byte[] secret = new byte[20];
            RANDOM.nextBytes(secret);
            return secret;
        }

        static String generate(byte[] secret, long timestamp)
            throws GeneralSecurityException {

            long counter = timestamp / 30;

            ByteBuffer buffer = ByteBuffer.allocate(8);
            buffer.putLong(counter);

            Mac mac = Mac.getInstance("HmacSHA1");

            mac.init(new SecretKeySpec(secret, "HmacSHA1"));

            byte[] digest = mac.doFinal(buffer.array());

            int offset = digest[digest.length - 1] & 0x0f;

            int binary =
                ((digest[offset] & 0x7f) << 24) |
                ((digest[offset + 1] & 0xff) << 16) |
                ((digest[offset + 2] & 0xff) << 8) |
                (digest[offset + 3] & 0xff);

            return String.format(
                "%06d",
                binary % 1_000_000
            );
        }

        static boolean verify(
            byte[] secret,
            String supplied,
            long timestamp
        ) throws GeneralSecurityException {

            if (supplied == null ||
                !supplied.matches("\\d{6}")) {
                return false;
            }

            long counter = timestamp / 30;

            for (long offset = -1; offset <= 1; offset++) {
                String expected = generate(
                    secret,
                    (counter + offset) * 30
                );

                if (MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.UTF_8),
                    supplied.getBytes(StandardCharsets.UTF_8)
                )) {
                    return true;
                }
            }

            return false;
        }
    }

    static final class Session {

        private final String id;
        private final String identityId;
        private final Instant createdAt;
        private final Instant expiresAt;

        private SessionStatus status = SessionStatus.ACTIVE;

        Session(String identityId, int lifetimeSeconds) {
            this.id = UUID.randomUUID().toString();
            this.identityId = identityId;
            this.createdAt = Instant.now();
            this.expiresAt = createdAt.plusSeconds(lifetimeSeconds);
        }
    }

    static final class SessionService {

        private final Map<String, Session> sessions =
            new HashMap<>();

        private final int lifetimeSeconds;

        SessionService(int lifetimeSeconds) {
            this.lifetimeSeconds = lifetimeSeconds;
        }

        synchronized Session create(String identityId) {
            Session session = new Session(
                identityId,
                lifetimeSeconds
            );

            sessions.put(session.id, session);

            return session;
        }

        synchronized Session validate(String id) {
            Session session = sessions.get(id);

            if (session == null ||
                session.status != SessionStatus.ACTIVE) {
                throw new AuthenticationException(
                    "Session is not active."
                );
            }

            if (!Instant.now().isBefore(session.expiresAt)) {
                session.status = SessionStatus.EXPIRED;

                throw new AuthenticationException(
                    "Session expired."
                );
            }

            return session;
        }

        synchronized void revoke(String id) {
            Session session = validate(id);
            session.status = SessionStatus.REVOKED;
        }
    }

    static final class AccessControlService {

        private final Map<Role, Set<String>> permissions =
            new EnumMap<>(Role.class);

        AccessControlService() {
            permissions.put(
                Role.USER,
                Set.of("profile:read", "profile:update")
            );

            permissions.put(
                Role.ADMIN,
                Set.of(
                    "profile:read",
                    "profile:update",
                    "user:read",
                    "user:disable",
                    "audit:read"
                )
            );

            permissions.put(
                Role.SERVICE,
                Set.of("api:read", "api:write")
            );
        }

        void authorize(Role role, String permission) {
            Set<String> allowed = permissions.getOrDefault(
                role,
                Collections.emptySet()
            );

            if (!allowed.contains(permission)) {
                throw new AuthorizationException(
                    "Permission denied."
                );
            }
        }
    }

    static final class TlsPolicyService {

        private final SecurityPolicy policy;

        TlsPolicyService(SecurityPolicy policy) {
            this.policy = policy;
        }

        boolean validate(TlsPeer peer) {
            int version;

            if ("TLSv1.2".equals(peer.protocol())) {
                version = 12;
            } else if ("TLSv1.3".equals(peer.protocol())) {
                version = 13;
            } else {
                throw new SecurityPolicyException(
                    "Unsupported TLS version."
                );
            }

            if (version < policy.minimumTlsVersion ||
                !peer.certificateValid() ||
                !peer.hostnameValid() ||
                !peer.trusted() ||
                !peer.peerAuthenticated() ||
                !peer.secureCipher() ||
                !peer.revocationChecked()) {
                throw new SecurityPolicyException(
                    "TLS connection rejected."
                );
            }

            if (policy.requireForwardSecrecy &&
                !peer.forwardSecrecy()) {
                throw new SecurityPolicyException(
                    "Forward secrecy is required."
                );
            }

            return true;
        }
    }

    static final class SecureCommunicationService {

        private final byte[] secret;

        private final Set<String> consumedNonces =
            new HashSet<>();

        SecureCommunicationService(byte[] secret) {
            if (secret == null || secret.length < 32) {
                throw new IllegalArgumentException(
                    "Communication key must contain 32 bytes."
                );
            }

            this.secret = secret.clone();
        }

        String sign(String messageId, String payload, String nonce)
            throws GeneralSecurityException {

            validateMessage(messageId, payload, nonce);

            String canonical =
                messageId + "\n" + payload + "\n" + nonce;

            Mac mac = Mac.getInstance("HmacSHA256");

            mac.init(new SecretKeySpec(secret, "HmacSHA256"));

            byte[] signature = mac.doFinal(
                canonical.getBytes(StandardCharsets.UTF_8)
            );

            return Base64.getEncoder().encodeToString(signature);
        }

        synchronized boolean verify(SecureMessage message)
            throws GeneralSecurityException {

            validateMessage(
                message.messageId(),
                message.payload(),
                message.nonce()
            );

            if (consumedNonces.contains(message.nonce())) {
                throw new SecurityPolicyException(
                    "Replay detected."
                );
            }

            String expected = sign(
                message.messageId(),
                message.payload(),
                message.nonce()
            );

            byte[] expectedBytes = Base64.getDecoder().decode(expected);

            byte[] suppliedBytes;

            try {
                suppliedBytes = Base64.getDecoder().decode(
                    message.signature()
                );
            } catch (IllegalArgumentException exception) {
                throw new SecurityPolicyException(
                    "Malformed authentication tag."
                );
            }

            if (!MessageDigest.isEqual(
                expectedBytes,
                suppliedBytes
            )) {
                throw new SecurityPolicyException(
                    "Message integrity verification failed."
                );
            }

            consumedNonces.add(message.nonce());

            return true;
        }

        private void validateMessage(
            String messageId,
            String payload,
            String nonce
        ) {
            if (messageId == null || messageId.isBlank() ||
                payload == null || payload.isBlank() ||
                payload.length() > 100_000 ||
                nonce == null ||
                nonce.length() < 16 ||
                nonce.length() > 128) {
                throw new IllegalArgumentException(
                    "Invalid communication message."
                );
            }
        }
    }

    static final class AuditService {

        private final List<AuditEvent> events =
            new ArrayList<>();

        synchronized void record(
            String identity,
            String operation,
            String outcome,
            String detail
        ) {
            events.add(new AuditEvent(
                Instant.now(),
                identity,
                operation,
                outcome,
                detail
            ));
        }

        synchronized List<AuditEvent> events() {
            return List.copyOf(events);
        }
    }

    static final class AuthenticationService {

        private final IdentityRepository repository;
        private final SessionService sessions;
        private final SecurityPolicy policy;
        private final AuditService audit;

        AuthenticationService(
            IdentityRepository repository,
            SessionService sessions,
            SecurityPolicy policy,
            AuditService audit
        ) {
            this.repository = repository;
            this.sessions = sessions;
            this.policy = policy;
            this.audit = audit;
        }

        synchronized Identity register(
            String username,
            String password,
            Role role
        ) {
            Objects.requireNonNull(role);

            if (username == null ||
                !username.matches("[a-zA-Z0-9_]{3,64}")) {
                throw new IllegalArgumentException(
                    "Invalid username."
                );
            }

            PasswordCredential credential =
                PasswordService.create(
                    password,
                    policy.minimumPasswordIterations
                );

            Identity identity = new Identity(
                username.toLowerCase(),
                role,
                credential,
                TotpService.generateSecret()
            );

            repository.add(identity);

            audit.record(
                identity.id,
                "registration",
                "SUCCESS",
                "Account created"
            );

            return identity;
        }

        AuthenticationResult login(
            String username,
            String password,
            String totpCode
        ) throws GeneralSecurityException {

            Identity identity = repository.findByUsername(
                username.toLowerCase()
            );

            if (identity == null ||
                identity.status != AccountStatus.ACTIVE) {
                throw new AuthenticationException(
                    "Invalid credentials."
                );
            }

            if (!PasswordService.verify(
                password,
                identity.credential
            )) {
                identity.failedAttempts++;

                if (identity.failedAttempts >=
                    policy.maximumFailedAttempts) {
                    identity.status = AccountStatus.LOCKED;
                }

                audit.record(
                    identity.id,
                    "login",
                    "FAILURE",
                    "Password verification failed"
                );

                throw new AuthenticationException(
                    "Invalid credentials."
                );
            }

            identity.passwordVerified = true;

            if (policy.requireMfa) {
                if (!TotpService.verify(
                    identity.totpSecret,
                    totpCode,
                    Instant.now().getEpochSecond()
                )) {
                    identity.passwordVerified = false;

                    audit.record(
                        identity.id,
                        "mfa",
                        "FAILURE",
                        "Second factor rejected"
                    );

                    throw new AuthenticationException(
                        "Invalid credentials."
                    );
                }

                identity.mfaVerified = true;
            }

            identity.failedAttempts = 0;

            Session session = sessions.create(identity.id);

            audit.record(
                identity.id,
                "login",
                "SUCCESS",
                "Authentication completed"
            );

            return new AuthenticationResult(
                identity.id,
                session.id,
                identity.role
            );
        }

        synchronized void logout(String sessionId) {
            Session session = sessions.validate(sessionId);

            sessions.revoke(sessionId);

            Identity identity = repository.findById(
                session.identityId
            );

            identity.passwordVerified = false;
            identity.mfaVerified = false;

            audit.record(
                identity.id,
                "logout",
                "SUCCESS",
                "Session revoked"
            );
        }
    }

    static final class RepositoryGateway {

        private final SessionService sessions;
        private final IdentityRepository identities;
        private final AuthenticationService authentication;
        private final AccessControlService accessControl;
        private final AuditService audit;

        RepositoryGateway(
            SessionService sessions,
            IdentityRepository identities,
            AuthenticationService authentication,
            AccessControlService accessControl,
            AuditService audit
        ) {
            this.sessions = sessions;
            this.identities = identities;
            this.authentication = authentication;
            this.accessControl = accessControl;
            this.audit = audit;
        }

        void authorize(
            String sessionId,
            String permission
        ) {
            Session session = sessions.validate(sessionId);

            Identity identity = identities.findById(
                session.identityId
            );

            if (identity.status != AccountStatus.ACTIVE ||
                !identity.passwordVerified) {
                throw new AuthenticationException(
                    "Identity is not authenticated."
                );
            }

            accessControl.authorize(
                identity.role,
                permission
            );

            audit.record(
                identity.id,
                permission,
                "SUCCESS",
                "Access granted"
            );
        }
    }

    public static void main(String[] args) throws Exception {

        SecurityPolicy policy = new SecurityPolicy(
            210_000,
            12,
            1800,
            5,
            true,
            true
        );

        IdentityRepository identities =
            new IdentityRepository();

        SessionService sessions =
            new SessionService(
                policy.sessionLifetimeSeconds
            );

        AuditService audit = new AuditService();

        AuthenticationService authentication =
            new AuthenticationService(
                identities,
                sessions,
                policy,
                audit
            );

        AccessControlService accessControl =
            new AccessControlService();

        RepositoryGateway gateway =
            new RepositoryGateway(
                sessions,
                identities,
                authentication,
                accessControl,
                audit
            );

        TlsPolicyService tls =
            new TlsPolicyService(policy);

        System.out.println(
            "AUTHENTICATION AND SECURE COMMUNICATION"
        );

        Identity user = authentication.register(
            "secure_user",
            "StrongPassword#2026",
            Role.USER
        );

        String currentCode = TotpService.generate(
            user.totpSecret(),
            Instant.now().getEpochSecond()
        );

        AuthenticationResult result =
            authentication.login(
                "secure_user",
                "StrongPassword#2026",
                currentCode
            );

        System.out.println("Authentication successful.");

        gateway.authorize(
            result.sessionId(),
            "profile:read"
        );

        System.out.println("Profile access granted.");

        try {
            gateway.authorize(
                result.sessionId(),
                "user:disable"
            );
        } catch (AuthorizationException exception) {
            System.out.println(
                "Expected authorization rejection."
            );
        }

        TlsPeer peer = new TlsPeer(
            "TLSv1.3",
            true,
            true,
            true,
            true,
            true,
            true,
            true
        );

        System.out.println(
            "TLS validation: " + tls.validate(peer)
        );

        byte[] channelKey = new byte[32];

        new SecureRandom().nextBytes(channelKey);

        SecureCommunicationService communication =
            new SecureCommunicationService(channelKey);

        String messageId = "MSG-1001";
        String payload = "account_status";
        String nonce = UUID.randomUUID().toString();

        String signature = communication.sign(
            messageId,
            payload,
            nonce
        );

        SecureMessage message = new SecureMessage(
            messageId,
            payload,
            nonce,
            signature
        );

        System.out.println(
            "Message integrity: " +
            communication.verify(message)
        );

        try {
            communication.verify(message);
        } catch (SecurityPolicyException exception) {
            System.out.println(
                "Expected replay rejection."
            );
        }

        authentication.logout(result.sessionId());

        System.out.println(
            "Audit events: " + audit.events().size()
        );

        System.out.println("Enterprise security checks completed.");
    }
}
