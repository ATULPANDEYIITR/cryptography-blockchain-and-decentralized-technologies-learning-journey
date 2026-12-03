import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.KeyAgreement;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.NamedParameterSpec;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/*
 * Secure Communication Enterprise Framework
 *
 * Features:
 * - X25519 ephemeral key agreement
 * - HKDF-SHA256 key derivation
 * - AES-256-GCM authenticated encryption
 * - Message authentication
 * - Replay detection
 * - Session expiration and revocation
 * - Role-based endpoint authorization
 * - Key versioning
 * - Immutable message envelopes
 * - Concurrent session management
 *
 * Compile: javac SecureCommunication.java
 * Run: java SecureCommunication
 */

public class SecureCommunication {

    private static final int KEY_SIZE = 32;
    private static final int NONCE_SIZE = 12;
    private static final int TAG_SIZE = 128;
    private static final int MAX_MESSAGE_SIZE = 16384;

    enum SessionStatus {
        ACTIVE,
        REVOKED,
        EXPIRED
    }

    enum Role {
        CLIENT,
        SERVICE,
        ADMINISTRATOR
    }

    record Identity(String id, Role role) {
        Identity {
            Objects.requireNonNull(id);
            Objects.requireNonNull(role);

            if (id.isBlank()) {
                throw new IllegalArgumentException("Empty identity.");
            }
        }
    }

    record MessageEnvelope(
        String sessionId,
        String sender,
        String recipient,
        long sequence,
        long timestamp,
        int keyVersion,
        byte[] nonce,
        byte[] ciphertext
    ) {
        MessageEnvelope {
            nonce = nonce.clone();
            ciphertext = ciphertext.clone();
        }

        @Override
        public byte[] nonce() {
            return nonce.clone();
        }

        @Override
        public byte[] ciphertext() {
            return ciphertext.clone();
        }
    }

    static class ProtocolException extends RuntimeException {
        ProtocolException(String message) {
            super(message);
        }
    }

    static class AuthenticationException extends ProtocolException {
        AuthenticationException(String message) {
            super(message);
        }
    }

    static class ReplayException extends ProtocolException {
        ReplayException(String message) {
            super(message);
        }
    }

    static class PolicyException extends ProtocolException {
        PolicyException(String message) {
            super(message);
        }
    }

    static class SecureSession {
        final String id;
        final Identity sender;
        final Identity recipient;
        final Instant createdAt;

        byte[] encryptionKey;
        long sendSequence = 0;
        long lastReceivedSequence = 0;
        int keyVersion = 1;
        SessionStatus status = SessionStatus.ACTIVE;

        SecureSession(
            String id,
            Identity sender,
            Identity recipient,
            byte[] key
        ) {
            this.id = id;
            this.sender = sender;
            this.recipient = recipient;
            this.encryptionKey = key.clone();
            this.createdAt = Instant.now();
        }

        void destroy() {
            Arrays.fill(encryptionKey, (byte) 0);
            status = SessionStatus.REVOKED;
        }
    }

    interface KeyDerivation {
        byte[] derive(
            byte[] inputKey,
            byte[] salt,
            byte[] info,
            int length
        ) throws GeneralSecurityException;
    }

    static class HKDF implements KeyDerivation {

        @Override
        public byte[] derive(
            byte[] inputKey,
            byte[] salt,
            byte[] info,
            int length
        ) throws GeneralSecurityException {

            Mac mac = Mac.getInstance("HmacSHA256");

            mac.init(new SecretKeySpec(salt, "HmacSHA256"));

            byte[] pseudorandomKey = mac.doFinal(inputKey);

            byte[] output = new byte[length];
            byte[] previous = new byte[0];

            int offset = 0;
            int counter = 1;

            while (offset < length) {
                mac.init(
                    new SecretKeySpec(
                        pseudorandomKey,
                        "HmacSHA256"
                    )
                );

                mac.update(previous);
                mac.update(info);
                mac.update((byte) counter++);

                previous = mac.doFinal();

                int copyLength = Math.min(
                    previous.length,
                    length - offset
                );

                System.arraycopy(
                    previous,
                    0,
                    output,
                    offset,
                    copyLength
                );

                offset += copyLength;
            }

            Arrays.fill(pseudorandomKey, (byte) 0);

            return output;
        }
    }

    static class SecureCommunicationService {

        private final Map<String, SecureSession> sessions =
            new ConcurrentHashMap<>();

        private final KeyDerivation derivation = new HKDF();

        private final SecureRandom random = new SecureRandom();

        private final Map<String, Role> authorizedServices = Map.of(
            "payment-service", Role.SERVICE,
            "settlement-service", Role.SERVICE,
            "gateway", Role.ADMINISTRATOR
        );

        private final long sessionLifetimeSeconds = 3600;

        private byte[] randomBytes(int length) {
            byte[] bytes = new byte[length];
            random.nextBytes(bytes);
            return bytes;
        }

        private byte[] deriveSessionKey(
            byte[] sharedSecret,
            byte[] salt,
            String sessionId,
            int version
        ) throws GeneralSecurityException {

            String context =
                "secure-communication:" + sessionId + ":" + version;

            return derivation.derive(
                sharedSecret,
                salt,
                context.getBytes(StandardCharsets.UTF_8),
                KEY_SIZE
            );
        }

        public KeyPair createEphemeralKeyPair()
            throws GeneralSecurityException {

            KeyPairGenerator generator =
                KeyPairGenerator.getInstance("X25519");

            generator.initialize(
                NamedParameterSpec.X25519
            );

            return generator.generateKeyPair();
        }

        public byte[] establishSharedSecret(
            PrivateKey privateKey,
            PublicKey publicKey
        ) throws GeneralSecurityException {

            KeyAgreement agreement =
                KeyAgreement.getInstance("X25519");

            agreement.init(privateKey);
            agreement.doPhase(publicKey, true);

            return agreement.generateSecret();
        }

        public String createSession(
            Identity sender,
            Identity recipient,
            byte[] sharedSecret
        ) throws GeneralSecurityException {

            if (sender.id().equals(recipient.id())) {
                throw new PolicyException("Identical endpoints prohibited.");
            }

            if (sharedSecret == null || sharedSecret.length < 32) {
                throw new PolicyException("Invalid shared secret.");
            }

            if (recipient.role() != Role.SERVICE &&
                recipient.role() != Role.ADMINISTRATOR) {
                throw new PolicyException("Recipient is not authorized.");
            }

            String id = UUID.randomUUID().toString();

            byte[] salt = randomBytes(32);

            byte[] key = deriveSessionKey(
                sharedSecret,
                salt,
                id,
                1
            );

            SecureSession session = new SecureSession(
                id,
                sender,
                recipient,
                key
            );

            if (sessions.putIfAbsent(id, session) != null) {
                throw new ProtocolException("Session collision.");
            }

            Arrays.fill(key, (byte) 0);

            return id;
        }

        private SecureSession activeSession(String id) {
            SecureSession session = sessions.get(id);

            if (session == null) {
                throw new PolicyException("Unknown session.");
            }

            synchronized (session) {
                if (session.status != SessionStatus.ACTIVE) {
                    throw new PolicyException("Session unavailable.");
                }

                long age = Instant.now().getEpochSecond()
                    - session.createdAt.getEpochSecond();

                if (age > sessionLifetimeSeconds) {
                    session.status = SessionStatus.EXPIRED;
                    Arrays.fill(
                        session.encryptionKey,
                        (byte) 0
                    );

                    throw new PolicyException("Session expired.");
                }
            }

            return session;
        }

        private byte[] associatedData(
            String sessionId,
            String sender,
            String recipient,
            long sequence,
            long timestamp,
            int keyVersion
        ) {
            String header = String.join("|",
                sessionId,
                sender,
                recipient,
                Long.toString(sequence),
                Long.toString(timestamp),
                Integer.toString(keyVersion)
            );

            return header.getBytes(StandardCharsets.UTF_8);
        }

        public MessageEnvelope send(
            String sessionId,
            Identity sender,
            String plaintext
        ) throws GeneralSecurityException {

            SecureSession session = activeSession(sessionId);

            byte[] message = plaintext.getBytes(
                StandardCharsets.UTF_8
            );

            if (message.length > MAX_MESSAGE_SIZE) {
                throw new PolicyException("Message too large.");
            }

            synchronized (session) {
                if (!session.sender.equals(sender)) {
                    throw new PolicyException("Sender unauthorized.");
                }

                long sequence = ++session.sendSequence;
                long timestamp = Instant.now().getEpochSecond();

                byte[] nonce = randomBytes(NONCE_SIZE);

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

                SecretKey key = new SecretKeySpec(
                    session.encryptionKey,
                    "AES"
                );

                cipher.init(
                    Cipher.ENCRYPT_MODE,
                    key,
                    new GCMParameterSpec(TAG_SIZE, nonce)
                );

                cipher.updateAAD(
                    associatedData(
                        session.id,
                        sender.id(),
                        session.recipient.id(),
                        sequence,
                        timestamp,
                        session.keyVersion
                    )
                );

                byte[] ciphertext = cipher.doFinal(message);

                return new MessageEnvelope(
                    session.id,
                    sender.id(),
                    session.recipient.id(),
                    sequence,
                    timestamp,
                    session.keyVersion,
                    nonce,
                    ciphertext
                );
            }
        }

        public String receive(
            MessageEnvelope envelope,
            Identity recipient
        ) throws GeneralSecurityException {

            SecureSession session = activeSession(envelope.sessionId());

            synchronized (session) {

                if (!session.recipient.equals(recipient) ||
                    !session.sender.id().equals(envelope.sender()) ||
                    !session.recipient.id().equals(envelope.recipient())) {
                    throw new PolicyException("Endpoint verification failed.");
                }

                if (envelope.keyVersion() != session.keyVersion) {
                    throw new PolicyException("Invalid key version.");
                }

                if (envelope.sequence() !=
                    session.lastReceivedSequence + 1) {
                    throw new ReplayException(
                        "Duplicate or out-of-order message."
                    );
                }

                long currentTime = Instant.now().getEpochSecond();

                if (Math.abs(
                    currentTime - envelope.timestamp()
                ) > 300) {
                    throw new PolicyException("Message expired.");
                }

                if (envelope.nonce().length != NONCE_SIZE ||
                    envelope.ciphertext().length < 16 ||
                    envelope.ciphertext().length >
                        MAX_MESSAGE_SIZE + 16) {
                    throw new PolicyException("Invalid cryptographic envelope.");
                }

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

                cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(
                        session.encryptionKey,
                        "AES"
                    ),
                    new GCMParameterSpec(
                        TAG_SIZE,
                        envelope.nonce()
                    )
                );

                cipher.updateAAD(
                    associatedData(
                        envelope.sessionId(),
                        envelope.sender(),
                        envelope.recipient(),
                        envelope.sequence(),
                        envelope.timestamp(),
                        envelope.keyVersion()
                    )
                );

                byte[] plaintext;

                try {
                    plaintext = cipher.doFinal(envelope.ciphertext());
                } catch (AEADBadTagException error) {
                    throw new AuthenticationException(
                        "Authentication tag verification failed."
                    );
                }

                // Commit replay state only after authentication succeeds.
                session.lastReceivedSequence = envelope.sequence();

                return new String(
                    plaintext,
                    StandardCharsets.UTF_8
                );
            }
        }

        public void rotateKey(
            String sessionId,
            byte[] newSharedSecret
        ) throws GeneralSecurityException {

            SecureSession session = activeSession(sessionId);

            if (newSharedSecret == null ||
                newSharedSecret.length < 32) {
                throw new PolicyException("Invalid replacement secret.");
            }

            synchronized (session) {
                byte[] salt = randomBytes(32);

                byte[] replacement = deriveSessionKey(
                    newSharedSecret,
                    salt,
                    session.id,
                    session.keyVersion + 1
                );

                Arrays.fill(
                    session.encryptionKey,
                    (byte) 0
                );

                session.encryptionKey = replacement;
                session.keyVersion++;

                session.sendSequence = 0;
                session.lastReceivedSequence = 0;
            }
        }

        public void revokeSession(String sessionId) {
            SecureSession session = activeSession(sessionId);

            synchronized (session) {
                session.destroy();
            }
        }

        public int activeSessionCount() {
            return (int) sessions.values()
                .stream()
                .filter(s -> s.status == SessionStatus.ACTIVE)
                .count();
        }
    }

    public static void main(String[] args) throws Exception {

        SecureCommunicationService service =
            new SecureCommunicationService();

        Identity client = new Identity(
            "client-001",
            Role.CLIENT
        );

        Identity server = new Identity(
            "payment-service",
            Role.SERVICE
        );

        // Demonstrate X25519 agreement between two endpoints.
        KeyPair clientKeys = service.createEphemeralKeyPair();
        KeyPair serverKeys = service.createEphemeralKeyPair();

        byte[] clientSecret = service.establishSharedSecret(
            clientKeys.getPrivate(),
            serverKeys.getPublic()
        );

        byte[] serverSecret = service.establishSharedSecret(
            serverKeys.getPrivate(),
            clientKeys.getPublic()
        );

        if (!MessageDigest.isEqual(clientSecret, serverSecret)) {
            throw new SecurityException("Key agreement failed.");
        }

        String sessionId = service.createSession(
            client,
            server,
            clientSecret
        );

        MessageEnvelope envelope = service.send(
            sessionId,
            client,
            "TRANSFER:TX-5001:25000"
        );

        System.out.println(
            "Received: " +
            service.receive(envelope, server)
        );

        try {
            service.receive(envelope, server);
            throw new AssertionError("Replay protection failed.");
        } catch (ReplayException expected) {
            System.out.println("[PASS] Replay rejected.");
        }

        byte[] replacementSecret = new byte[32];
        new SecureRandom().nextBytes(replacementSecret);

        service.rotateKey(sessionId, replacementSecret);

        MessageEnvelope next = service.send(
            sessionId,
            client,
            "MESSAGE-AFTER-ROTATION"
        );

        System.out.println(
            "After rotation: " +
            service.receive(next, server)
        );

        service.revokeSession(sessionId);

        System.out.println(
            "Active sessions: " +
            service.activeSessionCount()
        );

        Arrays.fill(clientSecret, (byte) 0);
        Arrays.fill(serverSecret, (byte) 0);
        Arrays.fill(replacementSecret, (byte) 0);
    }
}
