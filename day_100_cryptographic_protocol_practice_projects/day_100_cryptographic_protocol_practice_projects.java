import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.HashMap;
import java.util.Objects;
import java.util.Set;
import java.util.HashSet;
import java.util.List;
import java.util.ArrayList;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/*
 * Cryptographic Protocols Practice Project
 *
 * Enterprise-oriented Java 17 protocol implementation.
 *
 * Features:
 * - Typed protocol messages
 * - PSK authentication
 * - HKDF-SHA256
 * - Mutual key confirmation
 * - Replay prevention
 * - Session lifecycle management
 * - Authenticated record processing
 * - Audit events
 * - Concurrent session registry
 * - Automated validation tests
 *
 * Uses Java Cryptography Architecture.
 *
 * Provides integrity and authentication, not encryption.
 */

public class CryptographicProtocols {

    private static final String PROTOCOL = "CPPP-PSK-1";
    private static final int NONCE_SIZE = 32;
    private static final int KEY_SIZE = 32;
    private static final int MAX_RECORD_SIZE = 65536;

    private static final SecureRandom RANDOM = new SecureRandom();

    enum SessionState {
        NEW,
        NEGOTIATING,
        ESTABLISHED,
        FAILED,
        CLOSED
    }

    enum EventType {
        HANDSHAKE_STARTED,
        HANDSHAKE_ESTABLISHED,
        AUTHENTICATION_FAILED,
        RECORD_ACCEPTED,
        REPLAY_REJECTED,
        SESSION_CLOSED
    }

    static class ProtocolException extends RuntimeException {
        ProtocolException(String message) {
            super(message);
        }

        ProtocolException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    static class ValidationException extends ProtocolException {
        ValidationException(String message) {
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

    static class StateException extends ProtocolException {
        StateException(String message) {
            super(message);
        }
    }

    record ClientHello(
        String clientId,
        byte[] nonce,
        String protocol
    ) {
        ClientHello {
            validateIdentifier(clientId);
            validateBytes(nonce, "client nonce", NONCE_SIZE, NONCE_SIZE);

            nonce = nonce.clone();

            if (!PROTOCOL.equals(protocol)) {
                throw new ValidationException("Unsupported protocol.");
            }
        }

        @Override
        public byte[] nonce() {
            return nonce.clone();
        }
    }

    record ServerHello(
        String serverId,
        byte[] nonce,
        String protocol
    ) {
        ServerHello {
            validateIdentifier(serverId);
            validateBytes(nonce, "server nonce", NONCE_SIZE, NONCE_SIZE);

            nonce = nonce.clone();

            if (!PROTOCOL.equals(protocol)) {
                throw new ValidationException("Unsupported protocol.");
            }
        }

        @Override
        public byte[] nonce() {
            return nonce.clone();
        }
    }

    record AuditEvent(
        long timestamp,
        EventType type,
        String sessionId,
        String principal
    ) {}

    static class AuditService {
        private final List<AuditEvent> events =
            new ArrayList<>();

        public synchronized void record(
            EventType type,
            String sessionId,
            String principal
        ) {
            events.add(new AuditEvent(
                System.currentTimeMillis(),
                type,
                sessionId,
                principal
            ));
        }

        public synchronized List<AuditEvent> snapshot() {
            return List.copyOf(events);
        }

        public synchronized long count(EventType type) {
            return events.stream()
                .filter(event -> event.type() == type)
                .count();
        }
    }

    static class ReplayService {
        private final int capacity;

        private final Set<String> usedNonces =
            new HashSet<>();

        ReplayService(int capacity) {
            if (capacity < 1) {
                throw new ValidationException("Invalid replay capacity.");
            }

            this.capacity = capacity;
        }

        public synchronized void register(byte[] nonce) {
            validateBytes(nonce, "nonce", NONCE_SIZE, NONCE_SIZE);

            String fingerprint = hex(sha256(nonce));

            if (usedNonces.contains(fingerprint)) {
                throw new ReplayException("Nonce replay detected.");
            }

            if (usedNonces.size() >= capacity) {
                throw new ProtocolException(
                    "Replay registry capacity reached."
                );
            }

            usedNonces.add(fingerprint);
        }
    }

    static class Session {
        private final String id;
        private final String clientId;
        private final String serverId;
        private final byte[] key;
        private final byte[] transcriptHash;

        private SessionState state = SessionState.NEGOTIATING;

        private long sendSequence;
        private long receiveSequence;

        Session(
            String id,
            String clientId,
            String serverId,
            byte[] key,
            byte[] transcriptHash
        ) {
            this.id = Objects.requireNonNull(id);
            this.clientId = clientId;
            this.serverId = serverId;
            this.key = key.clone();
            this.transcriptHash = transcriptHash.clone();
        }

        synchronized void establish() {
            if (state != SessionState.NEGOTIATING) {
                throw new StateException(
                    "Invalid session establishment."
                );
            }

            state = SessionState.ESTABLISHED;
        }

        synchronized void fail() {
            Arrays.fill(key, (byte) 0);
            state = SessionState.FAILED;
        }

        synchronized void close() {
            if (state != SessionState.ESTABLISHED) {
                throw new StateException(
                    "Session is not established."
                );
            }

            Arrays.fill(key, (byte) 0);
            state = SessionState.CLOSED;
        }

        synchronized byte[] keyCopy() {
            if (state != SessionState.ESTABLISHED) {
                throw new StateException("Session key unavailable.");
            }

            return key.clone();
        }

        synchronized long nextSendSequence() {
            if (state != SessionState.ESTABLISHED) {
                throw new StateException("Session not established.");
            }

            if (sendSequence == Long.MAX_VALUE) {
                throw new StateException("Sequence exhausted.");
            }

            return sendSequence++;
        }

        synchronized void verifyAndAdvance(long sequence) {
            if (state != SessionState.ESTABLISHED) {
                throw new StateException("Session not established.");
            }

            if (sequence < 0 || sequence != receiveSequence) {
                throw new ReplayException("Invalid record sequence.");
            }

            if (receiveSequence == Long.MAX_VALUE) {
                throw new StateException("Sequence exhausted.");
            }

            receiveSequence++;
        }

        synchronized SessionState state() {
            return state;
        }

        String id() {
            return id;
        }

        String clientId() {
            return clientId;
        }

        String serverId() {
            return serverId;
        }

        byte[] transcriptHash() {
            return transcriptHash.clone();
        }
    }

    record AuthenticatedRecord(
        String sessionId,
        long sequence,
        byte[] payload,
        byte[] tag
    ) {
        AuthenticatedRecord {
            Objects.requireNonNull(sessionId);

            payload = payload.clone();
            tag = tag.clone();
        }

        @Override
        public byte[] payload() {
            return payload.clone();
        }

        @Override
        public byte[] tag() {
            return tag.clone();
        }
    }

    static class CryptographicService {

        static byte[] sha256(byte[] input) {
            try {
                return MessageDigest.getInstance("SHA-256")
                    .digest(input);
            } catch (GeneralSecurityException exception) {
                throw new ProtocolException(
                    "SHA-256 unavailable.",
                    exception
                );
            }
        }

        static byte[] hmac(byte[] key, byte[] message) {
            try {
                Mac mac = Mac.getInstance("HmacSHA256");

                SecretKey secretKey = new SecretKeySpec(
                    key,
                    "HmacSHA256"
                );

                mac.init(secretKey);

                return mac.doFinal(message);

            } catch (GeneralSecurityException exception) {
                throw new ProtocolException(
                    "HMAC operation failed.",
                    exception
                );
            }
        }

        static byte[] hkdf(
            byte[] inputKey,
            byte[] salt,
            byte[] info,
            int length
        ) {
            if (inputKey == null || inputKey.length == 0) {
                throw new ValidationException("Empty input key.");
            }

            if (length < 1 || length > 255 * 32) {
                throw new ValidationException("Invalid HKDF length.");
            }

            byte[] effectiveSalt = salt.length == 0
                ? new byte[32]
                : salt.clone();

            byte[] prk = hmac(effectiveSalt, inputKey);

            byte[] output = new byte[length];
            byte[] previous = new byte[0];

            int offset = 0;

            for (int counter = 1; offset < length; counter++) {
                byte[] input = concatenate(
                    previous,
                    info,
                    new byte[]{(byte) counter}
                );

                previous = hmac(prk, input);

                int count = Math.min(
                    previous.length,
                    length - offset
                );

                System.arraycopy(
                    previous,
                    0,
                    output,
                    offset,
                    count
                );

                offset += count;
            }

            Arrays.fill(prk, (byte) 0);

            return output;
        }

        static boolean constantTimeEquals(
            byte[] first,
            byte[] second
        ) {
            return MessageDigest.isEqual(first, second);
        }

        static byte[] finished(
            byte[] key,
            byte[] transcriptHash,
            String role
        ) {
            return hmac(
                key,
                concatenate(
                    utf8(PROTOCOL + "|finished|" + role + "|"),
                    transcriptHash
                )
            );
        }
    }

    static class ProtocolClient {
        private final String id;
        private final byte[] psk;

        ProtocolClient(String id, byte[] psk) {
            this.id = validateIdentifier(id);

            validateBytes(psk, "PSK", 32, Integer.MAX_VALUE);

            this.psk = psk.clone();
        }

        ClientHello createHello() {
            byte[] nonce = new byte[NONCE_SIZE];
            RANDOM.nextBytes(nonce);

            return new ClientHello(id, nonce, PROTOCOL);
        }

        byte[] deriveKey(
            ClientHello clientHello,
            ServerHello serverHello
        ) {
            byte[] salt = concatenate(
                clientHello.nonce(),
                serverHello.nonce()
            );

            byte[] info = utf8(
                PROTOCOL + "|" + id + "|" + serverHello.serverId()
            );

            return CryptographicService.hkdf(
                psk,
                salt,
                info,
                KEY_SIZE
            );
        }

        byte[] createFinished(
            byte[] key,
            byte[] transcriptHash,
            String role
        ) {
            return CryptographicService.finished(
                key,
                transcriptHash,
                role
            );
        }

        void verifyServer(
            Session session,
            byte[] suppliedTag
        ) {
            byte[] expected = createFinished(
                session.keyCopy(),
                session.transcriptHash(),
                "server"
            );

            if (!CryptographicService.constantTimeEquals(
                expected,
                suppliedTag
            )) {
                session.fail();

                throw new AuthenticationException(
                    "Server key confirmation failed."
                );
            }
        }

        String id() {
            return id;
        }
    }

    static class ProtocolServer {
        private final String id;
        private final Map<String, byte[]> credentials;
        private final ReplayService replay;
        private final AuditService audit;

        private final Map<String, Session> sessions =
            new ConcurrentHashMap<>();

        ProtocolServer(
            String id,
            Map<String, byte[]> credentials,
            ReplayService replay,
            AuditService audit
        ) {
            this.id = validateIdentifier(id);

            if (credentials == null || credentials.isEmpty()) {
                throw new ValidationException(
                    "No client credentials configured."
                );
            }

            this.credentials = new HashMap<>();

            credentials.forEach((clientId, key) -> {
                validateIdentifier(clientId);
                validateBytes(key, "credential", 32, Integer.MAX_VALUE);

                this.credentials.put(clientId, key.clone());
            });

            this.replay = replay;
            this.audit = audit;
        }

        Session negotiate(ClientHello hello) {
            if (!PROTOCOL.equals(hello.protocol())) {
                throw new ValidationException("Unsupported protocol.");
            }

            byte[] psk = credentials.get(hello.clientId());

            if (psk == null) {
                throw new AuthenticationException("Unknown client.");
            }

            replay.register(hello.nonce());

            byte[] serverNonce = new byte[NONCE_SIZE];
            RANDOM.nextBytes(serverNonce);

            ServerHello serverHello = new ServerHello(
                id,
                serverNonce,
                PROTOCOL
            );

            byte[] transcript = buildTranscript(
                hello,
                serverHello
            );

            byte[] transcriptHash =
                CryptographicService.sha256(transcript);

            byte[] salt = concatenate(
                hello.nonce(),
                serverHello.nonce()
            );

            byte[] key = CryptographicService.hkdf(
                psk,
                salt,
                utf8(
                    PROTOCOL + "|" + hello.clientId() + "|" + id
                ),
                KEY_SIZE
            );

            String sessionId = UUID.randomUUID().toString();

            Session session = new Session(
                sessionId,
                hello.clientId(),
                id,
                key,
                transcriptHash
            );

            sessions.put(sessionId, session);

            audit.record(
                EventType.HANDSHAKE_STARTED,
                sessionId,
                hello.clientId()
            );

            // The negotiated server message is retained for transcript
            // verification and client key derivation.
            pendingMessages.put(sessionId, serverHello);

            return session;
        }

        private final Map<String, ServerHello> pendingMessages =
            new ConcurrentHashMap<>();

        byte[] verifyClient(
            Session session,
            byte[] suppliedTag
        ) {
            if (session.state() != SessionState.NEGOTIATING) {
                throw new StateException("Invalid session state.");
            }

            byte[] expected = CryptographicService.finished(
                session.keyCopyForNegotiation(),
                session.transcriptHash(),
                "client"
            );

            if (!CryptographicService.constantTimeEquals(
                expected,
                suppliedTag
            )) {
                session.fail();

                audit.record(
                    EventType.AUTHENTICATION_FAILED,
                    session.id(),
                    session.clientId()
                );

                throw new AuthenticationException(
                    "Client authentication failed."
                );
            }

            byte[] serverFinished = CryptographicService.finished(
                session.keyCopyForNegotiation(),
                session.transcriptHash(),
                "server"
            );

            session.establish();

            audit.record(
                EventType.HANDSHAKE_ESTABLISHED,
                session.id(),
                session.clientId()
            );

            pendingMessages.remove(session.id());

            return serverFinished;
        }

        ServerHello getServerHello(String sessionId) {
            ServerHello result = pendingMessages.get(sessionId);

            if (result == null) {
                throw new StateException("Handshake message unavailable.");
            }

            return result;
        }

        Session getSession(String sessionId) {
            Session session = sessions.get(sessionId);

            if (session == null) {
                throw new StateException("Unknown session.");
            }

            return session;
        }

        void close(Session session) {
            session.close();

            audit.record(
                EventType.SESSION_CLOSED,
                session.id(),
                session.clientId()
            );
        }
    }

    static class RecordService {

        AuthenticatedRecord create(
            Session session,
            byte[] payload
        ) {
            validateBytes(payload, "payload", 1, MAX_RECORD_SIZE);

            long sequence = session.nextSendSequence();

            byte[] authenticated = recordData(
                session.id(),
                sequence,
                payload
            );

            byte[] tag = CryptographicService.hmac(
                session.keyCopy(),
                concatenate(utf8("record|"), authenticated)
            );

            return new AuthenticatedRecord(
                session.id(),
                sequence,
                payload,
                tag
            );
        }

        byte[] verify(
            Session session,
            AuthenticatedRecord record
        ) {
            if (!session.id().equals(record.sessionId())) {
                throw new AuthenticationException("Session mismatch.");
            }

            byte[] payload = record.payload();

            validateBytes(payload, "payload", 1, MAX_RECORD_SIZE);

            byte[] expected = CryptographicService.hmac(
                session.keyCopy(),
                concatenate(
                    utf8("record|"),
                    recordData(
                        record.sessionId(),
                        record.sequence(),
                        payload
                    )
                )
            );

            if (!CryptographicService.constantTimeEquals(
                expected,
                record.tag()
            )) {
                throw new AuthenticationException(
                    "Record integrity verification failed."
                );
            }

            // Sequence advances only after successful MAC verification.
            session.verifyAndAdvance(record.sequence());

            return payload;
        }
    }

    private static byte[] recordData(
        String sessionId,
        long sequence,
        byte[] payload
    ) {
        byte[] id = utf8(sessionId);

        ByteBuffer header = ByteBuffer.allocate(12)
            .order(ByteOrder.BIG_ENDIAN);

        header.putLong(sequence);
        header.putInt(payload.length);

        return concatenate(
            id,
            header.array(),
            payload
        );
    }

    private static byte[] buildTranscript(
        ClientHello client,
        ServerHello server
    ) {
        return concatenate(
            utf8(
                PROTOCOL + "|" +
                client.clientId() + "|" +
                HexFormat.of().formatHex(client.nonce()) + "|"
            ),
            utf8(
                server.serverId() + "|" +
                HexFormat.of().formatHex(server.nonce())
            )
        );
    }

    private static String validateIdentifier(String value) {
        if (
            value == null ||
            !value.matches("[A-Za-z0-9_.-]{1,128}")
        ) {
            throw new ValidationException("Invalid identifier.");
        }

        return value;
    }

    private static void validateBytes(
        byte[] value,
        String name,
        int minimum,
        int maximum
    ) {
        if (
            value == null ||
            value.length < minimum ||
            value.length > maximum
        ) {
            throw new ValidationException("Invalid " + name + ".");
        }
    }

    private static byte[] concatenate(byte[]... arrays) {
        int length = 0;

        for (byte[] array : arrays) {
            length = Math.addExact(length, array.length);
        }

        byte[] result = new byte[length];

        int offset = 0;

        for (byte[] array : arrays) {
            System.arraycopy(
                array,
                0,
                result,
                offset,
                array.length
            );

            offset += array.length;
        }

        return result;
    }

    private static byte[] utf8(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] sha256(byte[] input) {
        return CryptographicService.sha256(input);
    }

    private static String hex(byte[] value) {
        return HexFormat.of().formatHex(value);
    }

    private static void check(
        boolean condition,
        String description
    ) {
        if (!condition) {
            throw new AssertionError(description);
        }
    }

    private static void runTests() {
        byte[] psk = new byte[32];
        Arrays.fill(psk, (byte) 0x55);

        ProtocolClient client = new ProtocolClient(
            "enterprise-client",
            psk
        );

        AuditService audit = new AuditService();

        ProtocolServer server = new ProtocolServer(
            "enterprise-server",
            Map.of("enterprise-client", psk),
            new ReplayService(1000),
            audit
        );

        ClientHello hello = client.createHello();

        Session serverSession = server.negotiate(hello);

        ServerHello serverHello =
            server.getServerHello(serverSession.id());

        byte[] clientKey = client.deriveKey(
            hello,
            serverHello
        );

        byte[] transcriptHash = sha256(
            buildTranscript(hello, serverHello)
        );

        byte[] clientFinished = client.createFinished(
            clientKey,
            transcriptHash,
            "client"
        );

        byte[] serverFinished = server.verifyClient(
            serverSession,
            clientFinished
        );

        Session clientSession = new Session(
            serverSession.id(),
            client.id(),
            serverSession.serverId(),
            clientKey,
            transcriptHash
        );

        clientSession.establish();

        client.verifyServer(clientSession, serverFinished);

        check(
            serverSession.state() == SessionState.ESTABLISHED,
            "Server handshake"
        );

        check(
            clientSession.state() == SessionState.ESTABLISHED,
            "Client handshake"
        );

        RecordService records = new RecordService();

        AuthenticatedRecord record = records.create(
            clientSession,
            utf8("Enterprise protocol test")
        );

        byte[] received = records.verify(serverSession, record);

        check(
            new String(received, StandardCharsets.UTF_8)
                .equals("Enterprise protocol test"),
            "Record verification"
        );

        boolean replayRejected = false;

        try {
            records.verify(serverSession, record);
        } catch (ReplayException exception) {
            replayRejected = true;
        }

        check(replayRejected, "Record replay protection");

        // Tampering must fail without consuming the expected sequence.
        AuthenticatedRecord next = records.create(
            clientSession,
            utf8("Original message")
        );

        AuthenticatedRecord modified = new AuthenticatedRecord(
            next.sessionId(),
            next.sequence(),
            utf8("Changed message"),
            next.tag()
        );

        boolean tamperRejected = false;

        try {
            records.verify(serverSession, modified);
        } catch (AuthenticationException exception) {
            tamperRejected = true;
        }

        check(tamperRejected, "Tampering detection");

        check(
            serverSession.state() == SessionState.ESTABLISHED,
            "Session remains valid after rejected record"
        );

        check(
            audit.count(EventType.HANDSHAKE_ESTABLISHED) == 1,
            "Audit recording"
        );

        server.close(serverSession);
        clientSession.close();

        System.out.println("Enterprise handshake: passed");
        System.out.println("Mutual key confirmation: passed");
        System.out.println("Authenticated records: passed");
        System.out.println("Replay detection: passed");
        System.out.println("Tampering detection: passed");
        System.out.println("Audit verification: passed");
        System.out.println("Session lifecycle: passed");
        System.out.println("All Java 17 protocol tests passed.");
    }

    public static void main(String[] args) {
        try {
            runTests();
        } catch (Exception exception) {
            System.err.println(
                "Protocol execution failed: " +
                exception.getMessage()
            );

            System.exit(1);
        }
    }
}
