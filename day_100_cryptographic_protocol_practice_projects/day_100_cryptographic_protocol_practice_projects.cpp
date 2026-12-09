#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

/*
 * Cryptographic Protocols Practice Project
 *
 * C++17 implementation of a protocol governance and verification engine.
 *
 * Implements:
 * - SHA-256
 * - HMAC-SHA256
 * - HKDF-SHA256
 * - Authenticated PSK handshake state transitions
 * - Nonce replay detection
 * - Mutual key confirmation
 * - Authenticated record verification
 *
 * No third-party libraries are required.
 *
 * The SHA-256 implementation is included for educational portability.
 * Production systems should use a maintained cryptographic library.
 *
 * This project authenticates records but does not encrypt them.
 */

using Bytes = std::vector<uint8_t>;
using Digest = std::array<uint8_t, 32>;

class ProtocolError : public std::runtime_error {
public:
    explicit ProtocolError(const std::string& message)
        : std::runtime_error(message) {}
};

class AuthenticationError : public ProtocolError {
public:
    using ProtocolError::ProtocolError;
};

class ReplayError : public ProtocolError {
public:
    using ProtocolError::ProtocolError;
};

class StateError : public ProtocolError {
public:
    using ProtocolError::ProtocolError;
};

class ValidationError : public ProtocolError {
public:
    using ProtocolError::ProtocolError;
};

static uint32_t rotateRight(uint32_t value, uint32_t amount) {
    return (value >> amount) | (value << (32 - amount));
}

class SHA256 {
private:
    static constexpr std::array<uint32_t, 64> K = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
        0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
        0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
        0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
        0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
        0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
        0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
        0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
        0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };

    std::array<uint32_t, 8> state = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };

    void transform(const uint8_t* block) {
        uint32_t w[64]{};

        for (int i = 0; i < 16; ++i) {
            const int j = i * 4;
            w[i] =
                (uint32_t(block[j]) << 24) |
                (uint32_t(block[j + 1]) << 16) |
                (uint32_t(block[j + 2]) << 8) |
                uint32_t(block[j + 3]);
        }

        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 =
                rotateRight(w[i - 15], 7) ^
                rotateRight(w[i - 15], 18) ^
                (w[i - 15] >> 3);

            const uint32_t s1 =
                rotateRight(w[i - 2], 17) ^
                rotateRight(w[i - 2], 19) ^
                (w[i - 2] >> 10);

            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state[0];
        uint32_t b = state[1];
        uint32_t c = state[2];
        uint32_t d = state[3];
        uint32_t e = state[4];
        uint32_t f = state[5];
        uint32_t g = state[6];
        uint32_t h = state[7];

        for (int i = 0; i < 64; ++i) {
            const uint32_t s1 =
                rotateRight(e, 6) ^
                rotateRight(e, 11) ^
                rotateRight(e, 25);

            const uint32_t choice = (e & f) ^ (~e & g);

            const uint32_t temp1 =
                h + s1 + choice + K[i] + w[i];

            const uint32_t s0 =
                rotateRight(a, 2) ^
                rotateRight(a, 13) ^
                rotateRight(a, 22);

            const uint32_t majority =
                (a & b) ^ (a & c) ^ (b & c);

            const uint32_t temp2 = s0 + majority;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }

public:
    Digest hash(const Bytes& input) {
        state = {
            0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
            0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
        };

        if (input.size() > UINT64_MAX / 8) {
            throw ValidationError("SHA-256 input is too large.");
        }

        Bytes padded = input;

        const uint64_t bitLength =
            static_cast<uint64_t>(input.size()) * 8;

        padded.push_back(0x80);

        while (padded.size() % 64 != 56) {
            padded.push_back(0);
        }

        for (int i = 7; i >= 0; --i) {
            padded.push_back(
                static_cast<uint8_t>(bitLength >> (i * 8))
            );
        }

        for (size_t offset = 0; offset < padded.size(); offset += 64) {
            transform(padded.data() + offset);
        }

        Digest output{};

        for (size_t i = 0; i < state.size(); ++i) {
            output[i * 4] = state[i] >> 24;
            output[i * 4 + 1] = state[i] >> 16;
            output[i * 4 + 2] = state[i] >> 8;
            output[i * 4 + 3] = state[i];
        }

        return output;
    }

    static Digest calculate(const Bytes& input) {
        SHA256 instance;
        return instance.hash(input);
    }
};

static Bytes toBytes(const std::string& value) {
    return Bytes(value.begin(), value.end());
}

static Bytes concatenate(
    const Bytes& first,
    const Bytes& second
) {
    Bytes result;
    result.reserve(first.size() + second.size());

    result.insert(result.end(), first.begin(), first.end());
    result.insert(result.end(), second.begin(), second.end());

    return result;
}

static Bytes concatenate(
    const Bytes& first,
    const Bytes& second,
    const Bytes& third
) {
    return concatenate(concatenate(first, second), third);
}

static Bytes digestBytes(const Digest& digest) {
    return Bytes(digest.begin(), digest.end());
}

static Digest HMAC_SHA256(
    const Bytes& key,
    const Bytes& message
) {
    constexpr size_t BLOCK_SIZE = 64;

    Bytes normalized = key;

    if (normalized.size() > BLOCK_SIZE) {
        const Digest reduced = SHA256::calculate(normalized);
        normalized = digestBytes(reduced);
    }

    normalized.resize(BLOCK_SIZE, 0);

    Bytes inner(BLOCK_SIZE);
    Bytes outer(BLOCK_SIZE);

    for (size_t i = 0; i < BLOCK_SIZE; ++i) {
        inner[i] = normalized[i] ^ 0x36;
        outer[i] = normalized[i] ^ 0x5c;
    }

    const Digest innerHash =
        SHA256::calculate(concatenate(inner, message));

    const Digest outerHash =
        SHA256::calculate(
            concatenate(outer, digestBytes(innerHash))
        );

    return outerHash;
}

static Bytes HKDF_SHA256(
    const Bytes& inputKey,
    const Bytes& salt,
    const Bytes& info,
    size_t outputLength = 32
) {
    if (inputKey.empty()) {
        throw ValidationError("HKDF input key cannot be empty.");
    }

    if (outputLength == 0 || outputLength > 255 * 32) {
        throw ValidationError("Invalid HKDF output length.");
    }

    Bytes effectiveSalt = salt;

    if (effectiveSalt.empty()) {
        effectiveSalt.resize(32, 0);
    }

    const Digest prk = HMAC_SHA256(effectiveSalt, inputKey);

    Bytes output;
    Bytes previous;

    for (
        uint16_t counter = 1;
        output.size() < outputLength;
        ++counter
    ) {
        Bytes input = concatenate(
            previous,
            info,
            Bytes{static_cast<uint8_t>(counter)}
        );

        const Digest block = HMAC_SHA256(
            digestBytes(prk),
            input
        );

        previous = digestBytes(block);

        output.insert(
            output.end(),
            previous.begin(),
            previous.end()
        );
    }

    output.resize(outputLength);
    return output;
}

static bool constantTimeEqual(
    const Bytes& left,
    const Bytes& right
) {
    if (left.size() != right.size()) {
        return false;
    }

    uint8_t difference = 0;

    for (size_t i = 0; i < left.size(); ++i) {
        difference |= left[i] ^ right[i];
    }

    return difference == 0;
}

static std::string toHex(const Bytes& data) {
    std::ostringstream stream;

    for (uint8_t byte : data) {
        stream << std::hex
               << std::setw(2)
               << std::setfill('0')
               << static_cast<unsigned int>(byte);
    }

    return stream.str();
}

enum class SessionState {
    NEW,
    NEGOTIATING,
    ESTABLISHED,
    FAILED,
    CLOSED
};

struct ClientHello {
    std::string clientId;
    Bytes nonce;
};

struct ServerHello {
    std::string serverId;
    Bytes nonce;
};

struct Session {
    std::string id;
    std::string clientId;
    std::string serverId;
    Bytes key;
    Digest transcriptHash{};
    SessionState state = SessionState::NEGOTIATING;
    uint64_t sendSequence = 0;
    uint64_t receiveSequence = 0;
};

struct AuthenticatedRecord {
    std::string sessionId;
    uint64_t sequence;
    Bytes payload;
    Digest tag;
};

class ReplayRegistry {
private:
    std::set<std::string> seen;

public:
    void registerNonce(const Bytes& nonce) {
        if (nonce.size() != 32) {
            throw ValidationError("Nonce must be 32 bytes.");
        }

        const std::string fingerprint =
            toHex(digestBytes(SHA256::calculate(nonce)));

        if (!seen.insert(fingerprint).second) {
            throw ReplayError("Nonce replay detected.");
        }
    }
};

class ProtocolEngine {
private:
    std::string serverId;
    std::map<std::string, Bytes> credentials;
    ReplayRegistry replayRegistry;
    uint64_t sessionCounter = 0;

    static Bytes transcript(
        const ClientHello& client,
        const ServerHello& server
    ) {
        Bytes result;

        auto appendField = [&](const std::string& value) {
            const uint32_t length =
                static_cast<uint32_t>(value.size());

            for (int i = 3; i >= 0; --i) {
                result.push_back(
                    static_cast<uint8_t>(length >> (i * 8))
                );
            }

            Bytes field = toBytes(value);

            result.insert(
                result.end(),
                field.begin(),
                field.end()
            );
        };

        appendField("CPPP-PSK-1");
        appendField(client.clientId);
        appendField(toHex(client.nonce));
        appendField(server.serverId);
        appendField(toHex(server.nonce));

        return result;
    }

    static Bytes deriveKey(
        const Bytes& psk,
        const ClientHello& client,
        const ServerHello& server
    ) {
        Bytes salt = concatenate(
            client.nonce,
            server.nonce
        );

        Bytes info = toBytes(
            "CPPP-PSK-1|" +
            client.clientId + "|" +
            server.serverId
        );

        return HKDF_SHA256(psk, salt, info);
    }

    static Digest finished(
        const Bytes& key,
        const Digest& transcriptHash,
        const std::string& role
    ) {
        Bytes message = toBytes(
            "CPPP-PSK-1|finished|" + role + "|"
        );

        message = concatenate(
            message,
            digestBytes(transcriptHash)
        );

        return HMAC_SHA256(key, message);
    }

public:
    explicit ProtocolEngine(
        std::string server,
        std::map<std::string, Bytes> keys
    ) : serverId(std::move(server)),
        credentials(std::move(keys)) {

        if (serverId.empty() || credentials.empty()) {
            throw ValidationError("Invalid server configuration.");
        }

        for (const auto& [id, key] : credentials) {
            if (id.empty() || key.size() < 32) {
                throw ValidationError("Invalid client credential.");
            }
        }
    }

    Session establish(
        const ClientHello& client,
        const Bytes& suppliedFinished
    ) {
        if (client.clientId.empty() || client.nonce.size() != 32) {
            throw ValidationError("Invalid client hello.");
        }

        auto credential = credentials.find(client.clientId);

        if (credential == credentials.end()) {
            throw AuthenticationError("Unknown client.");
        }

        replayRegistry.registerNonce(client.nonce);

        ServerHello server{
            serverId,
            Bytes(32, 0xA5)
        };

        const Bytes fullTranscript = transcript(client, server);

        const Digest transcriptHash =
            SHA256::calculate(fullTranscript);

        const Bytes key = deriveKey(
            credential->second,
            client,
            server
        );

        const Digest expected = finished(
            key,
            transcriptHash,
            "client"
        );

        if (!constantTimeEqual(
            digestBytes(expected),
            suppliedFinished
        )) {
            throw AuthenticationError(
                "Client key confirmation failed."
            );
        }

        Session session;

        session.id = "session-" + std::to_string(++sessionCounter);
        session.clientId = client.clientId;
        session.serverId = serverId;
        session.key = key;
        session.transcriptHash = transcriptHash;
        session.state = SessionState::ESTABLISHED;

        return session;
    }

    std::pair<ClientHello, ServerHello> createHandshake(
        const std::string& clientId,
        const Bytes& nonce
    ) const {
        if (credentials.find(clientId) == credentials.end()) {
            throw AuthenticationError("Unknown client.");
        }

        if (nonce.size() != 32) {
            throw ValidationError("Invalid nonce.");
        }

        return {
            ClientHello{clientId, nonce},
            ServerHello{serverId, Bytes(32, 0xA5)}
        };
    }

    Bytes clientFinished(
        const std::string& clientId,
        const ClientHello& client,
        const ServerHello& server
    ) const {
        auto credential = credentials.find(clientId);

        if (credential == credentials.end()) {
            throw AuthenticationError("Unknown client.");
        }

        const Bytes key = deriveKey(
            credential->second,
            client,
            server
        );

        const Digest hash = SHA256::calculate(
            transcript(client, server)
        );

        return digestBytes(finished(key, hash, "client"));
    }

    Bytes serverFinished(const Session& session) const {
        if (session.state != SessionState::ESTABLISHED) {
            throw StateError("Session not established.");
        }

        return digestBytes(
            finished(session.key, session.transcriptHash, "server")
        );
    }

    AuthenticatedRecord createRecord(
        Session& session,
        const Bytes& payload
    ) const {
        if (session.state != SessionState::ESTABLISHED) {
            throw StateError("Session is not established.");
        }

        if (payload.empty() || payload.size() > 65536) {
            throw ValidationError("Invalid payload size.");
        }

        if (session.sendSequence == UINT64_MAX) {
            throw StateError("Sequence number exhausted.");
        }

        Bytes message = toBytes(session.id);

        const uint64_t sequence = session.sendSequence;

        for (int i = 7; i >= 0; --i) {
            message.push_back(
                static_cast<uint8_t>(sequence >> (i * 8))
            );
        }

        const uint32_t length =
            static_cast<uint32_t>(payload.size());

        for (int i = 3; i >= 0; --i) {
            message.push_back(
                static_cast<uint8_t>(length >> (i * 8))
            );
        }

        message.insert(
            message.end(),
            payload.begin(),
            payload.end()
        );

        Bytes authenticated = toBytes("record|");

        authenticated.insert(
            authenticated.end(),
            message.begin(),
            message.end()
        );

        const Digest tag = HMAC_SHA256(
            session.key,
            authenticated
        );

        ++session.sendSequence;

        return {
            session.id,
            sequence,
            payload,
            tag
        };
    }

    Bytes verifyRecord(
        Session& session,
        const AuthenticatedRecord& record
    ) const {
        if (session.state != SessionState::ESTABLISHED) {
            throw StateError("Session is not established.");
        }

        if (record.sessionId != session.id) {
            throw AuthenticationError("Session mismatch.");
        }

        if (record.sequence != session.receiveSequence) {
            throw ReplayError("Unexpected record sequence.");
        }

        if (record.payload.empty() || record.payload.size() > 65536) {
            throw ValidationError("Invalid record size.");
        }

        Bytes message = toBytes(record.sessionId);

        for (int i = 7; i >= 0; --i) {
            message.push_back(
                static_cast<uint8_t>(record.sequence >> (i * 8))
            );
        }

        const uint32_t length =
            static_cast<uint32_t>(record.payload.size());

        for (int i = 3; i >= 0; --i) {
            message.push_back(
                static_cast<uint8_t>(length >> (i * 8))
            );
        }

        message.insert(
            message.end(),
            record.payload.begin(),
            record.payload.end()
        );

        Bytes authenticated = toBytes("record|");

        authenticated.insert(
            authenticated.end(),
            message.begin(),
            message.end()
        );

        const Digest expected = HMAC_SHA256(
            session.key,
            authenticated
        );

        if (!constantTimeEqual(
            digestBytes(expected),
            digestBytes(record.tag)
        )) {
            throw AuthenticationError("Invalid record MAC.");
        }

        ++session.receiveSequence;

        return record.payload;
    }
};

static void require(bool condition, const std::string& message) {
    if (!condition) {
        throw ProtocolError("Test failed: " + message);
    }
}

int main() {
    try {
        // SHA-256 known-answer test.
        const Digest known = SHA256::calculate(toBytes("abc"));

        require(
            toHex(digestBytes(known)) ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "SHA-256 known-answer test"
        );

        const Bytes psk(32, 0x42);
        const std::string clientId = "research-client";

        ProtocolEngine engine(
            "research-server",
            {{clientId, psk}}
        );

        const Bytes nonce(32, 0x19);

        auto [clientHello, serverHello] =
            engine.createHandshake(clientId, nonce);

        Bytes clientFinished = engine.clientFinished(
            clientId,
            clientHello,
            serverHello
        );

        Session serverSession = engine.establish(
            clientHello,
            clientFinished
        );

        const Bytes serverFinished =
            engine.serverFinished(serverSession);

        require(serverFinished.size() == 32,
                "Server key confirmation generation");

        std::cout << "Handshake established.\n";
        std::cout << "Session: " << serverSession.id << "\n";

        // Independent receiving state with the same negotiated key.
        Session receivingSession = serverSession;
        receivingSession.sendSequence = 0;
        receivingSession.receiveSequence = 0;

        AuthenticatedRecord record = engine.createRecord(
            serverSession,
            toBytes("Cryptographic protocol practice")
        );

        Bytes received = engine.verifyRecord(
            receivingSession,
            record
        );

        require(
            received == toBytes("Cryptographic protocol practice"),
            "Authenticated record verification"
        );

        std::cout << "Received: "
                  << std::string(received.begin(), received.end())
                  << "\n";

        bool replayRejected = false;

        try {
            engine.verifyRecord(receivingSession, record);
        } catch (const ReplayError&) {
            replayRejected = true;
        }

        require(replayRejected, "Record replay rejection");

        std::cout << "Replay protection: passed\n";

        // Modified payload must fail authentication.
        Session tamperSession = receivingSession;
        tamperSession.receiveSequence = 0;

        AuthenticatedRecord modified = record;
        modified.payload = toBytes("Modified content");

        bool tamperRejected = false;

        try {
            engine.verifyRecord(tamperSession, modified);
        } catch (const AuthenticationError&) {
            tamperRejected = true;
        }

        require(tamperRejected, "Tampering rejection");

        std::cout << "Tampering detection: passed\n";

        // A second handshake cannot reuse the original nonce.
        bool nonceReplayRejected = false;

        try {
            engine.establish(clientHello, clientFinished);
        } catch (const ReplayError&) {
            nonceReplayRejected = true;
        }

        require(nonceReplayRejected, "Handshake nonce replay rejection");

        std::cout << "Handshake replay protection: passed\n";

        const Bytes hkdfTest = HKDF_SHA256(
            toBytes("input key"),
            toBytes("salt"),
            toBytes("context")
        );

        require(hkdfTest.size() == 32, "HKDF output length");

        std::cout << "HKDF derivation: passed\n";
        std::cout << "All C++17 protocol tests passed.\n";

        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Protocol failure: "
                  << error.what() << "\n";

        return 1;
    }
}
