#include <algorithm>
#include <array>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <chrono>
#include <random>
#include <functional>

using namespace std;

/*
 * Secure Communication Governance Engine
 *
 * Implements SHA-256 and HMAC-SHA256 without external libraries.
 * Models authenticated message delivery, replay prevention,
 * session state, endpoint authorization and key rotation.
 *
 * HMAC does not encrypt data. A production transport must
 * provide authenticated encryption and secure key exchange.
 */

class SHA256 {
private:
    static constexpr array<uint32_t, 64> K = {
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

    static uint32_t rotr(uint32_t x, int n) {
        return (x >> n) | (x << (32 - n));
    }

public:
    static array<uint8_t, 32> digest(const string& input) {
        vector<uint8_t> data(input.begin(), input.end());

        uint64_t bitLength = static_cast<uint64_t>(data.size()) * 8;

        data.push_back(0x80);

        while (data.size() % 64 != 56) {
            data.push_back(0);
        }

        for (int i = 7; i >= 0; --i) {
            data.push_back(
                static_cast<uint8_t>(bitLength >> (i * 8))
            );
        }

        array<uint32_t, 8> h = {
            0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
            0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
        };

        for (size_t offset = 0; offset < data.size(); offset += 64) {
            array<uint32_t, 64> w{};

            for (int i = 0; i < 16; ++i) {
                size_t p = offset + i * 4;

                w[i] =
                    (uint32_t(data[p]) << 24) |
                    (uint32_t(data[p + 1]) << 16) |
                    (uint32_t(data[p + 2]) << 8) |
                    uint32_t(data[p + 3]);
            }

            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr(w[i-15],7) ^
                              rotr(w[i-15],18) ^
                              (w[i-15] >> 3);

                uint32_t s1 = rotr(w[i-2],17) ^
                              rotr(w[i-2],19) ^
                              (w[i-2] >> 10);

                w[i] = w[i-16] + s0 + w[i-7] + s1;
            }

            auto v = h;

            for (int i = 0; i < 64; ++i) {
                uint32_t S1 = rotr(v[4],6) ^
                              rotr(v[4],11) ^
                              rotr(v[4],25);

                uint32_t ch =
                    (v[4] & v[5]) ^ (~v[4] & v[6]);

                uint32_t t1 =
                    v[7] + S1 + ch + K[i] + w[i];

                uint32_t S0 = rotr(v[0],2) ^
                              rotr(v[0],13) ^
                              rotr(v[0],22);

                uint32_t maj =
                    (v[0] & v[1]) ^
                    (v[0] & v[2]) ^
                    (v[1] & v[2]);

                uint32_t t2 = S0 + maj;

                v[7] = v[6];
                v[6] = v[5];
                v[5] = v[4];
                v[4] = v[3] + t1;
                v[3] = v[2];
                v[2] = v[1];
                v[1] = v[0];
                v[0] = t1 + t2;
            }

            for (int i = 0; i < 8; ++i) {
                h[i] += v[i];
            }
        }

        array<uint8_t, 32> output{};

        for (int i = 0; i < 8; ++i) {
            for (int j = 0; j < 4; ++j) {
                output[i * 4 + j] =
                    static_cast<uint8_t>(h[i] >> (24 - 8 * j));
            }
        }

        return output;
    }
};

class HMAC {
public:
    static string calculate(const string& key, const string& message) {
        string normalized = key;

        if (normalized.size() > 64) {
            auto hash = SHA256::digest(normalized);
            normalized.assign(hash.begin(), hash.end());
        }

        normalized.resize(64, '\0');

        string inner(64, '\0');
        string outer(64, '\0');

        for (int i = 0; i < 64; ++i) {
            inner[i] = normalized[i] ^ 0x36;
            outer[i] = normalized[i] ^ 0x5c;
        }

        auto innerHash = SHA256::digest(inner + message);

        string innerBytes(innerHash.begin(), innerHash.end());

        auto finalHash = SHA256::digest(outer + innerBytes);

        stringstream result;

        result << hex << setfill('0');

        for (uint8_t byte : finalHash) {
            result << setw(2) << static_cast<int>(byte);
        }

        return result.str();
    }

    static bool verify(
        const string& expected,
        const string& actual
    ) {
        if (expected.size() != actual.size()) {
            return false;
        }

        unsigned char difference = 0;

        for (size_t i = 0; i < expected.size(); ++i) {
            difference |= expected[i] ^ actual[i];
        }

        return difference == 0;
    }
};

enum class SessionState {
    ACTIVE,
    REVOKED
};

struct Message {
    string sessionId;
    string sender;
    string recipient;
    string payload;
    string signature;
    uint64_t sequence;
    uint64_t timestamp;
    int keyVersion;
};

struct Session {
    string id;
    string sender;
    string recipient;
    string secret;
    uint64_t nextSequence = 1;
    uint64_t lastReceived = 0;
    uint64_t createdAt;
    int keyVersion = 1;
    SessionState state = SessionState::ACTIVE;
};

class CommunicationEngine {
private:
    string masterKey;
    map<string, Session> sessions;
    static constexpr size_t MAX_PAYLOAD = 16384;
    static constexpr uint64_t MAX_AGE = 3600;

    static uint64_t now() {
        return chrono::duration_cast<chrono::seconds>(
            chrono::system_clock::now().time_since_epoch()
        ).count();
    }

    static string randomId() {
        random_device rd;
        mt19937_64 generator(rd());

        stringstream output;
        output << hex << generator() << generator();

        return output.str();
    }

    string deriveKey(const string& id, int version) const {
        return HMAC::calculate(
            masterKey,
            "secure-channel:" + id + ":" + to_string(version)
        );
    }

    static string canonical(const Message& message) {
        return message.sessionId + "|" +
               to_string(message.sequence) + "|" +
               to_string(message.timestamp) + "|" +
               message.sender + "|" +
               message.recipient + "|" +
               to_string(message.keyVersion) + "|" +
               to_string(message.payload.size()) + ":" +
               message.payload;
    }

    Session& activeSession(const string& id) {
        auto it = sessions.find(id);

        if (it == sessions.end()) {
            throw runtime_error("Unknown session.");
        }

        Session& session = it->second;

        if (session.state != SessionState::ACTIVE) {
            throw runtime_error("Session revoked.");
        }

        if (now() - session.createdAt > MAX_AGE) {
            session.state = SessionState::REVOKED;
            throw runtime_error("Session expired.");
        }

        return session;
    }

public:
    explicit CommunicationEngine(string key)
        : masterKey(move(key)) {
        if (masterKey.size() < 32) {
            throw invalid_argument("Master key must be at least 32 bytes.");
        }
    }

    string createSession(
        const string& sender,
        const string& recipient
    ) {
        if (sender.empty() || recipient.empty() || sender == recipient) {
            throw invalid_argument("Invalid endpoints.");
        }

        string id = randomId();

        Session session;
        session.id = id;
        session.sender = sender;
        session.recipient = recipient;
        session.createdAt = now();
        session.secret = deriveKey(id, 1);

        sessions.emplace(id, move(session));

        return id;
    }

    Message send(const string& id, const string& payload) {
        Session& session = activeSession(id);

        if (payload.size() > MAX_PAYLOAD) {
            throw invalid_argument("Payload too large.");
        }

        Message message;

        message.sessionId = id;
        message.sender = session.sender;
        message.recipient = session.recipient;
        message.payload = payload;
        message.sequence = session.nextSequence++;
        message.timestamp = now();
        message.keyVersion = session.keyVersion;

        message.signature = HMAC::calculate(
            session.secret,
            canonical(message)
        );

        return message;
    }

    string receive(
        const Message& message,
        const string& expectedRecipient
    ) {
        Session& session = activeSession(message.sessionId);

        if (message.sender != session.sender ||
            message.recipient != session.recipient ||
            expectedRecipient != session.recipient) {
            throw runtime_error("Endpoint authorization failed.");
        }

        if (message.keyVersion != session.keyVersion) {
            throw runtime_error("Invalid key version.");
        }

        if (message.sequence != session.lastReceived + 1) {
            throw runtime_error("Replay or out-of-order message.");
        }

        if (message.payload.size() > MAX_PAYLOAD) {
            throw invalid_argument("Payload too large.");
        }

        if (message.timestamp > now() ||
            now() - message.timestamp > 300) {
            throw runtime_error("Message expired.");
        }

        string expected = HMAC::calculate(
            session.secret,
            canonical(message)
        );

        if (!HMAC::verify(expected, message.signature)) {
            throw runtime_error("Message authentication failed.");
        }

        session.lastReceived = message.sequence;

        return message.payload;
    }

    void rotateKey(const string& id) {
        Session& session = activeSession(id);

        ++session.keyVersion;

        session.secret = deriveKey(
            id,
            session.keyVersion
        );

        session.nextSequence = 1;
        session.lastReceived = 0;
    }

    void revoke(const string& id) {
        Session& session = activeSession(id);

        session.state = SessionState::REVOKED;

        fill(
            session.secret.begin(),
            session.secret.end(),
            '\0'
        );
    }
};

int main() {
    try {
        CommunicationEngine engine(
            "0123456789abcdef0123456789abcdef"
        );

        string sessionId = engine.createSession(
            "gateway",
            "transaction-service"
        );

        Message message = engine.send(
            sessionId,
            "TRANSFER:TX-2042:10000"
        );

        cout << "Received: "
             << engine.receive(message, "transaction-service")
             << '\n';

        try {
            engine.receive(message, "transaction-service");
            throw runtime_error("Replay test failed.");
        } catch (const runtime_error& e) {
            if (string(e.what()) != "Replay or out-of-order message.") {
                throw;
            }

            cout << "[PASS] Replay rejected.\n";
        }

        Message tampered = engine.send(
            sessionId,
            "APPROVE:TX-2043"
        );

        tampered.payload = "APPROVE:UNAUTHORIZED";

        try {
            engine.receive(tampered, "transaction-service");
            throw runtime_error("Tampering test failed.");
        } catch (const runtime_error& e) {
            if (string(e.what()) != "Message authentication failed.") {
                throw;
            }

            cout << "[PASS] Tampering rejected.\n";
        }

        engine.rotateKey(sessionId);

        Message rotated = engine.send(
            sessionId,
            "KEY-ROTATION-SUCCESS"
        );

        cout << engine.receive(
            rotated,
            "transaction-service"
        ) << '\n';

        engine.revoke(sessionId);

        try {
            engine.send(sessionId, "Unauthorized");
            throw runtime_error("Revocation test failed.");
        } catch (const runtime_error& e) {
            if (string(e.what()) != "Session revoked.") {
                throw;
            }

            cout << "[PASS] Session revocation enforced.\n";
        }

    } catch (const exception& error) {
        cerr << "Fatal error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
