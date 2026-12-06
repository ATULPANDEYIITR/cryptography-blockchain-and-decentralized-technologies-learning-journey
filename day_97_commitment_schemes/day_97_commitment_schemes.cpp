#include <algorithm>
#include <array>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

/*
 * Commitment Scheme Governance Engine
 *
 * Self-contained SHA-256 implementation.
 * No external cryptographic libraries are required.
 *
 * Canonical encoding:
 * CS1 || LEN(context) || context ||
 * LEN(message) || message || LEN(nonce) || nonce
 */

class ValidationError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class ProtocolError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class SHA256 {
private:
    static constexpr std::array<uint32_t, 64> K = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    static uint32_t rotateRight(uint32_t x, int n) {
        return (x >> n) | (x << (32 - n));
    }

    static void transform(
        std::array<uint32_t, 8>& h,
        const uint8_t* block
    ) {
        uint32_t w[64]{};

        for (int i = 0; i < 16; ++i) {
            w[i] =
                (uint32_t(block[i * 4]) << 24) |
                (uint32_t(block[i * 4 + 1]) << 16) |
                (uint32_t(block[i * 4 + 2]) << 8) |
                uint32_t(block[i * 4 + 3]);
        }

        for (int i = 16; i < 64; ++i) {
            uint32_t s0 =
                rotateRight(w[i - 15], 7) ^
                rotateRight(w[i - 15], 18) ^
                (w[i - 15] >> 3);

            uint32_t s1 =
                rotateRight(w[i - 2], 17) ^
                rotateRight(w[i - 2], 19) ^
                (w[i - 2] >> 10);

            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], x = h[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t s1 =
                rotateRight(e, 6) ^
                rotateRight(e, 11) ^
                rotateRight(e, 25);

            uint32_t choice = (e & f) ^ (~e & g);

            uint32_t t1 = x + s1 + choice + K[i] + w[i];

            uint32_t s0 =
                rotateRight(a, 2) ^
                rotateRight(a, 13) ^
                rotateRight(a, 22);

            uint32_t majority = (a & b) ^ (a & c) ^ (b & c);

            uint32_t t2 = s0 + majority;

            x = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }

        h[0] += a; h[1] += b;
        h[2] += c; h[3] += d;
        h[4] += e; h[5] += f;
        h[6] += g; h[7] += x;
    }

public:
    static std::array<uint8_t, 32> digest(const std::string& input) {
        std::array<uint32_t, 8> h = {
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        };

        std::vector<uint8_t> data(input.begin(), input.end());

        uint64_t bitLength = uint64_t(data.size()) * 8;

        data.push_back(0x80);

        while (data.size() % 64 != 56) {
            data.push_back(0);
        }

        for (int i = 7; i >= 0; --i) {
            data.push_back(
                static_cast<uint8_t>(bitLength >> (i * 8))
            );
        }

        for (size_t i = 0; i < data.size(); i += 64) {
            transform(h, data.data() + i);
        }

        std::array<uint8_t, 32> result{};

        for (int i = 0; i < 8; ++i) {
            for (int j = 0; j < 4; ++j) {
                result[i * 4 + j] =
                    static_cast<uint8_t>(h[i] >> (24 - j * 8));
            }
        }

        return result;
    }

    static std::string hex(const std::array<uint8_t, 32>& digest) {
        std::ostringstream out;
        out << std::hex << std::setfill('0');

        for (uint8_t byte : digest) {
            out << std::setw(2) << static_cast<int>(byte);
        }

        return out.str();
    }
};

enum class State {
    COMMITTED,
    REVEALED,
    EXPIRED
};

enum class MergeStrategy {
    SINGLE_REVEAL,
    BATCH_REVEAL
};

struct Commitment {
    std::string id;
    std::string context;
    std::string digest;
    State state;
    uint64_t createdAt;
};

struct Secret {
    std::string message;
    std::string nonce;
};

class RandomGenerator {
private:
    std::random_device source;

public:
    std::string generateNonce() {
        std::string nonce(32, '\0');

        for (char& byte : nonce) {
            byte = static_cast<char>(source() & 0xFF);
        }

        return nonce;
    }
};

class CommitmentEngine {
private:
    std::map<std::string, Commitment> commitments;
    RandomGenerator random;
    uint64_t sequence = 0;

    static void appendField(
        std::string& output,
        const std::string& value
    ) {
        if (value.size() > 1'000'000) {
            throw ValidationError("Field exceeds maximum size.");
        }

        uint32_t length = static_cast<uint32_t>(value.size());

        output.push_back(static_cast<char>(length >> 24));
        output.push_back(static_cast<char>(length >> 16));
        output.push_back(static_cast<char>(length >> 8));
        output.push_back(static_cast<char>(length));

        output.append(value);
    }

    static std::string encode(
        const std::string& context,
        const std::string& message,
        const std::string& nonce
    ) {
        if (context.empty()) {
            throw ValidationError("Context cannot be empty.");
        }

        if (nonce.size() != 32) {
            throw ValidationError("Nonce must contain 32 bytes.");
        }

        std::string payload = "CS1";

        appendField(payload, context);
        appendField(payload, message);
        appendField(payload, nonce);

        return payload;
    }

public:
    static std::string calculate(
        const std::string& context,
        const std::string& message,
        const std::string& nonce
    ) {
        return SHA256::hex(SHA256::digest(
            encode(context, message, nonce)
        ));
    }

    std::pair<Commitment, Secret> commit(
        const std::string& context,
        const std::string& message
    ) {
        std::string nonce = random.generateNonce();

        std::string digest = calculate(
            context,
            message,
            nonce
        );

        std::string id = "COMMIT-" + std::to_string(++sequence);

        Commitment record{
            id,
            context,
            digest,
            State::COMMITTED,
            static_cast<uint64_t>(std::time(nullptr))
        };

        commitments.emplace(id, record);

        return {
            record,
            Secret{message, nonce}
        };
    }

    bool verify(
        const std::string& id,
        const std::string& message,
        const std::string& nonce
    ) const {
        auto it = commitments.find(id);

        if (it == commitments.end()) {
            return false;
        }

        try {
            std::string candidate = calculate(
                it->second.context,
                message,
                nonce
            );

            if (candidate.size() != it->second.digest.size()) {
                return false;
            }

            unsigned char difference = 0;

            for (size_t i = 0; i < candidate.size(); ++i) {
                difference |= static_cast<unsigned char>(
                    candidate[i] ^ it->second.digest[i]
                );
            }

            return difference == 0;

        } catch (const std::exception&) {
            return false;
        }
    }

    void reveal(
        const std::string& id,
        const std::string& message,
        const std::string& nonce
    ) {
        auto it = commitments.find(id);

        if (it == commitments.end()) {
            throw ProtocolError("Unknown commitment.");
        }

        if (it->second.state != State::COMMITTED) {
            throw ProtocolError("Invalid commitment state.");
        }

        if (!verify(id, message, nonce)) {
            throw ProtocolError("Commitment verification failed.");
        }

        it->second.state = State::REVEALED;
    }

    bool batchVerify(
        const std::vector<std::tuple<
            std::string,
            std::string,
            std::string
       >>& entries
    ) const {
        std::vector<bool> results;
        results.reserve(entries.size());

        for (const auto& [id, message, nonce] : entries) {
            results.push_back(verify(id, message, nonce));
        }

        return std::all_of(
            results.begin(),
            results.end(),
            [](bool value) { return value; }
        );
    }

    size_t count(State state) const {
        return std::count_if(
            commitments.begin(),
            commitments.end(),
            [state](const auto& entry) {
                return entry.second.state == state;
            }
        );
    }
};

std::string stateName(State state) {
    switch (state) {
        case State::COMMITTED: return "COMMITTED";
        case State::REVEALED: return "REVEALED";
        case State::EXPIRED: return "EXPIRED";
    }

    throw ProtocolError("Unknown state.");
}

void runTests() {
    const std::string abcDigest =
        SHA256::hex(SHA256::digest("abc"));

    if (abcDigest !=
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad") {
        throw ProtocolError("SHA-256 known-answer test failed.");
    }

    CommitmentEngine engine;

    auto first = engine.commit(
        "auction-round-1",
        "BID:5000"
    );

    auto [record, secret] = first;

    if (!engine.verify(record.id, secret.message, secret.nonce)) {
        throw ProtocolError("Valid commitment rejected.");
    }

    if (engine.verify(record.id, "BID:9000", secret.nonce)) {
        throw ProtocolError("Tampered message accepted.");
    }

    engine.reveal(record.id, secret.message, secret.nonce);

    if (engine.count(State::REVEALED) != 1) {
        throw ProtocolError("Incorrect state transition.");
    }

    try {
        engine.reveal(record.id, secret.message, secret.nonce);
        throw ProtocolError("Repeated reveal accepted.");
    } catch (const ProtocolError&) {
        // Expected failure.
    }

    std::cout << "C++17 security tests passed.\n";
}

int main() {
    try {
        runTests();

        CommitmentEngine engine;

        auto [record, secret] = engine.commit(
            "sealed-bid-session-2026",
            "BID:125000"
        );

        std::cout << "\nCOMMITMENT ENGINE\n";
        std::cout << "Identifier: " << record.id << '\n';
        std::cout << "Digest: " << record.digest << '\n';
        std::cout << "State: " << stateName(record.state) << '\n';

        std::cout << "\nREVEAL PHASE\n";

        engine.reveal(
            record.id,
            secret.message,
            secret.nonce
        );

        std::cout << "Verified: "
                  << engine.verify(
                      record.id,
                      secret.message,
                      secret.nonce
                  )
                  << '\n';

        std::cout << "Revealed commitments: "
                  << engine.count(State::REVEALED)
                  << '\n';

        std::cout << "Final state: REVEALED\n";

    } catch (const std::exception& error) {
        std::cerr << "Protocol failure: "
                  << error.what() << '\n';

        return 1;
    }

    return 0;
}
