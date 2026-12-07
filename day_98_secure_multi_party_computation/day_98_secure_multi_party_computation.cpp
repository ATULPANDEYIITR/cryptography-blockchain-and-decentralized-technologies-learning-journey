#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#include <random>
#include <optional>

using namespace std;

/*
 * Secure Multi-Party Computation
 *
 * 2-of-3 Shamir secret sharing
 * Beaver-triple multiplication
 * Repository-style governance of MPC sessions
 *
 * C++17
 *
 * Educational implementation only.
 */

constexpr int64_t PRIME = 2147483647LL;
constexpr int PARTY_COUNT = 3;
constexpr int THRESHOLD = 2;

enum class SessionState {
    CREATED,
    SHARING,
    COMPUTING,
    COMPLETED,
    FAILED
};

string stateName(SessionState state) {
    switch (state) {
        case SessionState::CREATED: return "CREATED";
        case SessionState::SHARING: return "SHARING";
        case SessionState::COMPUTING: return "COMPUTING";
        case SessionState::COMPLETED: return "COMPLETED";
        case SessionState::FAILED: return "FAILED";
    }

    throw runtime_error("Unknown session state");
}

class MPCException : public runtime_error {
public:
    explicit MPCException(const string& message)
        : runtime_error(message) {}
};

class ValidationException : public MPCException {
public:
    using MPCException::MPCException;
};

class ProtocolException : public MPCException {
public:
    using MPCException::MPCException;
};

class FiniteField {
public:
    static int64_t normalize(int64_t value) {
        return ((value % PRIME) + PRIME) % PRIME;
    }

    static int64_t add(int64_t a, int64_t b) {
        return normalize(a + b);
    }

    static int64_t subtract(int64_t a, int64_t b) {
        return normalize(a - b);
    }

    static int64_t multiply(int64_t a, int64_t b) {
        // PRIME^2 fits within signed int64_t.
        return normalize(a * b);
    }

    static int64_t power(int64_t base, int64_t exponent) {
        int64_t result = 1;
        base = normalize(base);

        while (exponent > 0) {
            if (exponent & 1) {
                result = multiply(result, base);
            }

            base = multiply(base, base);
            exponent >>= 1;
        }

        return result;
    }

    static int64_t inverse(int64_t value) {
        value = normalize(value);

        if (value == 0) {
            throw ValidationException(
                "Zero has no multiplicative inverse"
            );
        }

        return power(value, PRIME - 2);
    }
};

class SecureRandom {
private:
    random_device device_;
    mt19937_64 engine_;

public:
    SecureRandom() : engine_(device_()) {}

    int64_t fieldElement() {
        uniform_int_distribution<int64_t> distribution(
            0,
            PRIME - 1
        );

        return distribution(engine_);
    }
};

struct Share {
    int partyId;
    int64_t x;
    int64_t y;
};

struct BeaverTriple {
    array<Share, PARTY_COUNT> a;
    array<Share, PARTY_COUNT> b;
    array<Share, PARTY_COUNT> c;
    bool consumed = false;
};

class ShamirSharing {
private:
    SecureRandom& random_;

public:
    explicit ShamirSharing(SecureRandom& random)
        : random_(random) {}

    array<Share, PARTY_COUNT> split(int64_t secret) {
        if (secret < 0 || secret >= PRIME) {
            throw ValidationException(
                "Secret outside finite field"
            );
        }

        const int64_t coefficient = random_.fieldElement();

        array<Share, PARTY_COUNT> result{};

        for (int i = 0; i < PARTY_COUNT; ++i) {
            int64_t x = i + 1;

            result[i] = Share{
                i + 1,
                x,
                FiniteField::add(
                    secret,
                    FiniteField::multiply(coefficient, x)
                )
            };
        }

        return result;
    }

    int64_t reconstruct(const vector<Share>& shares) {
        if (shares.size() < THRESHOLD) {
            throw ValidationException(
                "At least two shares are required"
            );
        }

        set<int64_t> coordinates;

        int64_t result = 0;

        for (int i = 0; i < THRESHOLD; ++i) {
            const auto& current = shares[i];

            if (current.x < 1 || current.x > PARTY_COUNT) {
                throw ValidationException("Invalid share coordinate");
            }

            if (current.y < 0 || current.y >= PRIME) {
                throw ValidationException("Invalid share value");
            }

            if (!coordinates.insert(current.x).second) {
                throw ValidationException("Duplicate share coordinate");
            }

            int64_t numerator = 1;
            int64_t denominator = 1;

            for (int j = 0; j < THRESHOLD; ++j) {
                if (i == j) continue;

                numerator = FiniteField::multiply(
                    numerator,
                    FiniteField::subtract(0, shares[j].x)
                );

                denominator = FiniteField::multiply(
                    denominator,
                    FiniteField::subtract(
                        current.x,
                        shares[j].x
                    )
                );
            }

            const int64_t coefficient = FiniteField::multiply(
                numerator,
                FiniteField::inverse(denominator)
            );

            result = FiniteField::add(
                result,
                FiniteField::multiply(
                    current.y,
                    coefficient
                )
            );
        }

        return result;
    }
};

class TripleGenerator {
private:
    SecureRandom& random_;
    ShamirSharing& sharing_;

public:
    TripleGenerator(
        SecureRandom& random,
        ShamirSharing& sharing
    ) : random_(random), sharing_(sharing) {}

    BeaverTriple generate() {
        const int64_t a = random_.fieldElement();
        const int64_t b = random_.fieldElement();

        const int64_t c = FiniteField::multiply(a, b);

        return BeaverTriple{
            sharing_.split(a),
            sharing_.split(b),
            sharing_.split(c),
            false
        };
    }
};

class MPCParty {
private:
    int id_;
    map<string, Share> shares_;

public:
    explicit MPCParty(int id) : id_(id) {}

    int id() const {
        return id_;
    }

    void store(const string& name, const Share& share) {
        if (shares_.count(name)) {
            throw ValidationException("Duplicate share");
        }

        shares_.emplace(name, share);
    }

    const Share& get(const string& name) const {
        auto iterator = shares_.find(name);

        if (iterator == shares_.end()) {
            throw ProtocolException("Unknown shared input");
        }

        return iterator->second;
    }
};

class MPCSession {
private:
    string id_;
    SessionState state_;
    SecureRandom random_;
    ShamirSharing sharing_;
    TripleGenerator triples_;

    array<MPCParty, PARTY_COUNT> parties_;
    vector<string> audit_;

    void log(const string& event) {
        audit_.push_back(
            stateName(state_) + ":" + event
        );
    }

    void transition(SessionState next) {
        bool valid = false;

        switch (state_) {
            case SessionState::CREATED:
                valid = next == SessionState::SHARING ||
                        next == SessionState::FAILED;
                break;

            case SessionState::SHARING:
                valid = next == SessionState::COMPUTING ||
                        next == SessionState::COMPLETED ||
                        next == SessionState::FAILED;
                break;

            case SessionState::COMPUTING:
                valid = next == SessionState::SHARING ||
                        next == SessionState::FAILED;
                break;

            default:
                valid = false;
        }

        if (!valid) {
            throw ProtocolException("Invalid session transition");
        }

        state_ = next;
    }

    vector<Share> getShares(const string& name) const {
        vector<Share> result;

        for (const auto& party : parties_) {
            result.push_back(party.get(name));
        }

        return result;
    }

public:
    explicit MPCSession(const string& id)
        : id_(id),
          state_(SessionState::CREATED),
          random_(),
          sharing_(random_),
          triples_(random_, sharing_),
          parties_{
              MPCParty(1),
              MPCParty(2),
              MPCParty(3)
          } {
        if (id.empty() || id.size() > 100) {
            throw ValidationException("Invalid session identifier");
        }
    }

    void shareInput(
        const string& name,
        int64_t value
    ) {
        if (
            state_ != SessionState::CREATED &&
            state_ != SessionState::SHARING
        ) {
            throw ProtocolException("Sharing not allowed");
        }

        if (
            name.empty() ||
            name.size() > 50 ||
            !isalpha(static_cast<unsigned char>(name[0]))
        ) {
            throw ValidationException("Invalid input name");
        }

        for (char ch : name) {
            if (
                !isalnum(static_cast<unsigned char>(ch)) &&
                ch != '_'
            ) {
                throw ValidationException("Invalid input name");
            }
        }

        const auto shares = sharing_.split(value);

        for (int i = 0; i < PARTY_COUNT; ++i) {
            parties_[i].store(name, shares[i]);
        }

        if (state_ == SessionState::CREATED) {
            transition(SessionState::SHARING);
        }

        log("INPUT_SHARED:" + name);
    }

    void secureAdd(
        const string& aName,
        const string& bName,
        const string& output
    ) {
        if (state_ != SessionState::SHARING) {
            throw ProtocolException("Invalid addition state");
        }

        const auto a = getShares(aName);
        const auto b = getShares(bName);

        for (int i = 0; i < PARTY_COUNT; ++i) {
            parties_[i].store(
                output,
                Share{
                    i + 1,
                    a[i].x,
                    FiniteField::add(a[i].y, b[i].y)
                }
            );
        }

        log("SECURE_ADDITION:" + output);
    }

    void secureMultiply(
        const string& aName,
        const string& bName,
        const string& output,
        BeaverTriple& triple
    ) {
        if (state_ != SessionState::SHARING) {
            throw ProtocolException("Invalid multiplication state");
        }

        if (triple.consumed) {
            throw ProtocolException("Beaver triple already consumed");
        }

        const auto x = getShares(aName);
        const auto y = getShares(bName);

        transition(SessionState::COMPUTING);

        try {
            // Reserve preprocessing material before using it.
            triple.consumed = true;

            vector<Share> dShares;
            vector<Share> eShares;

            for (int i = 0; i < PARTY_COUNT; ++i) {
                dShares.push_back({
                    i + 1,
                    x[i].x,
                    FiniteField::subtract(
                        x[i].y,
                        triple.a[i].y
                    )
                });

                eShares.push_back({
                    i + 1,
                    y[i].x,
                    FiniteField::subtract(
                        y[i].y,
                        triple.b[i].y
                    )
                });
            }

            // Open masked differences, not original secrets.
            const int64_t d = sharing_.reconstruct(dShares);
            const int64_t e = sharing_.reconstruct(eShares);

            for (int i = 0; i < PARTY_COUNT; ++i) {
                int64_t z = FiniteField::add(
                    triple.c[i].y,
                    FiniteField::multiply(
                        d,
                        triple.b[i].y
                    )
                );

                z = FiniteField::add(
                    z,
                    FiniteField::multiply(
                        e,
                        triple.a[i].y
                    )
                );

                z = FiniteField::add(
                    z,
                    FiniteField::multiply(d, e)
                );

                parties_[i].store(
                    output,
                    Share{i + 1, i + 1, z}
                );
            }

            transition(SessionState::SHARING);
            log("BEAVER_MULTIPLICATION:" + output);

        } catch (...) {
            transition(SessionState::FAILED);
            throw;
        }
    }

    int64_t reveal(const string& name) {
        if (state_ != SessionState::SHARING &&
            state_ != SessionState::COMPLETED) {
            throw ProtocolException("Reveal not permitted");
        }

        const auto shares = getShares(name);

        vector<Share> selected{
            shares[0],
            shares[1]
        };

        const int64_t result = sharing_.reconstruct(selected);

        log("AUTHORIZED_REVEAL:" + name);

        return result;
    }

    BeaverTriple generateTriple() {
        if (state_ != SessionState::SHARING) {
            throw ProtocolException("Invalid preprocessing state");
        }

        return triples_.generate();
    }

    void complete() {
        if (state_ != SessionState::SHARING) {
            throw ProtocolException("Cannot complete session");
        }

        transition(SessionState::COMPLETED);
        log("SESSION_COMPLETED");
    }

    void report() const {
        cout << "\nSession: " << id_ << '\n';
        cout << "State: " << stateName(state_) << '\n';

        cout << "Audit events:\n";

        for (const auto& event : audit_) {
            cout << "  " << event << '\n';
        }
    }
};

int main() {
    try {
        MPCSession session("CORPORATE-MPC-001");

        session.shareInput("department_a", 1200);
        session.shareInput("department_b", 800);

        session.secureAdd(
            "department_a",
            "department_b",
            "combined"
        );

        auto triple = session.generateTriple();

        session.secureMultiply(
            "department_a",
            "department_b",
            "product",
            triple
        );

        const int64_t addition = session.reveal("combined");
        const int64_t multiplication = session.reveal("product");

        if (addition != 2000 || multiplication != 960000) {
            throw MPCException("Computation verification failed");
        }

        cout << "Secure addition: " << addition << '\n';
        cout << "Secure multiplication: " << multiplication << '\n';

        session.complete();
        session.report();

        cout << "\nAll MPC checks passed.\n";

    } catch (const exception& error) {
        cerr << "MPC error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
