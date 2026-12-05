#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <iostream>
#include <numeric>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

/*
 * Shamir Secret Sharing
 *
 * C++17 threshold cryptographic demonstration.
 *
 * Architecture:
 *   Field arithmetic
 *       |
 *   Polynomial evaluation
 *       |
 *   Share distribution
 *       |
 *   Share validation
 *       |
 *   Lagrange reconstruction
 *       |
 *   Verification
 *
 * Prime field: 2^31 - 1
 *
 * Compile:
 *   g++ -std=c++17 -O2 -Wall -Wextra -pedantic shamir.cpp -o shamir
 *
 * Important:
 * std::random_device is not guaranteed by C++17 to provide a
 * cryptographically secure random source on every implementation.
 * This program is an educational implementation, not a production
 * cryptographic deployment.
 */

namespace secret_sharing {

constexpr std::int64_t PRIME = 2147483647LL;

class SecretSharingException : public std::runtime_error {
public:
    explicit SecretSharingException(const std::string& message)
        : std::runtime_error(message) {}
};

class InvalidConfiguration : public SecretSharingException {
public:
    using SecretSharingException::SecretSharingException;
};

class InvalidShare : public SecretSharingException {
public:
    using SecretSharingException::SecretSharingException;
};

class InsufficientShares : public SecretSharingException {
public:
    using SecretSharingException::SecretSharingException;
};

class DuplicateShare : public SecretSharingException {
public:
    using SecretSharingException::SecretSharingException;
};

enum class SessionState {
    CREATED,
    DISTRIBUTED,
    RECONSTRUCTED,
    FAILED
};

struct Share {
    std::int64_t x;
    std::int64_t y;
};

struct Configuration {
    int threshold;
    int participants;
};

struct SharingSession {
    std::string identifier;
    Configuration configuration;
    SessionState state = SessionState::CREATED;
    std::vector<Share> shares;
};

class FiniteField {
public:
    static std::int64_t normalize(std::int64_t value) {
        value %= PRIME;

        if (value < 0) {
            value += PRIME;
        }

        return value;
    }

    static std::int64_t add(
        std::int64_t a,
        std::int64_t b
    ) {
        return normalize(a + b);
    }

    static std::int64_t subtract(
        std::int64_t a,
        std::int64_t b
    ) {
        return normalize(a - b);
    }

    static std::int64_t multiply(
        std::int64_t a,
        std::int64_t b
    ) {
        // (PRIME - 1)^2 fits inside signed int64_t.
        return (a * b) % PRIME;
    }

    static std::int64_t power(
        std::int64_t base,
        std::int64_t exponent
    ) {
        if (exponent < 0) {
            throw InvalidShare("Negative exponent.");
        }

        std::int64_t result = 1;
        base = normalize(base);

        while (exponent > 0) {
            if (exponent & 1LL) {
                result = multiply(result, base);
            }

            base = multiply(base, base);
            exponent >>= 1LL;
        }

        return result;
    }

    static std::int64_t inverse(std::int64_t value) {
        value = normalize(value);

        if (value == 0) {
            throw InvalidShare("Cannot invert zero.");
        }

        return power(value, PRIME - 2);
    }
};

class RandomSource {
private:
    std::random_device device;

public:
    std::int64_t nextFieldElement() {
        // Rejection sampling avoids modulo bias.
        constexpr std::uint64_t RANGE =
            static_cast<std::uint64_t>(PRIME);

        constexpr std::uint64_t SPACE =
            std::uint64_t{1} << 32;

        constexpr std::uint64_t LIMIT =
            SPACE - (SPACE % RANGE);

        while (true) {
            const std::uint64_t value =
                (static_cast<std::uint64_t>(device()) << 16)
                ^ static_cast<std::uint64_t>(device());

            if (value < LIMIT) {
                return static_cast<std::int64_t>(
                    value % RANGE
                );
            }
        }
    }
};

class Polynomial {
private:
    std::vector<std::int64_t> coefficients;

public:
    explicit Polynomial(
        std::vector<std::int64_t> values
    ) : coefficients(std::move(values)) {
        if (coefficients.size() < 2) {
            throw InvalidConfiguration(
                "Polynomial must have degree at least one."
            );
        }
    }

    std::int64_t evaluate(std::int64_t x) const {
        // Horner evaluation minimizes field multiplications.
        std::int64_t result = 0;

        for (
            auto iterator = coefficients.rbegin();
            iterator != coefficients.rend();
            ++iterator
        ) {
            result = FiniteField::add(
                FiniteField::multiply(result, x),
                *iterator
            );
        }

        return result;
    }
};

class ShamirEngine {
private:
    RandomSource randomSource;

    static void validateConfiguration(
        std::int64_t secret,
        const Configuration& configuration
    ) {
        if (secret < 0 || secret >= PRIME) {
            throw InvalidConfiguration(
                "Secret is outside the finite field."
            );
        }

        if (
            configuration.threshold < 2 ||
            configuration.threshold > configuration.participants ||
            configuration.participants >= PRIME
        ) {
            throw InvalidConfiguration(
                "Invalid threshold or participant count."
            );
        }
    }

    static void validateShare(const Share& share) {
        if (
            share.x <= 0 ||
            share.x >= PRIME ||
            share.y < 0 ||
            share.y >= PRIME
        ) {
            throw InvalidShare("Invalid share coordinates.");
        }
    }

public:
    SharingSession createSession(
        const std::string& identifier,
        std::int64_t secret,
        Configuration configuration
    ) {
        validateConfiguration(secret, configuration);

        if (identifier.empty() || identifier.size() > 100) {
            throw InvalidConfiguration(
                "Invalid session identifier."
            );
        }

        std::vector<std::int64_t> coefficients;
        coefficients.reserve(configuration.threshold);

        coefficients.push_back(secret);

        for (
            int i = 1;
            i < configuration.threshold;
            ++i
        ) {
            coefficients.push_back(
                randomSource.nextFieldElement()
            );
        }

        Polynomial polynomial(std::move(coefficients));

        SharingSession session{
            identifier,
            configuration,
            SessionState::CREATED,
            {}
        };

        session.shares.reserve(configuration.participants);

        for (
            int i = 1;
            i <= configuration.participants;
            ++i
        ) {
            session.shares.push_back({
                i,
                polynomial.evaluate(i)
            });
        }

        session.state = SessionState::DISTRIBUTED;

        return session;
    }

    std::int64_t reconstruct(
        const std::vector<Share>& shares,
        int threshold
    ) const {
        if (threshold < 2) {
            throw InvalidConfiguration(
                "Threshold must be at least two."
            );
        }

        if (shares.size() < static_cast<std::size_t>(threshold)) {
            throw InsufficientShares(
                "Not enough shares for reconstruction."
            );
        }

        if (shares.size() >= static_cast<std::size_t>(PRIME)) {
            throw InvalidShare("Too many shares.");
        }

        std::set<std::int64_t> coordinates;

        for (const auto& share : shares) {
            validateShare(share);

            if (!coordinates.insert(share.x).second) {
                throw DuplicateShare(
                    "Duplicate x coordinates detected."
                );
            }
        }

        std::int64_t secret = 0;

        for (const auto& current : shares) {
            std::int64_t numerator = 1;
            std::int64_t denominator = 1;

            for (const auto& other : shares) {
                if (current.x == other.x) {
                    continue;
                }

                numerator = FiniteField::multiply(
                    numerator,
                    FiniteField::normalize(-other.x)
                );

                denominator = FiniteField::multiply(
                    denominator,
                    FiniteField::subtract(
                        current.x,
                        other.x
                    )
                );
            }

            const std::int64_t inverse =
                FiniteField::inverse(denominator);

            const std::int64_t basis =
                FiniteField::multiply(
                    numerator,
                    inverse
                );

            secret = FiniteField::add(
                secret,
                FiniteField::multiply(current.y, basis)
            );
        }

        return secret;
    }
};

void runTests(ShamirEngine& engine) {
    const std::int64_t secret = 987654321;

    auto session = engine.createSession(
        "TEST-001",
        secret,
        {3, 5}
    );

    // Every three-share combination must recover the secret.
    const auto& shares = session.shares;

    for (std::size_t i = 0; i < shares.size(); ++i) {
        for (std::size_t j = i + 1; j < shares.size(); ++j) {
            for (std::size_t k = j + 1; k < shares.size(); ++k) {
                const std::vector<Share> combination = {
                    shares[i],
                    shares[j],
                    shares[k]
                };

                if (engine.reconstruct(combination, 3) != secret) {
                    throw std::runtime_error(
                        "Reconstruction assertion failed."
                    );
                }
            }
        }
    }

    try {
        engine.reconstruct(
            {shares[0], shares[1]},
            3
        );

        throw std::runtime_error(
            "Insufficient-share validation failed."
        );
    }
    catch (const InsufficientShares&) {
        // Expected failure.
    }

    try {
        engine.reconstruct(
            {shares[0], shares[0], shares[1]},
            3
        );

        throw std::runtime_error(
            "Duplicate-share validation failed."
        );
    }
    catch (const DuplicateShare&) {
        // Expected failure.
    }

    std::cout << "All C++17 tests passed.\n";
}

} // namespace secret_sharing

int main() {
    using namespace secret_sharing;

    try {
        ShamirEngine engine;

        const std::int64_t secret = 123456789;

        SharingSession session = engine.createSession(
            "REPOSITORY-MASTER-KEY",
            secret,
            {3, 5}
        );

        std::cout << "SHAMIR SECRET SHARING ENGINE\n";
        std::cout << "============================\n";

        std::cout << "Session: "
                  << session.identifier << '\n';

        std::cout << "Threshold: "
                  << session.configuration.threshold << '\n';

        std::cout << "Participants: "
                  << session.configuration.participants << '\n';

        std::cout << "\nDistributed shares:\n";

        for (const auto& share : session.shares) {
            std::cout
                << "Participant " << share.x
                << " -> (" << share.x
                << ", " << share.y << ")\n";
        }

        std::vector<Share> recoveryShares = {
            session.shares[0],
            session.shares[2],
            session.shares[4]
        };

        const std::int64_t recovered =
            engine.reconstruct(recoveryShares, 3);

        std::cout << "\nRecovered secret: "
                  << recovered << '\n';

        std::cout << "Verification: "
                  << (recovered == secret ? "PASS" : "FAIL")
                  << '\n';

        runTests(engine);

        return recovered == secret ? 0 : 1;
    }
    catch (const std::exception& error) {
        std::cerr << "Failure: "
                  << error.what() << '\n';

        return 1;
    }
}
