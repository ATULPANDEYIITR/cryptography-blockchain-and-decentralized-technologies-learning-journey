#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

/*
 * Privacy-Preserving Protocols
 *
 * C++17 implementation of:
 * - Participant consent
 * - Contribution clipping
 * - Pairwise additive masking simulation
 * - Minimum cohort enforcement
 * - Differential privacy using Laplace noise
 * - Privacy-budget accounting
 * - Explicit protocol state transitions
 *
 * The masking mechanism is an educational simulation.
 * It is not a distributed cryptographic implementation.
 */

namespace privacy {

using Integer = std::int64_t;
constexpr Integer PRIME = 2305843009213693951LL;

enum class SessionState {
    Created,
    Collecting,
    Aggregated,
    Released,
    Aborted
};

std::string stateName(SessionState state) {
    switch (state) {
        case SessionState::Created: return "CREATED";
        case SessionState::Collecting: return "COLLECTING";
        case SessionState::Aggregated: return "AGGREGATED";
        case SessionState::Released: return "RELEASED";
        case SessionState::Aborted: return "ABORTED";
    }
    throw std::logic_error("Unknown state");
}

class ProtocolError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class ConsentError : public ProtocolError {
public:
    using ProtocolError::ProtocolError;
};

class BudgetError : public ProtocolError {
public:
    using ProtocolError::ProtocolError;
};

class CohortError : public ProtocolError {
public:
    using ProtocolError::ProtocolError;
};

struct PrivacyPolicy {
    std::size_t minimumParticipants = 3;
    double clippingBound = 10.0;
    double epsilon = 0.5;
    double delta = 0.0;
    double maximumBudget = 2.0;

    void validate() const {
        if (minimumParticipants < 2) {
            throw std::invalid_argument(
                "Cohort size must be at least two"
            );
        }

        if (!std::isfinite(clippingBound) ||
            !std::isfinite(epsilon) ||
            !std::isfinite(delta) ||
            !std::isfinite(maximumBudget) ||
            clippingBound <= 0 ||
            epsilon <= 0 ||
            delta < 0 || delta >= 1 ||
            maximumBudget < epsilon) {
            throw std::invalid_argument("Invalid privacy policy");
        }
    }
};

struct Participant {
    std::string pseudonym;
    bool consented = false;
    bool submitted = false;
    double contribution = 0.0;
};

struct ReleaseRecord {
    std::string releaseId;
    double noisySum;
    double epsilon;
    std::size_t cohortSize;
};

class PrivacyLedger {
private:
    double maximum_;
    double spent_ = 0.0;
    std::vector<ReleaseRecord> records_;

public:
    explicit PrivacyLedger(double maximum) : maximum_(maximum) {}

    void reserve(double epsilon) {
        if (epsilon <= 0 ||
            spent_ + epsilon > maximum_ + 1e-12) {
            throw BudgetError("Privacy budget exhausted");
        }
        spent_ += epsilon;
    }

    void rollback(double epsilon) {
        spent_ = std::max(0.0, spent_ - epsilon);
    }

    void record(const ReleaseRecord& record) {
        records_.push_back(record);
    }

    double remaining() const {
        return maximum_ - spent_;
    }

    const std::vector<ReleaseRecord>& records() const {
        return records_;
    }
};

class MaskedAggregator {
private:
    static Integer encode(double value) {
        if (!std::isfinite(value)) {
            throw ProtocolError("Non-finite contribution");
        }

        const double scaled = std::round(value * 1000.0);

        if (std::abs(scaled) >=
            static_cast<double>(PRIME) / 4.0) {
            throw ProtocolError("Contribution exceeds field range");
        }

        return static_cast<Integer>(scaled);
    }

    static Integer normalize(Integer value) {
        value %= PRIME;
        if (value < 0) value += PRIME;
        return value;
    }

public:
    static double aggregate(
        const std::vector<double>& contributions,
        std::mt19937_64& generator
    ) {
        if (contributions.size() < 2) {
            throw CohortError("Insufficient aggregation participants");
        }

        std::vector<Integer> masked;
        masked.reserve(contributions.size());

        for (double value : contributions) {
            masked.push_back(normalize(encode(value)));
        }

        /*
         * Each pair shares an additive mask.
         * Positive and negative masks cancel in the final sum.
         *
         * A real deployment must not expose all masks or individual
         * contributions to one aggregation coordinator.
         */
        std::uniform_int_distribution<Integer> distribution(
            0, PRIME - 1
        );

        for (std::size_t i = 0; i < masked.size(); ++i) {
            for (std::size_t j = i + 1; j < masked.size(); ++j) {
                const Integer mask = distribution(generator);

                masked[i] = normalize(masked[i] + mask);
                masked[j] = normalize(masked[j] - mask);
            }
        }

        Integer total = 0;

        for (Integer value : masked) {
            // Avoid signed overflow by using modular addition.
            total = total >= PRIME - value
                ? total - (PRIME - value)
                : total + value;
        }

        if (total > PRIME / 2) {
            total -= PRIME;
        }

        return static_cast<double>(total) / 1000.0;
    }
};

class LaplaceMechanism {
public:
    static double release(
        double value,
        double sensitivity,
        double epsilon,
        std::mt19937_64& generator
    ) {
        if (!std::isfinite(value) ||
            !std::isfinite(sensitivity) ||
            !std::isfinite(epsilon) ||
            sensitivity <= 0 || epsilon <= 0) {
            throw std::invalid_argument(
                "Invalid differential privacy parameters"
            );
        }

        std::uniform_real_distribution<double> uniform(
            -0.5, 0.5
        );

        double u = uniform(generator);

        // Avoid the logarithmic singularity at zero magnitude.
        if (u == 0.0) {
            u = std::numeric_limits<double>::epsilon();
        }

        const double noise =
            -(sensitivity / epsilon) *
            std::copysign(
                std::log1p(-2.0 * std::abs(u)),
                u
            );

        return value + noise;
    }
};

class PrivacyProtocol {
private:
    PrivacyPolicy policy_;
    PrivacyLedger ledger_;
    SessionState state_ = SessionState::Created;

    std::map<std::string, Participant> participants_;
    double aggregate_ = 0.0;
    std::vector<ReleaseRecord> releases_;

    void requireState(SessionState expected) const {
        if (state_ != expected) {
            throw ProtocolError(
                "Invalid operation for current session state"
            );
        }
    }

public:
    explicit PrivacyProtocol(PrivacyPolicy policy)
        : policy_(policy),
          ledger_(policy.maximumBudget) {
        policy_.validate();
    }

    SessionState state() const {
        return state_;
    }

    double remainingBudget() const {
        return ledger_.remaining();
    }

    void registerParticipant(
        const std::string& pseudonym,
        bool consented
    ) {
        if (state_ != SessionState::Created &&
            state_ != SessionState::Collecting) {
            throw ProtocolError("Registration is closed");
        }

        if (pseudonym.empty()) {
            throw std::invalid_argument("Empty pseudonym");
        }

        if (!consented) {
            throw ConsentError("Participant consent required");
        }

        if (participants_.count(pseudonym)) {
            throw ProtocolError("Duplicate participant");
        }

        participants_.emplace(
            pseudonym,
            Participant{pseudonym, true, false, 0.0}
        );

        state_ = SessionState::Collecting;
    }

    void submit(
        const std::string& pseudonym,
        double contribution
    ) {
        requireState(SessionState::Collecting);

        if (!std::isfinite(contribution)) {
            throw ProtocolError("Invalid numeric contribution");
        }

        auto iterator = participants_.find(pseudonym);

        if (iterator == participants_.end() ||
            !iterator->second.consented) {
            throw ConsentError("Participant is not authorized");
        }

        Participant& participant = iterator->second;

        if (participant.submitted) {
            throw ProtocolError("Duplicate contribution");
        }

        participant.contribution = std::clamp(
            contribution,
            -policy_.clippingBound,
            policy_.clippingBound
        );

        participant.submitted = true;
    }

    double aggregate(std::mt19937_64& generator) {
        requireState(SessionState::Collecting);

        std::vector<double> contributions;

        for (const auto& entry : participants_) {
            if (entry.second.submitted) {
                contributions.push_back(
                    entry.second.contribution
                );
            }
        }

        if (contributions.size() <
            policy_.minimumParticipants) {
            abort();
            throw CohortError("Minimum cohort not reached");
        }

        aggregate_ = MaskedAggregator::aggregate(
            contributions,
            generator
        );

        state_ = SessionState::Aggregated;
        return aggregate_;
    }

    ReleaseRecord release(std::mt19937_64& generator) {
        requireState(SessionState::Aggregated);

        const double epsilon = policy_.epsilon;
        ledger_.reserve(epsilon);

        try {
            // Add/remove sensitivity for a clipped sum in [-C, C].
            const double sensitivity =
                2.0 * policy_.clippingBound;

            const double noisySum = LaplaceMechanism::release(
                aggregate_,
                sensitivity,
                epsilon,
                generator
            );

            std::size_t count = 0;

            for (const auto& entry : participants_) {
                if (entry.second.submitted) ++count;
            }

            const ReleaseRecord record{
                "release-" + std::to_string(releases_.size() + 1),
                noisySum,
                epsilon,
                count
            };

            ledger_.record(record);
            releases_.push_back(record);
            state_ = SessionState::Released;

            return record;
        } catch (...) {
            ledger_.rollback(epsilon);
            abort();
            throw;
        }
    }

    void abort() {
        if (state_ == SessionState::Released) {
            throw ProtocolError("Cannot abort released session");
        }

        aggregate_ = 0.0;

        for (auto& entry : participants_) {
            entry.second.contribution = 0.0;
            entry.second.submitted = false;
        }

        state_ = SessionState::Aborted;
    }
};

void demonstrate() {
    PrivacyPolicy policy;
    policy.minimumParticipants = 3;
    policy.clippingBound = 10.0;
    policy.epsilon = 0.5;
    policy.maximumBudget = 1.5;

    PrivacyProtocol protocol(policy);

    std::mt19937_64 generator(
        std::random_device{}()
    );

    const std::vector<std::pair<std::string, double>> inputs{
        {"participant-A", 4.5},
        {"participant-B", 8.2},
        {"participant-C", 12.0},
        {"participant-D", -3.0}
    };

    for (const auto& item : inputs) {
        protocol.registerParticipant(item.first, true);
        protocol.submit(item.first, item.second);
    }

    std::cout << "PRIVACY-PRESERVING PROTOCOL\n";
    std::cout << "===========================\n";

    const double aggregate = protocol.aggregate(generator);

    std::cout << std::fixed << std::setprecision(3);
    std::cout << "Aggregate before noise: "
              << aggregate << '\n';

    const ReleaseRecord release = protocol.release(generator);

    std::cout << "Noisy sum: " << release.noisySum << '\n';
    std::cout << "Epsilon: " << release.epsilon << '\n';
    std::cout << "Cohort size: " << release.cohortSize << '\n';
    std::cout << "Remaining budget: "
              << protocol.remainingBudget() << '\n';

    std::cout << "State: "
              << stateName(protocol.state()) << '\n';

    try {
        protocol.registerParticipant("late-member", true);
    } catch (const ProtocolError& error) {
        std::cout << "Correctly rejected: "
                  << error.what() << '\n';
    }

    try {
        PrivacyProtocol invalid(policy);
        invalid.registerParticipant("single-member", true);
        invalid.submit("single-member", 2.0);
        invalid.aggregate(generator);
    } catch (const CohortError& error) {
        std::cout << "Cohort validation: "
                  << error.what() << '\n';
    }
}

} // namespace privacy

int main() {
    try {
        privacy::demonstrate();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Fatal protocol error: "
                  << error.what() << '\n';
        return 1;
    }
}
