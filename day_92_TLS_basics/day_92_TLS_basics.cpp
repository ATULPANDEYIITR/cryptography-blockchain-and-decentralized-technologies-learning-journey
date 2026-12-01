
#include <algorithm>
#include <chrono>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

enum class TLSVersion {
    TLS12 = 12,
    TLS13 = 13
};

enum class HandshakeState {
    INITIAL,
    CLIENT_HELLO,
    SERVER_HELLO,
    CERTIFICATE_VERIFIED,
    KEY_ESTABLISHED,
    SECURE,
    FAILED
};

enum class CheckStatus {
    PASS,
    FAIL,
    PENDING
};

enum class MergeDecision {
    ALLOWED,
    BLOCKED
};

string versionName(TLSVersion version) {
    return version == TLSVersion::TLS13 ? "TLS 1.3" : "TLS 1.2";
}

struct Certificate {
    string hostname;
    string issuer;
    bool trusted;
    bool revoked;
    bool hostnameMatches;
    bool timeValid;
};

struct TLSConfiguration {
    TLSVersion minimumVersion = TLSVersion::TLS12;
    TLSVersion maximumVersion = TLSVersion::TLS13;
    bool verifyCertificate = true;
    bool verifyHostname = true;

    void validate() const {
        if (static_cast<int>(minimumVersion) >
            static_cast<int>(maximumVersion)) {
            throw invalid_argument("Invalid protocol version range.");
        }

        if (!verifyCertificate || !verifyHostname) {
            throw invalid_argument(
                "Certificate and hostname verification are mandatory."
            );
        }
    }
};

class HandshakeEngine {
private:
    HandshakeState state = HandshakeState::INITIAL;
    vector<string> events;

    void transition(HandshakeState next, const string& message) {
        state = next;
        events.push_back(message);
    }

public:
    TLSVersion execute(
        const set<TLSVersion>& clientVersions,
        const set<TLSVersion>& serverVersions,
        const Certificate& certificate,
        const TLSConfiguration& config
    ) {
        try {
            config.validate();

            transition(
                HandshakeState::CLIENT_HELLO,
                "ClientHello: supported versions, cipher suites, "
                "SNI, ALPN and key shares."
            );

            vector<TLSVersion> common;

            set_intersection(
                clientVersions.begin(), clientVersions.end(),
                serverVersions.begin(), serverVersions.end(),
                back_inserter(common)
            );

            if (common.empty()) {
                throw runtime_error("No common TLS protocol.");
            }

            TLSVersion selected = *max_element(
                common.begin(), common.end(),
                [](TLSVersion a, TLSVersion b) {
                    return static_cast<int>(a) <
                           static_cast<int>(b);
                }
            );

            if (static_cast<int>(selected) <
                    static_cast<int>(config.minimumVersion) ||
                static_cast<int>(selected) >
                    static_cast<int>(config.maximumVersion)) {
                throw runtime_error("Protocol violates security policy.");
            }

            transition(
                HandshakeState::SERVER_HELLO,
                "ServerHello: negotiated " + versionName(selected)
            );

            if (!certificate.trusted) {
                throw runtime_error("Untrusted certificate authority.");
            }

            if (certificate.revoked) {
                throw runtime_error("Certificate has been revoked.");
            }

            if (!certificate.hostnameMatches) {
                throw runtime_error("Hostname verification failed.");
            }

            if (!certificate.timeValid) {
                throw runtime_error("Certificate validity check failed.");
            }

            transition(
                HandshakeState::CERTIFICATE_VERIFIED,
                "Certificate chain and server identity verified."
            );

            transition(
                HandshakeState::KEY_ESTABLISHED,
                "Authenticated key exchange completed."
            );

            transition(
                HandshakeState::SECURE,
                "Handshake Finished messages verified."
            );

            return selected;

        } catch (...) {
            state = HandshakeState::FAILED;
            throw;
        }
    }

    void printEvents() const {
        for (const auto& event : events) {
            cout << "  " << event << '\n';
        }
    }

    HandshakeState getState() const {
        return state;
    }
};

struct SecurityCheck {
    string name;
    CheckStatus status;
    string evidence;
};

struct Endpoint {
    string hostname;
    int port;
    TLSVersion version;
    Certificate certificate;
    vector<SecurityCheck> checks;
};

struct SecurityPolicy {
    TLSVersion minimumVersion = TLSVersion::TLS12;
    bool certificateVerificationRequired = true;
    bool hostnameVerificationRequired = true;
    bool revocationCheckRequired = true;
    bool requireAllChecks = true;
};

class GovernanceEngine {
private:
    SecurityPolicy policy;

public:
    explicit GovernanceEngine(SecurityPolicy p) : policy(p) {}

    MergeDecision evaluate(const Endpoint& endpoint) const {
        if (endpoint.hostname.empty()) {
            throw invalid_argument("Endpoint hostname is required.");
        }

        if (endpoint.port < 1 || endpoint.port > 65535) {
            throw invalid_argument("Invalid endpoint port.");
        }

        if (static_cast<int>(endpoint.version) <
            static_cast<int>(policy.minimumVersion)) {
            return MergeDecision::BLOCKED;
        }

        const auto& cert = endpoint.certificate;

        if (policy.certificateVerificationRequired && !cert.trusted) {
            return MergeDecision::BLOCKED;
        }

        if (policy.hostnameVerificationRequired &&
            !cert.hostnameMatches) {
            return MergeDecision::BLOCKED;
        }

        if (policy.revocationCheckRequired && cert.revoked) {
            return MergeDecision::BLOCKED;
        }

        if (!cert.timeValid) {
            return MergeDecision::BLOCKED;
        }

        for (const auto& check : endpoint.checks) {
            if (check.status == CheckStatus::FAIL) {
                return MergeDecision::BLOCKED;
            }

            if (policy.requireAllChecks &&
                check.status == CheckStatus::PENDING) {
                return MergeDecision::BLOCKED;
            }
        }

        return MergeDecision::ALLOWED;
    }
};

void demonstrate() {
    TLSConfiguration config;

    Certificate validCertificate{
        "api.example.com",
        "Example Root CA",
        true,
        false,
        true,
        true
    };

    cout << "TLS Handshake Demonstration\n";
    cout << "===========================\n";

    HandshakeEngine handshake;

    TLSVersion negotiated = handshake.execute(
        {TLSVersion::TLS12, TLSVersion::TLS13},
        {TLSVersion::TLS12, TLSVersion::TLS13},
        validCertificate,
        config
    );

    cout << "Negotiated protocol: "
         << versionName(negotiated) << '\n';

    handshake.printEvents();

    SecurityPolicy policy;

    GovernanceEngine governance(policy);

    Endpoint endpoint{
        "api.example.com",
        443,
        TLSVersion::TLS13,
        validCertificate,
        {
            {"Protocol compliance", CheckStatus::PASS, "TLS 1.3"},
            {"Certificate verification", CheckStatus::PASS, "Trusted"},
            {"Cipher policy", CheckStatus::PASS, "AEAD"}
        }
    };

    auto decision = governance.evaluate(endpoint);

    cout << "\nEndpoint governance: "
         << (decision == MergeDecision::ALLOWED ? "ALLOWED" : "BLOCKED")
         << '\n';

    // An outdated endpoint must fail policy evaluation.
    Endpoint outdated = endpoint;
    outdated.version = TLSVersion::TLS12;

    policy.minimumVersion = TLSVersion::TLS13;

    GovernanceEngine strictGovernance(policy);

    decision = strictGovernance.evaluate(outdated);

    cout << "Outdated endpoint: "
         << (decision == MergeDecision::ALLOWED ? "ALLOWED" : "BLOCKED")
         << '\n';

    // A pending security check prevents approval.
    Endpoint pending = endpoint;
    pending.checks.push_back({
        "Revocation verification",
        CheckStatus::PENDING,
        "Not completed"
    });

    decision = governance.evaluate(pending);

    cout << "Pending security check: "
         << (decision == MergeDecision::ALLOWED ? "ALLOWED" : "BLOCKED")
         << '\n';

    // Invalid certificates must terminate a handshake.
    Certificate untrusted = validCertificate;
    untrusted.trusted = false;

    HandshakeEngine rejectedHandshake;

    try {
        rejectedHandshake.execute(
            {TLSVersion::TLS13},
            {TLSVersion::TLS13},
            untrusted,
            config
        );

        throw logic_error("Untrusted certificate was accepted.");

    } catch (const runtime_error& error) {
        cout << "\nExpected handshake rejection: "
             << error.what() << '\n';
    }
}

int main() {
    try {
        demonstrate();
        cout << "\nAll TLS governance demonstrations completed.\n";
        return 0;

    } catch (const exception& error) {
        cerr << "TLS failure: " << error.what() << '\n';
        return 1;
    }
}
