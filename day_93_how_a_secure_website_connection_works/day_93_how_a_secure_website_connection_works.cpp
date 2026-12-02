#include <algorithm>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

/*
 * Secure Website Connection Governance Engine.
 *
 * Models:
 * - DNS and TCP connection prerequisites
 * - TLS version negotiation
 * - Cipher-suite selection
 * - Certificate trust and hostname validation
 * - Certificate expiration
 * - Key exchange prerequisites
 * - Authenticated encryption requirements
 * - Secure session establishment
 * - Failure reporting
 *
 * TLS cryptographic operations are intentionally represented as
 * state and policy checks. Real cryptography requires a TLS library.
 */

enum class TLSVersion {
    TLS12 = 12,
    TLS13 = 13
};

enum class ConnectionState {
    NEW,
    DNS_RESOLVED,
    TCP_CONNECTED,
    TLS_NEGOTIATING,
    CERTIFICATE_VERIFIED,
    SECURE,
    FAILED
};

enum class CipherMode {
    AES_128_GCM,
    AES_256_GCM,
    CHACHA20_POLY1305,
    AES_CBC
};

enum class FailureCode {
    NONE,
    DNS_FAILURE,
    TCP_FAILURE,
    TLS_VERSION_FAILURE,
    CIPHER_FAILURE,
    UNTRUSTED_CERTIFICATE,
    EXPIRED_CERTIFICATE,
    HOSTNAME_MISMATCH,
    KEY_USAGE_FAILURE,
    POLICY_VIOLATION
};

std::string toString(TLSVersion version) {
    return version == TLSVersion::TLS13 ? "TLS 1.3" : "TLS 1.2";
}

std::string toString(ConnectionState state) {
    static const std::map<ConnectionState, std::string> names = {
        {ConnectionState::NEW, "NEW"},
        {ConnectionState::DNS_RESOLVED, "DNS_RESOLVED"},
        {ConnectionState::TCP_CONNECTED, "TCP_CONNECTED"},
        {ConnectionState::TLS_NEGOTIATING, "TLS_NEGOTIATING"},
        {ConnectionState::CERTIFICATE_VERIFIED, "CERTIFICATE_VERIFIED"},
        {ConnectionState::SECURE, "SECURE"},
        {ConnectionState::FAILED, "FAILED"}
    };

    return names.at(state);
}

std::string toString(CipherMode cipher) {
    switch (cipher) {
        case CipherMode::AES_128_GCM:
            return "AES-128-GCM";
        case CipherMode::AES_256_GCM:
            return "AES-256-GCM";
        case CipherMode::CHACHA20_POLY1305:
            return "CHACHA20-POLY1305";
        case CipherMode::AES_CBC:
            return "AES-CBC";
    }

    return "UNKNOWN";
}

class SecurityException : public std::runtime_error {
public:
    explicit SecurityException(const std::string& message)
        : std::runtime_error(message) {}
};

struct Certificate {
    std::string subject;
    std::string issuer;
    std::string hostname;
    std::string serialNumber;

    bool trusted = false;
    bool validDate = false;
    bool digitalSignature = false;
    bool serverAuthentication = false;

    std::vector<std::string> subjectAlternativeNames;
};

struct SecurityPolicy {
    TLSVersion minimumVersion = TLSVersion::TLS12;

    std::set<CipherMode> allowedCiphers = {
        CipherMode::AES_128_GCM,
        CipherMode::AES_256_GCM,
        CipherMode::CHACHA20_POLY1305
    };

    bool requireTrustedCertificate = true;
    bool requireHostnameMatch = true;
    bool requireDigitalSignature = true;
    bool requireServerAuthentication = true;
};

struct ConnectionRequest {
    std::string hostname;
    std::vector<TLSVersion> supportedVersions;
    std::vector<CipherMode> supportedCiphers;

    bool dnsAvailable = true;
    bool tcpAvailable = true;
    bool supportsEphemeralKeyExchange = true;
};

struct ConnectionReport {
    ConnectionState state = ConnectionState::NEW;
    FailureCode failure = FailureCode::NONE;

    std::optional<TLSVersion> negotiatedVersion;
    std::optional<CipherMode> negotiatedCipher;

    std::vector<std::string> events;

    bool successful() const {
        return state == ConnectionState::SECURE;
    }
};

class CertificateValidator {
private:
    static bool matchesHostname(
        const std::string& pattern,
        const std::string& hostname
    ) {
        if (pattern == hostname) {
            return true;
        }

        if (pattern.size() > 2 && pattern.substr(0, 2) == "*.") {
            const std::string suffix = pattern.substr(1);

            if (hostname.size() <= suffix.size()) {
                return false;
            }

            const std::size_t position = hostname.size() - suffix.size();

            if (hostname.compare(position, suffix.size(), suffix) != 0) {
                return false;
            }

            const std::string prefix = hostname.substr(0, position - 1);

            return !prefix.empty() &&
                   prefix.find('.') == std::string::npos;
        }

        return false;
    }

public:
    static void validate(
        const Certificate& certificate,
        const std::string& hostname,
        const SecurityPolicy& policy
    ) {
        if (policy.requireTrustedCertificate && !certificate.trusted) {
            throw SecurityException("Certificate chain is not trusted.");
        }

        if (!certificate.validDate) {
            throw SecurityException("Certificate is expired or not yet valid.");
        }

        if (policy.requireHostnameMatch) {
            bool matched = false;

            for (const auto& name : certificate.subjectAlternativeNames) {
                if (matchesHostname(name, hostname)) {
                    matched = true;
                    break;
                }
            }

            if (!matched) {
                throw SecurityException(
                    "Certificate SAN does not match requested hostname."
                );
            }
        }

        if (policy.requireDigitalSignature &&
            !certificate.digitalSignature) {
            throw SecurityException(
                "Certificate lacks digital-signature key usage."
            );
        }

        if (policy.requireServerAuthentication &&
            !certificate.serverAuthentication) {
            throw SecurityException(
                "Certificate is not valid for server authentication."
            );
        }
    }
};

class ConnectionEngine {
private:
    SecurityPolicy policy;

    static int versionNumber(TLSVersion version) {
        return static_cast<int>(version);
    }

    static void transition(
        ConnectionReport& report,
        ConnectionState next,
        const std::string& message
    ) {
        if (report.state == ConnectionState::FAILED ||
            report.state == ConnectionState::SECURE) {
            throw SecurityException("Connection is already terminal.");
        }

        report.state = next;
        report.events.push_back(
            toString(next) + ": " + message
        );

        std::cout << "[" << toString(next) << "] "
                  << message << '\n';
    }

    static void fail(
        ConnectionReport& report,
        FailureCode code,
        const std::string& message
    ) {
        report.state = ConnectionState::FAILED;
        report.failure = code;
        report.events.push_back("FAILED: " + message);

        std::cout << "[FAILED] " << message << '\n';
    }

public:
    explicit ConnectionEngine(SecurityPolicy securityPolicy)
        : policy(std::move(securityPolicy)) {}

    ConnectionReport establish(
        const ConnectionRequest& request,
        const Certificate& certificate
    ) const {
        ConnectionReport report;

        try {
            if (request.hostname.empty() ||
                request.hostname.size() > 253 ||
                request.hostname.find_first_of("/:@?#") != std::string::npos) {
                throw SecurityException("Invalid website hostname.");
            }

            if (!request.dnsAvailable) {
                throw SecurityException("DNS resolution failed.");
            }

            transition(
                report,
                ConnectionState::DNS_RESOLVED,
                "Website hostname resolved."
            );

            if (!request.tcpAvailable) {
                throw SecurityException("TCP connection failed.");
            }

            transition(
                report,
                ConnectionState::TCP_CONNECTED,
                "TCP three-way handshake completed."
            );

            transition(
                report,
                ConnectionState::TLS_NEGOTIATING,
                "ClientHello sent."
            );

            std::optional<TLSVersion> selectedVersion;

            for (const auto version : request.supportedVersions) {
                if (versionNumber(version) >=
                    versionNumber(policy.minimumVersion)) {
                    if (!selectedVersion ||
                        versionNumber(version) >
                        versionNumber(*selectedVersion)) {
                        selectedVersion = version;
                    }
                }
            }

            if (!selectedVersion) {
                throw SecurityException(
                    "No acceptable TLS version is supported."
                );
            }

            report.negotiatedVersion = selectedVersion;

            std::optional<CipherMode> selectedCipher;

            for (const auto cipher : request.supportedCiphers) {
                if (policy.allowedCiphers.count(cipher)) {
                    selectedCipher = cipher;
                    break;
                }
            }

            if (!selectedCipher) {
                throw SecurityException(
                    "No secure cipher suite could be negotiated."
                );
            }

            report.negotiatedCipher = selectedCipher;

            if (!request.supportsEphemeralKeyExchange) {
                throw SecurityException(
                    "Secure ephemeral key exchange is unavailable."
                );
            }

            report.events.push_back(
                "ServerHello: " + toString(*selectedVersion)
            );

            report.events.push_back(
                "Selected cipher: " + toString(*selectedCipher)
            );

            CertificateValidator::validate(
                certificate,
                request.hostname,
                policy
            );

            transition(
                report,
                ConnectionState::CERTIFICATE_VERIFIED,
                "Certificate trust, validity, usage and hostname verified."
            );

            transition(
                report,
                ConnectionState::SECURE,
                "Handshake complete. Traffic keys established."
            );

        } catch (const SecurityException& exception) {
            FailureCode code = FailureCode::POLICY_VIOLATION;

            const std::string message = exception.what();

            if (message.find("DNS") != std::string::npos) {
                code = FailureCode::DNS_FAILURE;
            } else if (message.find("TCP") != std::string::npos) {
                code = FailureCode::TCP_FAILURE;
            } else if (message.find("TLS version") != std::string::npos) {
                code = FailureCode::TLS_VERSION_FAILURE;
            } else if (message.find("cipher") != std::string::npos) {
                code = FailureCode::CIPHER_FAILURE;
            } else if (message.find("not trusted") != std::string::npos) {
                code = FailureCode::UNTRUSTED_CERTIFICATE;
            } else if (message.find("expired") != std::string::npos) {
                code = FailureCode::EXPIRED_CERTIFICATE;
            } else if (message.find("hostname") != std::string::npos ||
                       message.find("SAN") != std::string::npos) {
                code = FailureCode::HOSTNAME_MISMATCH;
            } else if (message.find("key usage") != std::string::npos ||
                       message.find("authentication") != std::string::npos) {
                code = FailureCode::KEY_USAGE_FAILURE;
            }

            fail(report, code, message);
        }

        return report;
    }
};

Certificate validCertificate() {
    Certificate certificate;

    certificate.subject = "CN=www.example.com";
    certificate.issuer = "Example Root CA";
    certificate.hostname = "www.example.com";
    certificate.serialNumber = "A102938475";
    certificate.trusted = true;
    certificate.validDate = true;
    certificate.digitalSignature = true;
    certificate.serverAuthentication = true;

    certificate.subjectAlternativeNames = {
        "www.example.com",
        "*.example.org"
    };

    return certificate;
}

ConnectionRequest standardRequest() {
    ConnectionRequest request;

    request.hostname = "www.example.com";
    request.supportedVersions = {
        TLSVersion::TLS12,
        TLSVersion::TLS13
    };

    request.supportedCiphers = {
        CipherMode::AES_256_GCM,
        CipherMode::CHACHA20_POLY1305
    };

    return request;
}

void runScenario(
    const std::string& name,
    const ConnectionEngine& engine,
    ConnectionRequest request,
    Certificate certificate
) {
    std::cout << "\n=== " << name << " ===\n";

    const ConnectionReport report = engine.establish(
        request,
        certificate
    );

    std::cout << "Final state: "
              << toString(report.state) << '\n';

    if (report.negotiatedVersion) {
        std::cout << "TLS version: "
                  << toString(*report.negotiatedVersion) << '\n';
    }

    if (report.negotiatedCipher) {
        std::cout << "Cipher: "
                  << toString(*report.negotiatedCipher) << '\n';
    }

    std::cout << "Result: "
              << (report.successful() ? "SECURE" : "REJECTED")
              << '\n';
}

int main() {
    try {
        SecurityPolicy policy;
        ConnectionEngine engine(policy);

        const Certificate valid = validCertificate();

        runScenario(
            "Valid HTTPS connection",
            engine,
            standardRequest(),
            valid
        );

        Certificate untrusted = valid;
        untrusted.trusted = false;

        runScenario(
            "Untrusted certificate",
            engine,
            standardRequest(),
            untrusted
        );

        Certificate expired = valid;
        expired.validDate = false;

        runScenario(
            "Expired certificate",
            engine,
            standardRequest(),
            expired
        );

        ConnectionRequest oldClient = standardRequest();
        oldClient.supportedVersions = {TLSVersion::TLS12};

        SecurityPolicy modernPolicy;
        modernPolicy.minimumVersion = TLSVersion::TLS13;

        ConnectionEngine strictEngine(modernPolicy);

        runScenario(
            "TLS version policy violation",
            strictEngine,
            oldClient,
            valid
        );

        ConnectionRequest cipherFailure = standardRequest();
        cipherFailure.supportedCiphers = {CipherMode::AES_CBC};

        runScenario(
            "Weak cipher rejected",
            engine,
            cipherFailure,
            valid
        );

        ConnectionRequest dnsFailure = standardRequest();
        dnsFailure.dnsAvailable = false;

        runScenario(
            "DNS failure",
            engine,
            dnsFailure,
            valid
        );

        std::cout << "\nAll scenarios completed.\n";

    } catch (const std::exception& exception) {
        std::cerr << "Fatal error: "
                  << exception.what() << '\n';
        return 1;
    }

    return 0;
}
