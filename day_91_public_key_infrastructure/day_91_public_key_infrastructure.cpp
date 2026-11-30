#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

/*
 * Public Key Infrastructure (PKI)
 *
 * C++17 certificate lifecycle and trust-governance engine.
 *
 * This program models certificate metadata, issuer relationships,
 * certificate signatures, trust anchors, revocation, and validation.
 *
 * The demonstration signature is an explicitly non-cryptographic
 * deterministic integrity model. It is NOT RSA or a production
 * digital signature. Real certificate verification requires X.509
 * and an audited cryptographic implementation.
 */

using Clock = std::chrono::system_clock;
using Timestamp = Clock::time_point;

enum class CertificateType {
    RootCA,
    IntermediateCA,
    Server,
    Client,
    CodeSigning
};

enum class CertificateStatus {
    Valid,
    Revoked,
    Expired,
    NotYetValid
};

enum class RevocationReason {
    KeyCompromise,
    CACompromise,
    Superseded,
    CessationOfOperation,
    PrivilegeWithdrawn
};

std::string toString(CertificateType type) {
    switch (type) {
        case CertificateType::RootCA: return "ROOT_CA";
        case CertificateType::IntermediateCA: return "INTERMEDIATE_CA";
        case CertificateType::Server: return "SERVER";
        case CertificateType::Client: return "CLIENT";
        case CertificateType::CodeSigning: return "CODE_SIGNING";
    }
    throw std::runtime_error("Unknown certificate type");
}

std::string toString(RevocationReason reason) {
    switch (reason) {
        case RevocationReason::KeyCompromise: return "KEY_COMPROMISE";
        case RevocationReason::CACompromise: return "CA_COMPROMISE";
        case RevocationReason::Superseded: return "SUPERSEDED";
        case RevocationReason::CessationOfOperation:
            return "CESSATION_OF_OPERATION";
        case RevocationReason::PrivilegeWithdrawn:
            return "PRIVILEGE_WITHDRAWN";
    }
    throw std::runtime_error("Unknown revocation reason");
}

std::string generateSerial() {
    static std::mt19937_64 engine(
        std::random_device{}()
    );

    std::ostringstream output;
    output << std::hex
           << engine()
           << engine();

    return output.str();
}

std::string demonstrationDigest(const std::string& input) {
    /*
     * FNV-1a is used only to demonstrate deterministic comparison.
     * It is not a cryptographic hash.
     */
    std::uint64_t hash = 14695981039346656037ULL;

    for (unsigned char byte : input) {
        hash ^= byte;
        hash *= 1099511628211ULL;
    }

    std::ostringstream output;
    output << std::hex << std::setw(16)
           << std::setfill('0') << hash;

    return output.str();
}

class PKIException : public std::runtime_error {
public:
    explicit PKIException(const std::string& message)
        : std::runtime_error(message) {}
};

struct Certificate {
    std::string serial;
    std::string subject;
    std::string issuer;
    CertificateType type;
    std::string publicKeyIdentifier;
    Timestamp notBefore;
    Timestamp notAfter;
    std::string signature;
    bool isCA = false;
    std::optional<int> pathLength;

    std::string unsignedData() const {
        std::ostringstream data;

        data << serial << '|'
             << subject << '|'
             << issuer << '|'
             << toString(type) << '|'
             << publicKeyIdentifier << '|'
             << std::chrono::duration_cast<
                    std::chrono::seconds>(
                    notBefore.time_since_epoch()
                ).count()
             << '|'
             << std::chrono::duration_cast<
                    std::chrono::seconds>(
                    notAfter.time_since_epoch()
                ).count()
             << '|'
             << isCA << '|';

        if (pathLength.has_value()) {
            data << *pathLength;
        } else {
            data << "NONE";
        }

        return data.str();
    }

    std::string fingerprint() const {
        return demonstrationDigest(
            unsignedData() + signature
        );
    }
};

class CertificateAuthority {
private:
    std::string name_;
    std::string signingIdentifier_;
    std::shared_ptr<CertificateAuthority> parent_;

    std::map<std::string, Certificate> issued_;
    std::map<std::string, RevocationReason> revoked_;

    Certificate certificate_;

    std::string sign(const std::string& data) const {
        return demonstrationDigest(
            signingIdentifier_ + "|" + data
        );
    }

public:
    CertificateAuthority(
        std::string name,
        CertificateType type,
        std::shared_ptr<CertificateAuthority> parent = nullptr,
        int validityDays = 3650,
        std::optional<int> pathLength = std::nullopt
    ) : name_(std::move(name)),
        parent_(std::move(parent)) {

        if (name_.empty()) {
            throw PKIException("CA name cannot be empty");
        }

        if (validityDays <= 0) {
            throw PKIException("Invalid CA validity");
        }

        if (type != CertificateType::RootCA &&
            type != CertificateType::IntermediateCA) {
            throw PKIException("Invalid CA type");
        }

        if (type == CertificateType::RootCA && parent_) {
            throw PKIException("Root CA cannot have a parent");
        }

        if (type == CertificateType::IntermediateCA && !parent_) {
            throw PKIException("Intermediate CA requires a parent");
        }

        if (pathLength.has_value() && *pathLength < 0) {
            throw PKIException("Invalid path-length constraint");
        }

        signingIdentifier_ = generateSerial();

        const Timestamp now = Clock::now();

        certificate_ = {
            generateSerial(),
            name_,
            parent_ ? parent_->name_ : name_,
            type,
            signingIdentifier_,
            now,
            now + std::chrono::hours(24 * validityDays),
            "",
            true,
            pathLength
        };

        const auto signer = parent_ ? parent_.get() : this;

        certificate_.signature = signer->sign(
            certificate_.unsignedData()
        );

        if (parent_) {
            parent_->issued_[certificate_.serial] = certificate_;
        }
    }

    const std::string& name() const {
        return name_;
    }

    const Certificate& certificate() const {
        return certificate_;
    }

    bool isRoot() const {
        return !parent_;
    }

    Certificate issue(
        const std::string& subject,
        CertificateType type,
        int validityDays
    ) {
        if (subject.empty()) {
            throw PKIException("Certificate subject is required");
        }

        if (validityDays <= 0) {
            throw PKIException("Validity must be positive");
        }

        if (type == CertificateType::RootCA ||
            type == CertificateType::IntermediateCA) {
            throw PKIException(
                "Use a separate CA construction workflow"
            );
        }

        const Timestamp now = Clock::now();

        Certificate result {
            generateSerial(),
            subject,
            name_,
            type,
            generateSerial(),
            now,
            now + std::chrono::hours(24 * validityDays),
            "",
            false,
            std::nullopt
        };

        result.signature = sign(result.unsignedData());

        issued_.emplace(result.serial, result);

        return result;
    }

    bool verifySignature(const Certificate& certificate) const {
        return certificate.signature ==
            sign(certificate.unsignedData());
    }

    void revoke(
        const std::string& serial,
        RevocationReason reason
    ) {
        if (issued_.find(serial) == issued_.end()) {
            throw PKIException(
                "Certificate was not issued by this CA"
            );
        }

        if (revoked_.find(serial) != revoked_.end()) {
            throw PKIException("Certificate already revoked");
        }

        revoked_.emplace(serial, reason);
    }

    bool isRevoked(const std::string& serial) const {
        return revoked_.find(serial) != revoked_.end();
    }

    std::optional<RevocationReason> revocationReason(
        const std::string& serial
    ) const {
        auto it = revoked_.find(serial);

        if (it == revoked_.end()) {
            return std::nullopt;
        }

        return it->second;
    }

    std::size_t issuedCount() const {
        return issued_.size();
    }

    bool hasIssued(const std::string& serial) const {
        return issued_.find(serial) != issued_.end();
    }
};

class TrustStore {
private:
    std::map<std::string, const CertificateAuthority*> roots_;

public:
    void addRoot(const CertificateAuthority& authority) {
        if (!authority.isRoot()) {
            throw PKIException(
                "Only self-signed root CAs can be trust anchors"
            );
        }

        roots_[authority.name()] = &authority;
    }

    bool trusts(const CertificateAuthority& authority) const {
        auto it = roots_.find(authority.name());

        return it != roots_.end() &&
               it->second == &authority;
    }
};

struct ValidationResult {
    bool valid;
    CertificateStatus status;
    std::string message;
};

class CertificateValidator {
private:
    const TrustStore& trustStore_;

public:
    explicit CertificateValidator(const TrustStore& store)
        : trustStore_(store) {}

    ValidationResult validate(
        const Certificate& certificate,
        const CertificateAuthority& issuer,
        Timestamp now = Clock::now()
    ) const {

        if (certificate.subject.empty()) {
            return {
                false,
                CertificateStatus::NotYetValid,
                "Missing subject"
            };
        }

        if (certificate.issuer != issuer.name()) {
            return {
                false,
                CertificateStatus::NotYetValid,
                "Issuer mismatch"
            };
        }

        if (now < certificate.notBefore) {
            return {
                false,
                CertificateStatus::NotYetValid,
                "Certificate not yet valid"
            };
        }

        if (now > certificate.notAfter) {
            return {
                false,
                CertificateStatus::Expired,
                "Certificate expired"
            };
        }

        if (issuer.isRevoked(certificate.serial)) {
            return {
                false,
                CertificateStatus::Revoked,
                "Certificate revoked"
            };
        }

        if (!issuer.verifySignature(certificate)) {
            return {
                false,
                CertificateStatus::NotYetValid,
                "Invalid issuer signature"
            };
        }

        if (!trustStore_.trusts(issuer)) {
            return {
                false,
                CertificateStatus::NotYetValid,
                "Issuer is not trusted"
            };
        }

        if (certificate.isCA &&
            certificate.pathLength.has_value() &&
            *certificate.pathLength < 0) {
            return {
                false,
                CertificateStatus::NotYetValid,
                "Invalid path length"
            };
        }

        return {
            true,
            CertificateStatus::Valid,
            "Certificate validation successful"
        };
    }
};

class CertificateInventory {
private:
    std::map<std::string, Certificate> certificates_;

public:
    void registerCertificate(const Certificate& certificate) {
        auto result = certificates_.emplace(
            certificate.serial,
            certificate
        );

        if (!result.second) {
            throw PKIException("Duplicate certificate serial");
        }
    }

    const Certificate& get(const std::string& serial) const {
        auto it = certificates_.find(serial);

        if (it == certificates_.end()) {
            throw PKIException("Certificate not found");
        }

        return it->second;
    }

    void report() const {
        std::map<std::string, int> counts;

        for (const auto& [serial, certificate] : certificates_) {
            (void)serial;
            ++counts[toString(certificate.type)];
        }

        std::cout << "Total certificates: "
                  << certificates_.size() << '\n';

        for (const auto& [type, count] : counts) {
            std::cout << type << ": " << count << '\n';
        }
    }
};

class DigitalSignatureDemo {
public:
    static std::string sign(
        const std::string& message,
        const std::string& privateIdentifier
    ) {
        return demonstrationDigest(
            privateIdentifier + "|" + message
        );
    }

    static bool verify(
        const std::string& message,
        const std::string& signature,
        const std::string& publicIdentifier
    ) {
        /*
         * The identifiers are deliberately shared in this simulation.
         * This is not public-key cryptography.
         */
        return signature == demonstrationDigest(
            publicIdentifier + "|" + message
        );
    }
};

int main() {
    try {
        std::cout << "PUBLIC KEY INFRASTRUCTURE\n";
        std::cout << "========================================\n";

        auto root = std::make_shared<CertificateAuthority>(
            "Enterprise Root CA",
            CertificateType::RootCA,
            nullptr,
            3650,
            1
        );

        TrustStore trustStore;
        trustStore.addRoot(*root);

        CertificateValidator validator(trustStore);
        CertificateInventory inventory;

        std::cout << "\n1. Certificate issuance\n";

        Certificate server = root->issue(
            "payments.example.org",
            CertificateType::Server,
            365
        );

        Certificate client = root->issue(
            "payment-service-client",
            CertificateType::Client,
            180
        );

        inventory.registerCertificate(server);
        inventory.registerCertificate(client);

        std::cout << "Server serial: " << server.serial << '\n';
        std::cout << "Server issuer: " << server.issuer << '\n';
        std::cout << "Fingerprint: " << server.fingerprint() << '\n';

        std::cout << "\n2. Certificate validation\n";

        auto result = validator.validate(server, *root);

        std::cout << "Valid: "
                  << std::boolalpha << result.valid << '\n';
        std::cout << "Message: " << result.message << '\n';

        std::cout << "\n3. Digital signature demonstration\n";

        const std::string message = "Authenticated transaction";
        const std::string keyIdentifier = "demonstration-key";

        const std::string signature = DigitalSignatureDemo::sign(
            message,
            keyIdentifier
        );

        std::cout << "Signature verified: "
                  << DigitalSignatureDemo::verify(
                      message,
                      signature,
                      keyIdentifier
                  ) << '\n';

        std::cout << "Tampered message rejected: "
                  << !DigitalSignatureDemo::verify(
                      "Modified transaction",
                      signature,
                      keyIdentifier
                  ) << '\n';

        std::cout << "\n4. Certificate revocation\n";

        root->revoke(
            server.serial,
            RevocationReason::KeyCompromise
        );

        result = validator.validate(server, *root);

        std::cout << "Valid after revocation: "
                  << result.valid << '\n';
        std::cout << "Failure: " << result.message << '\n';

        std::cout << "\n5. Revocation reason\n";

        auto reason = root->revocationReason(server.serial);

        if (reason) {
            std::cout << toString(*reason) << '\n';
        }

        std::cout << "\n6. Certificate inventory\n";
        inventory.report();

        std::cout << "\n7. Expiration test\n";

        result = validator.validate(
            client,
            *root,
            client.notAfter + std::chrono::seconds(1)
        );

        std::cout << "Expired certificate accepted: "
                  << result.valid << '\n';
        std::cout << "Failure: " << result.message << '\n';

        std::cout << "\n8. Duplicate serial protection\n";

        try {
            inventory.registerCertificate(server);
        } catch (const PKIException& error) {
            std::cout << "Expected rejection: "
                      << error.what() << '\n';
        }

        std::cout << "\n9. Issuance statistics\n";
        std::cout << "CA-issued certificates: "
                  << root->issuedCount() << '\n';

    } catch (const std::exception& error) {
        std::cerr << "PKI failure: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
