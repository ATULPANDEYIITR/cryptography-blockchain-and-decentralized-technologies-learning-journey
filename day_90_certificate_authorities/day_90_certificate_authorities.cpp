#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

/*
 * Certificate Authorities in Cryptography and Blockchain
 *
 * C++17 repository-independent governance simulation.
 *
 * Implements:
 * - Certificate authority hierarchy
 * - Root, intermediate and end-entity certificates
 * - Certificate lifecycle
 * - Issuer relationships
 * - Approval and issuance policies
 * - Revocation
 * - Expiration
 * - Trust evaluation
 * - Hash-linked certificate registry
 * - Blockchain anchoring
 * - Audit verification
 *
 * Cryptographic limitation:
 * The ledger fingerprint helper below uses FNV-1a for
 * deterministic educational demonstrations. FNV-1a is NOT
 * cryptographically secure and must not be used for real
 * certificates, digital signatures or blockchain security.
 *
 * Production systems must use SHA-256 or stronger hashes,
 * authenticated digital signatures, secure key storage,
 * and standards-compliant X.509 validation.
 */

namespace ca_system {

// ============================================================
// ENUMERATIONS
// ============================================================

enum class CertificateType {
    Root,
    Intermediate,
    EndEntity
};

enum class CertificateStatus {
    Valid,
    Expired,
    Revoked,
    Unknown
};

enum class TrustStatus {
    Trusted,
    Untrusted,
    Revoked,
    Expired,
    InvalidIssuer,
    Unanchored
};

enum class RevocationReason {
    KeyCompromise,
    CACompromise,
    Superseded,
    CessationOfOperation,
    AffiliationChanged
};

std::string toString(CertificateType type) {
    switch (type) {
        case CertificateType::Root:
            return "ROOT";
        case CertificateType::Intermediate:
            return "INTERMEDIATE";
        case CertificateType::EndEntity:
            return "END_ENTITY";
    }

    return "UNKNOWN";
}

std::string toString(CertificateStatus status) {
    switch (status) {
        case CertificateStatus::Valid:
            return "VALID";
        case CertificateStatus::Expired:
            return "EXPIRED";
        case CertificateStatus::Revoked:
            return "REVOKED";
        case CertificateStatus::Unknown:
            return "UNKNOWN";
    }

    return "UNKNOWN";
}

std::string toString(TrustStatus status) {
    switch (status) {
        case TrustStatus::Trusted:
            return "TRUSTED";
        case TrustStatus::Untrusted:
            return "UNTRUSTED";
        case TrustStatus::Revoked:
            return "REVOKED";
        case TrustStatus::Expired:
            return "EXPIRED";
        case TrustStatus::InvalidIssuer:
            return "INVALID_ISSUER";
        case TrustStatus::Unanchored:
            return "UNANCHORED";
    }

    return "UNKNOWN";
}

// ============================================================
// UTILITIES
// ============================================================

using Timestamp = std::int64_t;

Timestamp currentTime() {
    return std::chrono::duration_cast<
        std::chrono::seconds
    >(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
}

std::string educationalHash(const std::string& input) {
    // FNV-1a: non-cryptographic hash used only for this model.
    std::uint64_t hash = 14695981039346656037ULL;

    for (unsigned char character : input) {
        hash ^= character;
        hash *= 1099511628211ULL;
    }

    std::ostringstream output;
    output << std::hex
           << std::setw(16)
           << std::setfill('0')
           << hash;

    return output.str();
}

void requireNonEmpty(
    const std::string& value,
    const std::string& field
) {
    if (value.empty()) {
        throw std::invalid_argument(
            field + " cannot be empty."
        );
    }
}

// ============================================================
// DOMAIN STRUCTURES
// ============================================================

struct Certificate {

    std::string serial;
    std::string subject;
    std::string issuer;

    std::string publicKey;
    std::string issuerFingerprint;
    std::string fingerprint;

    CertificateType type;

    Timestamp issuedAt;
    Timestamp expiresAt;

    std::string simulatedSignature;
};

struct RevocationRecord {

    std::string serial;
    RevocationReason reason;
    Timestamp revokedAt;
};

struct IssuancePolicy {

    int maximumEndEntityDays = 397;
    bool allowEndEntityIssuance = true;
    bool requireUniqueSubject = true;
};

struct VerificationReport {

    TrustStatus status;
    std::string explanation;
};

// ============================================================
// CERTIFICATE AUTHORITY
// ============================================================

class CertificateAuthority {

private:

    std::string name_;
    CertificateType type_;

    std::string simulatedPublicKey_;
    std::string simulatedPrivateKey_;

    std::string fingerprint_;

    CertificateAuthority* parent_;

    IssuancePolicy policy_;

    std::unordered_map<std::string, Certificate> issued_;

    std::unordered_map<std::string, RevocationRecord> revoked_;

    std::set<std::string> subjects_;

    std::string makeSignature(
        const std::string& payload
    ) const {

        // Educational stand-in only.
        // This is not an asymmetric digital signature.
        return educationalHash(
            simulatedPrivateKey_ + payload
        );
    }

    std::string makePayload(
        const Certificate& certificate
    ) const {

        return certificate.serial + "|" +
               certificate.subject + "|" +
               certificate.issuer + "|" +
               certificate.publicKey + "|" +
               certificate.issuerFingerprint + "|" +
               toString(certificate.type) + "|" +
               std::to_string(certificate.issuedAt) + "|" +
               std::to_string(certificate.expiresAt);
    }

public:

    CertificateAuthority(
        std::string name,
        CertificateType type,
        CertificateAuthority* parent = nullptr
    ) :
        name_(std::move(name)),
        type_(type),
        simulatedPublicKey_(
            educationalHash(name_ + ":PUBLIC")
        ),
        simulatedPrivateKey_(
            educationalHash(name_ + ":PRIVATE")
        ),
        parent_(parent)
    {
        requireNonEmpty(name_, "CA name");

        if (
            type_ == CertificateType::Root &&
            parent_ != nullptr
        ) {
            throw std::invalid_argument(
                "Root CA cannot have a parent."
            );
        }

        if (
            type_ != CertificateType::Root &&
            parent_ == nullptr
        ) {
            throw std::invalid_argument(
                "Intermediate CA requires a parent."
            );
        }

        if (
            parent_ &&
            parent_->type() == CertificateType::EndEntity
        ) {
            throw std::invalid_argument(
                "End-entity certificates cannot issue certificates."
            );
        }

        fingerprint_ = educationalHash(
            name_ + simulatedPublicKey_
        );
    }

    const std::string& name() const {
        return name_;
    }

    CertificateType type() const {
        return type_;
    }

    const std::string& fingerprint() const {
        return fingerprint_;
    }

    const IssuancePolicy& policy() const {
        return policy_;
    }

    void setPolicy(const IssuancePolicy& policy) {
        if (policy.maximumEndEntityDays < 1) {
            throw std::invalid_argument(
                "Maximum lifetime must be positive."
            );
        }

        policy_ = policy;
    }

    Certificate issue(
        const std::string& subject,
        const std::string& publicKey,
        int validityDays
    ) {

        requireNonEmpty(subject, "Subject");
        requireNonEmpty(publicKey, "Public key");

        if (type_ == CertificateType::EndEntity) {
            throw std::logic_error(
                "End-entity certificates cannot issue certificates."
            );
        }

        if (!policy_.allowEndEntityIssuance) {
            throw std::logic_error(
                "Certificate issuance is disabled."
            );
        }

        if (
            validityDays < 1 ||
            validityDays > policy_.maximumEndEntityDays
        ) {
            throw std::invalid_argument(
                "Certificate lifetime violates CA policy."
            );
        }

        if (
            policy_.requireUniqueSubject &&
            subjects_.count(subject)
        ) {
            throw std::logic_error(
                "A certificate for this subject already exists."
            );
        }

        const Timestamp issued = currentTime();

        Certificate certificate;

        certificate.serial = educationalHash(
            subject +
            std::to_string(issued) +
            std::to_string(issued_.size())
        );

        certificate.subject = subject;
        certificate.issuer = name_;
        certificate.publicKey = publicKey;
        certificate.issuerFingerprint = fingerprint_;

        certificate.type = CertificateType::EndEntity;

        certificate.issuedAt = issued;
        certificate.expiresAt =
            issued + static_cast<Timestamp>(validityDays) * 86400;

        certificate.fingerprint = educationalHash(
            certificate.serial + subject + publicKey
        );

        certificate.simulatedSignature = makeSignature(
            makePayload(certificate)
        );

        issued_.emplace(
            certificate.serial,
            certificate
        );

        subjects_.insert(subject);

        return certificate;
    }

    void revoke(
        const std::string& serial,
        RevocationReason reason
    ) {

        if (!issued_.count(serial)) {
            throw std::invalid_argument(
                "Certificate was not issued by this CA."
            );
        }

        if (revoked_.count(serial)) {
            throw std::logic_error(
                "Certificate already revoked."
            );
        }

        revoked_.emplace(
            serial,
            RevocationRecord{
                serial,
                reason,
                currentTime()
            }
        );
    }

    CertificateStatus status(
        const std::string& serial,
        Timestamp now = currentTime()
    ) const {

        auto iterator = issued_.find(serial);

        if (iterator == issued_.end()) {
            return CertificateStatus::Unknown;
        }

        if (revoked_.count(serial)) {
            return CertificateStatus::Revoked;
        }

        if (now >= iterator->second.expiresAt) {
            return CertificateStatus::Expired;
        }

        return CertificateStatus::Valid;
    }

    std::optional<Certificate> find(
        const std::string& serial
    ) const {

        auto iterator = issued_.find(serial);

        if (iterator == issued_.end()) {
            return std::nullopt;
        }

        return iterator->second;
    }

    std::size_t issuedCount() const {
        return issued_.size();
    }

    bool verifyEducationalSignature(
        const Certificate& certificate
    ) const {

        return certificate.simulatedSignature ==
               makeSignature(makePayload(certificate));
    }
};

// ============================================================
// TRUST STORE
// ============================================================

class TrustStore {

private:

    std::unordered_map<
        std::string,
        const CertificateAuthority*
    > roots_;

public:

    void addRoot(
        const CertificateAuthority& authority
    ) {

        if (authority.type() != CertificateType::Root) {
            throw std::invalid_argument(
                "Trust anchors must be root CAs."
            );
        }

        roots_[authority.fingerprint()] = &authority;
    }

    bool contains(
        const std::string& fingerprint
    ) const {

        return roots_.count(fingerprint) > 0;
    }

    const CertificateAuthority* findRoot(
        const std::string& fingerprint
    ) const {

        auto iterator = roots_.find(fingerprint);

        if (iterator == roots_.end()) {
            return nullptr;
        }

        return iterator->second;
    }
};

// ============================================================
// CERTIFICATE BLOCKCHAIN
// ============================================================

struct Block {

    std::size_t index;

    Timestamp timestamp;

    std::string certificateFingerprint;
    std::string previousHash;
    std::string hash;
};

class CertificateBlockchain {

private:

    std::vector<Block> blocks_;

    std::string calculateHash(
        std::size_t index,
        Timestamp timestamp,
        const std::string& fingerprint,
        const std::string& previousHash
    ) const {

        std::string payload =
            std::to_string(index) + "|" +
            std::to_string(timestamp) + "|" +
            fingerprint + "|" +
            previousHash;

        return educationalHash(payload);
    }

public:

    CertificateBlockchain() {
        Block genesis;

        genesis.index = 0;
        genesis.timestamp = currentTime();
        genesis.certificateFingerprint = "GENESIS";
        genesis.previousHash = "0";

        genesis.hash = calculateHash(
            genesis.index,
            genesis.timestamp,
            genesis.certificateFingerprint,
            genesis.previousHash
        );

        blocks_.push_back(genesis);
    }

    Block anchor(
        const std::string& fingerprint
    ) {

        requireNonEmpty(
            fingerprint,
            "Certificate fingerprint"
        );

        if (contains(fingerprint)) {
            throw std::logic_error(
                "Certificate is already anchored."
            );
        }

        const Block& previous = blocks_.back();

        Block block;

        block.index = blocks_.size();
        block.timestamp = currentTime();
        block.certificateFingerprint = fingerprint;
        block.previousHash = previous.hash;

        block.hash = calculateHash(
            block.index,
            block.timestamp,
            block.certificateFingerprint,
            block.previousHash
        );

        blocks_.push_back(block);

        return block;
    }

    bool contains(
        const std::string& fingerprint
    ) const {

        return std::any_of(
            blocks_.begin(),
            blocks_.end(),
            [&](const Block& block) {
                return block.certificateFingerprint == fingerprint;
            }
        );
    }

    bool verify() const {

        for (std::size_t i = 0; i < blocks_.size(); ++i) {

            const Block& block = blocks_[i];

            const std::string expectedPrevious =
                i == 0
                    ? "0"
                    : blocks_[i - 1].hash;

            if (block.index != i) {
                return false;
            }

            if (block.previousHash != expectedPrevious) {
                return false;
            }

            if (
                block.hash != calculateHash(
                    block.index,
                    block.timestamp,
                    block.certificateFingerprint,
                    block.previousHash
                )
            ) {
                return false;
            }
        }

        return true;
    }

    const std::vector<Block>& blocks() const {
        return blocks_;
    }

    std::size_t size() const {
        return blocks_.size();
    }
};

// ============================================================
// TRUST EVALUATION ENGINE
// ============================================================

class TrustEngine {

private:

    const TrustStore& trustStore_;
    const CertificateBlockchain& blockchain_;

public:

    TrustEngine(
        const TrustStore& trustStore,
        const CertificateBlockchain& blockchain
    ) :
        trustStore_(trustStore),
        blockchain_(blockchain)
    {}

    VerificationReport evaluate(
        const Certificate& certificate,
        const CertificateAuthority& issuer,
        Timestamp now = currentTime()
    ) const {

        if (
            certificate.issuerFingerprint !=
            issuer.fingerprint()
        ) {
            return {
                TrustStatus::InvalidIssuer,
                "Issuer fingerprint does not match."
            };
        }

        if (
            certificate.issuer != issuer.name()
        ) {
            return {
                TrustStatus::InvalidIssuer,
                "Issuer identity does not match."
            };
        }

        CertificateStatus status = issuer.status(
            certificate.serial,
            now
        );

        if (status == CertificateStatus::Revoked) {
            return {
                TrustStatus::Revoked,
                "Certificate has been revoked."
            };
        }

        if (status == CertificateStatus::Expired) {
            return {
                TrustStatus::Expired,
                "Certificate has expired."
            };
        }

        if (status != CertificateStatus::Valid) {
            return {
                TrustStatus::Untrusted,
                "Certificate is not registered."
            };
        }

        if (!issuer.verifyEducationalSignature(certificate)) {
            return {
                TrustStatus::Untrusted,
                "Educational signature verification failed."
            };
        }

        // For this direct-issuer model, the issuing authority
        // must be a registered root. Intermediate path
        // validation requires additional chain traversal.
        if (
            issuer.type() != CertificateType::Root ||
            !trustStore_.contains(issuer.fingerprint())
        ) {
            return {
                TrustStatus::Untrusted,
                "Issuer is not an accepted trust anchor."
            };
        }

        if (!blockchain_.contains(certificate.fingerprint)) {
            return {
                TrustStatus::Unanchored,
                "Fingerprint has not been anchored."
            };
        }

        if (!blockchain_.verify()) {
            return {
                TrustStatus::Untrusted,
                "Ledger integrity validation failed."
            };
        }

        return {
            TrustStatus::Trusted,
            "Certificate satisfies the simulated trust policy."
        };
    }
};

// ============================================================
// APPLICATION
// ============================================================

void demonstrate() {

    std::cout
        << "\nCERTIFICATE AUTHORITY AND BLOCKCHAIN ENGINE\n";

    // 1. Root CA.
    CertificateAuthority root(
        "National Research Root CA",
        CertificateType::Root
    );

    IssuancePolicy policy;

    policy.maximumEndEntityDays = 365;
    policy.allowEndEntityIssuance = true;
    policy.requireUniqueSubject = true;

    root.setPolicy(policy);

    // 2. Trust anchor.
    TrustStore trustStore;
    trustStore.addRoot(root);

    // 3. Certificate issuance.
    Certificate certificate = root.issue(
        "api.research.example",
        "SUBJECT-PUBLIC-KEY-REFERENCE",
        90
    );

    std::cout << "\nCERTIFICATE ISSUED\n";
    std::cout << "Subject: " << certificate.subject << '\n';
    std::cout << "Issuer: " << certificate.issuer << '\n';
    std::cout << "Serial: " << certificate.serial << '\n';
    std::cout << "Type: "
              << toString(certificate.type) << '\n';

    // 4. Ledger anchoring.
    CertificateBlockchain blockchain;

    blockchain.anchor(certificate.fingerprint);

    std::cout << "\nLEDGER STATUS\n";
    std::cout << "Blocks: " << blockchain.size() << '\n';
    std::cout << "Integrity: "
              << (blockchain.verify() ? "VALID" : "INVALID")
              << '\n';

    // 5. Trust evaluation.
    TrustEngine engine(trustStore, blockchain);

    VerificationReport report = engine.evaluate(
        certificate,
        root
    );

    std::cout << "\nTRUST EVALUATION\n";
    std::cout << "Status: "
              << toString(report.status) << '\n';
    std::cout << "Reason: "
              << report.explanation << '\n';

    // 6. Revocation.
    root.revoke(
        certificate.serial,
        RevocationReason::KeyCompromise
    );

    report = engine.evaluate(certificate, root);

    std::cout << "\nAFTER REVOCATION\n";
    std::cout << "Status: "
              << toString(report.status) << '\n';

    // 7. Duplicate subject rejection.
    try {
        root.issue(
            "api.research.example",
            "ANOTHER-PUBLIC-KEY",
            30
        );
    } catch (const std::exception& error) {
        std::cout << "\nPOLICY REJECTION: "
                  << error.what() << '\n';
    }

    // 8. Invalid validity period.
    try {
        root.issue(
            "invalid.research.example",
            "PUBLIC-KEY",
            900
        );
    } catch (const std::exception& error) {
        std::cout << "LIFETIME REJECTION: "
                  << error.what() << '\n';
    }

    // 9. Unknown serial.
    std::cout << "\nUNKNOWN CERTIFICATE STATUS: "
              << toString(
                    root.status("NON_EXISTENT_SERIAL")
                 )
              << '\n';

    // 10. Duplicate anchoring.
    try {
        blockchain.anchor(certificate.fingerprint);
    } catch (const std::exception& error) {
        std::cout << "DUPLICATE ANCHOR REJECTION: "
                  << error.what() << '\n';
    }

    std::cout << "\nBLOCKCHAIN AUDIT\n";

    for (const Block& block : blockchain.blocks()) {
        std::cout
            << "Index: " << block.index
            << " | Fingerprint: "
            << block.certificateFingerprint
            << " | Hash: "
            << block.hash
            << '\n';
    }

    std::cout << "\nDEMONSTRATION COMPLETED\n";
}

} // namespace ca_system

int main() {

    try {
        ca_system::demonstrate();
        return 0;
    } catch (const std::exception& error) {

        std::cerr
            << "Execution error: "
            << error.what()
            << '\n';

        return 1;
    }
}
