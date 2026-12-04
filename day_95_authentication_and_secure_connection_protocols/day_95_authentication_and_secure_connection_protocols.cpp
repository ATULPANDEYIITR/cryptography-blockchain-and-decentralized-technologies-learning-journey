#include <algorithm>
#include <array>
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
#include <vector>

/*
 * Authentication and Secure Communication Protocols
 *
 * C++17 security-policy engine.
 *
 * Implements:
 * - Identity and credential state modeling
 * - Authentication state transitions
 * - MFA verification-result handling
 * - Session lifecycle
 * - Role-based authorization
 * - TLS connection policy evaluation
 * - Certificate validation decisions
 * - Secure communication requirements
 * - Replay and message-integrity policy checks
 * - Auditing and merge-style access decisions
 *
 * Cryptographic operations are deliberately delegated to established
 * cryptographic libraries in production deployments.
 */

using Clock = std::chrono::system_clock;
using TimePoint = Clock::time_point;

enum class AccountState {
    Active,
    Locked,
    Disabled
};

enum class Role {
    User,
    Administrator,
    Service
};

enum class SessionState {
    Active,
    Revoked,
    Expired
};

enum class AuthenticationFactor {
    Password,
    MultiFactor
};

enum class TLSVersion {
    TLS10 = 10,
    TLS11 = 11,
    TLS12 = 12,
    TLS13 = 13
};

enum class Decision {
    Allow,
    Deny
};

struct Identity {
    std::string id;
    std::string username;
    Role role;
    AccountState state = AccountState::Active;
    int failedAttempts = 0;
    bool passwordVerified = false;
    bool mfaVerified = false;
};

struct Session {
    std::string id;
    std::string identityId;
    TimePoint createdAt;
    TimePoint expiresAt;
    SessionState state = SessionState::Active;
};

struct TLSConnection {
    TLSVersion version;
    bool certificateValid;
    bool hostnameValid;
    bool certificateTrusted;
    bool peerAuthenticated;
    bool forwardSecrecy;
    bool secureCipher;
    bool revocationChecked;
};

struct CommunicationMessage {
    std::string messageId;
    std::string payload;
    std::string nonce;
    std::string authenticationTag;
};

struct AuditEvent {
    TimePoint timestamp;
    std::string identity;
    std::string action;
    Decision decision;
    std::string reason;
};

struct Policy {
    int minimumTlsVersion = 12;
    int maximumFailedAttempts = 5;
    int sessionLifetimeSeconds = 1800;
    bool requireMfa = true;
    bool requireForwardSecrecy = true;
    bool requireCertificateValidation = true;
    bool requireHostnameVerification = true;
    bool requirePeerAuthentication = true;
    bool requireRevocationCheck = true;
    bool prohibitReplay = true;
};

class SecurityException : public std::runtime_error {
public:
    explicit SecurityException(const std::string& message)
        : std::runtime_error(message) {}
};

class IdentityStore {
private:
    std::map<std::string, Identity> identities;

public:
    void addIdentity(const Identity& identity) {
        if (identity.id.empty() || identity.username.empty()) {
            throw SecurityException("Identity fields cannot be empty.");
        }

        if (identities.count(identity.id)) {
            throw SecurityException("Duplicate identity identifier.");
        }

        for (const auto& entry : identities) {
            if (entry.second.username == identity.username) {
                throw SecurityException("Duplicate username.");
            }
        }

        identities.emplace(identity.id, identity);
    }

    Identity& get(const std::string& id) {
        auto it = identities.find(id);

        if (it == identities.end()) {
            throw SecurityException("Identity not found.");
        }

        return it->second;
    }

    const Identity& get(const std::string& id) const {
        auto it = identities.find(id);

        if (it == identities.end()) {
            throw SecurityException("Identity not found.");
        }

        return it->second;
    }

    void recordFailedAttempt(const std::string& id, int threshold) {
        Identity& identity = get(id);

        if (identity.state != AccountState::Active) {
            throw SecurityException("Account is not active.");
        }

        identity.failedAttempts++;

        if (identity.failedAttempts >= threshold) {
            identity.state = AccountState::Locked;
        }
    }

    void resetFailedAttempts(const std::string& id) {
        Identity& identity = get(id);

        identity.failedAttempts = 0;
    }
};

class AuthenticationEngine {
private:
    IdentityStore& store;
    Policy policy;

public:
    AuthenticationEngine(IdentityStore& identityStore, Policy securityPolicy)
        : store(identityStore), policy(securityPolicy) {}

    void verifyPassword(const std::string& identityId, bool valid) {
        Identity& identity = store.get(identityId);

        if (identity.state != AccountState::Active) {
            throw SecurityException("Account unavailable.");
        }

        if (!valid) {
            store.recordFailedAttempt(
                identityId,
                policy.maximumFailedAttempts
            );

            throw SecurityException("Password verification failed.");
        }

        identity.passwordVerified = true;
    }

    void verifyMfa(const std::string& identityId, bool valid) {
        Identity& identity = store.get(identityId);

        if (identity.state != AccountState::Active) {
            throw SecurityException("Account unavailable.");
        }

        if (!identity.passwordVerified) {
            throw SecurityException("Password factor not verified.");
        }

        if (!valid) {
            throw SecurityException("MFA verification failed.");
        }

        identity.mfaVerified = true;
    }

    bool authenticated(const std::string& identityId) const {
        const Identity& identity = store.get(identityId);

        if (identity.state != AccountState::Active) {
            return false;
        }

        if (!identity.passwordVerified) {
            return false;
        }

        if (policy.requireMfa && !identity.mfaVerified) {
            return false;
        }

        return true;
    }

    void reset(const std::string& identityId) {
        Identity& identity = store.get(identityId);

        identity.passwordVerified = false;
        identity.mfaVerified = false;
    }
};

class AuthorizationEngine {
private:
    std::map<Role, std::set<std::string>> permissions;

public:
    AuthorizationEngine() {
        permissions[Role::User] = {
            "profile:read",
            "profile:update"
        };

        permissions[Role::Administrator] = {
            "profile:read",
            "profile:update",
            "user:read",
            "user:disable",
            "audit:read"
        };

        permissions[Role::Service] = {
            "api:read",
            "api:write"
        };
    }

    Decision evaluate(
        const Identity& identity,
        const std::string& permission
    ) const {

        if (identity.state != AccountState::Active) {
            return Decision::Deny;
        }

        auto it = permissions.find(identity.role);

        if (it == permissions.end()) {
            return Decision::Deny;
        }

        return it->second.count(permission)
            ? Decision::Allow
            : Decision::Deny;
    }
};

class SessionManager {
private:
    std::map<std::string, Session> sessions;
    int lifetimeSeconds;

public:
    explicit SessionManager(int lifetime)
        : lifetimeSeconds(lifetime) {

        if (lifetimeSeconds <= 0) {
            throw SecurityException("Invalid session lifetime.");
        }
    }

    Session create(const std::string& identityId) {
        static std::uint64_t sequence = 0;

        const auto now = Clock::now();

        std::ostringstream identifier;

        identifier << "SESSION-" << ++sequence;

        Session session{
            identifier.str(),
            identityId,
            now,
            now + std::chrono::seconds(lifetimeSeconds),
            SessionState::Active
        };

        sessions.emplace(session.id, session);

        return session;
    }

    Session& validate(const std::string& sessionId) {
        auto it = sessions.find(sessionId);

        if (it == sessions.end()) {
            throw SecurityException("Unknown session.");
        }

        Session& session = it->second;

        if (session.state != SessionState::Active) {
            throw SecurityException("Session is not active.");
        }

        if (Clock::now() >= session.expiresAt) {
            session.state = SessionState::Expired;
            throw SecurityException("Session expired.");
        }

        return session;
    }

    void revoke(const std::string& sessionId) {
        Session& session = validate(sessionId);
        session.state = SessionState::Revoked;
    }
};

class TLSValidator {
private:
    Policy policy;

public:
    explicit TLSValidator(Policy securityPolicy)
        : policy(securityPolicy) {}

    Decision evaluate(const TLSConnection& connection) const {
        const int version = static_cast<int>(connection.version);

        if (version < policy.minimumTlsVersion) {
            return Decision::Deny;
        }

        if (policy.requireCertificateValidation &&
            (!connection.certificateValid ||
             !connection.certificateTrusted)) {
            return Decision::Deny;
        }

        if (policy.requireHostnameVerification &&
            !connection.hostnameValid) {
            return Decision::Deny;
        }

        if (policy.requirePeerAuthentication &&
            !connection.peerAuthenticated) {
            return Decision::Deny;
        }

        if (policy.requireForwardSecrecy &&
            !connection.forwardSecrecy) {
            return Decision::Deny;
        }

        if (!connection.secureCipher) {
            return Decision::Deny;
        }

        if (policy.requireRevocationCheck &&
            !connection.revocationChecked) {
            return Decision::Deny;
        }

        return Decision::Allow;
    }
};

class ReplayProtection {
private:
    std::set<std::string> consumedNonces;

public:
    bool accept(const std::string& nonce) {
        if (nonce.empty() || nonce.size() > 128) {
            throw SecurityException("Invalid nonce.");
        }

        auto result = consumedNonces.insert(nonce);

        return result.second;
    }

    std::size_t size() const {
        return consumedNonces.size();
    }
};

class MessageIntegrityPolicy {
private:
    ReplayProtection& replayProtection;

public:
    explicit MessageIntegrityPolicy(ReplayProtection& protection)
        : replayProtection(protection) {}

    Decision evaluate(
        const CommunicationMessage& message,
        bool authenticated
    ) {

        if (!authenticated) {
            return Decision::Deny;
        }

        if (message.messageId.empty() ||
            message.payload.empty() ||
            message.authenticationTag.empty()) {
            return Decision::Deny;
        }

        if (!replayProtection.accept(message.nonce)) {
            return Decision::Deny;
        }

        /*
         * Actual HMAC or digital-signature verification must be
         * performed using a vetted cryptographic implementation.
         */
        return Decision::Allow;
    }
};

class AuditLogger {
private:
    std::vector<AuditEvent> events;

public:
    void record(
        const std::string& identity,
        const std::string& action,
        Decision decision,
        const std::string& reason
    ) {
        events.push_back({
            Clock::now(),
            identity,
            action,
            decision,
            reason
        });
    }

    void print() const {
        for (const auto& event : events) {
            std::cout
                << event.identity << " | "
                << event.action << " | "
                << (event.decision == Decision::Allow
                    ? "ALLOW" : "DENY")
                << " | "
                << event.reason << '\n';
        }
    }

    std::size_t count() const {
        return events.size();
    }
};

class SecurityGateway {
private:
    IdentityStore identities;
    Policy policy;
    AuthenticationEngine authentication;
    AuthorizationEngine authorization;
    SessionManager sessions;
    TLSValidator tls;
    ReplayProtection replay;
    MessageIntegrityPolicy messagePolicy;
    AuditLogger audit;

public:
    explicit SecurityGateway(Policy securityPolicy)
        : policy(securityPolicy),
          authentication(identities, securityPolicy),
          sessions(securityPolicy.sessionLifetimeSeconds),
          tls(securityPolicy),
          messagePolicy(replay) {}

    void provisionIdentity(const Identity& identity) {
        identities.addIdentity(identity);
    }

    std::string authenticate(
        const std::string& identityId,
        bool passwordValid,
        bool mfaValid
    ) {
        try {
            authentication.verifyPassword(
                identityId,
                passwordValid
            );

            if (policy.requireMfa) {
                authentication.verifyMfa(
                    identityId,
                    mfaValid
                );
            }

            if (!authentication.authenticated(identityId)) {
                throw SecurityException("Authentication incomplete.");
            }

            Session session = sessions.create(identityId);

            audit.record(
                identityId,
                "authentication",
                Decision::Allow,
                "All required factors verified"
            );

            return session.id;

        } catch (const std::exception& error) {
            audit.record(
                identityId,
                "authentication",
                Decision::Deny,
                error.what()
            );

            throw;
        }
    }

    Decision authorize(
        const std::string& sessionId,
        const std::string& permission
    ) {
        Session& session = sessions.validate(sessionId);

        const Identity& identity = identities.get(session.identityId);

        if (!authentication.authenticated(identity.id)) {
            return Decision::Deny;
        }

        Decision result = authorization.evaluate(
            identity,
            permission
        );

        audit.record(
            identity.id,
            permission,
            result,
            result == Decision::Allow
                ? "Role permits requested operation"
                : "Role does not permit requested operation"
        );

        return result;
    }

    Decision validateConnection(const TLSConnection& connection) {
        return tls.evaluate(connection);
    }

    Decision validateMessage(
        const CommunicationMessage& message,
        bool authenticated
    ) {
        return messagePolicy.evaluate(message, authenticated);
    }

    void logout(const std::string& sessionId) {
        Session& session = sessions.validate(sessionId);

        const std::string identityId = session.identityId;

        sessions.revoke(sessionId);
        authentication.reset(identityId);

        audit.record(
            identityId,
            "logout",
            Decision::Allow,
            "Session revoked"
        );
    }

    AuditLogger& auditLog() {
        return audit;
    }
};

int main() {
    try {
        Policy policy;

        policy.minimumTlsVersion = 12;
        policy.requireMfa = true;
        policy.maximumFailedAttempts = 5;
        policy.sessionLifetimeSeconds = 1800;

        SecurityGateway gateway(policy);

        gateway.provisionIdentity({
            "USR-001",
            "secure_user",
            Role::User
        });

        gateway.provisionIdentity({
            "SVC-001",
            "application_service",
            Role::Service
        });

        std::cout << "AUTHENTICATION AND SECURE COMMUNICATION\n";
        std::cout << "========================================\n";

        std::string sessionId = gateway.authenticate(
            "USR-001",
            true,
            true
        );

        std::cout << "Authentication successful.\n";

        Decision readResult = gateway.authorize(
            sessionId,
            "profile:read"
        );

        std::cout << "Profile read: "
                  << (readResult == Decision::Allow
                      ? "ALLOWED" : "DENIED")
                  << '\n';

        Decision adminResult = gateway.authorize(
            sessionId,
            "user:disable"
        );

        std::cout << "Administrative operation: "
                  << (adminResult == Decision::Allow
                      ? "ALLOWED" : "DENIED")
                  << '\n';

        TLSConnection connection{
            TLSVersion::TLS13,
            true,
            true,
            true,
            true,
            true,
            true,
            true
        };

        std::cout << "TLS connection: "
                  << (gateway.validateConnection(connection)
                      == Decision::Allow
                      ? "ACCEPTED" : "REJECTED")
                  << '\n';

        TLSConnection insecureConnection{
            TLSVersion::TLS11,
            true,
            true,
            true,
            true,
            false,
            true,
            true
        };

        std::cout << "Legacy TLS connection: "
                  << (gateway.validateConnection(insecureConnection)
                      == Decision::Allow
                      ? "ACCEPTED" : "REJECTED")
                  << '\n';

        CommunicationMessage message{
            "MSG-1001",
            "account_status",
            "NONCE-1001",
            "HMAC-SHA256-TAG"
        };

        Decision firstMessage = gateway.validateMessage(
            message,
            true
        );

        Decision repeatedMessage = gateway.validateMessage(
            message,
            true
        );

        std::cout << "First message: "
                  << (firstMessage == Decision::Allow
                      ? "ACCEPTED" : "REJECTED")
                  << '\n';

        std::cout << "Repeated message: "
                  << (repeatedMessage == Decision::Allow
                      ? "ACCEPTED" : "REJECTED")
                  << '\n';

        gateway.logout(sessionId);

        std::cout << "\nAUDIT LOG\n";
        gateway.auditLog().print();

        std::cout << "\nTotal audit events: "
                  << gateway.auditLog().count()
                  << '\n';

        return 0;

    } catch (const std::exception& error) {
        std::cerr << "Security failure: "
                  << error.what() << '\n';

        return 1;
    }
}
