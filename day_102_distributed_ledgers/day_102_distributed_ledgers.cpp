#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

/*
 * Distributed Ledger Governance Engine
 *
 * C++17 implementation of:
 * - Transaction validation.
 * - Deterministic transaction sequencing.
 * - Hash-linked blocks.
 * - Proof-of-work simulation.
 * - Independent validator nodes.
 * - Ledger integrity verification.
 * - Longest-valid-chain selection.
 * - Balance reconstruction.
 *
 * FNV-1a is used only as an educational integrity fingerprint.
 * It is NOT a cryptographic hash and must not secure real funds.
 */

class LedgerException : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

enum class TransactionState {
    Pending,
    Confirmed,
    Rejected
};

struct Transaction {
    std::string id;
    std::string sender;
    std::string receiver;
    std::int64_t amount;
    std::uint64_t nonce;
    std::string authentication;
};

struct Block {
    std::size_t index;
    std::uint64_t timestamp;
    std::vector<Transaction> transactions;
    std::string previousHash;
    std::uint64_t nonce = 0;
    std::string hash;
};

struct ValidationResult {
    bool valid;
    std::string message;
};

class Fingerprint {
public:
    static std::string calculate(const std::string& input) {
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
};

class IdentityRegistry {
private:
    std::map<std::string, std::string> secrets;

public:
    void registerIdentity(
        const std::string& identity,
        const std::string& secret
    ) {
        if (identity.empty() || secret.size() < 16) {
            throw LedgerException("Invalid identity credentials");
        }

        if (secrets.count(identity)) {
            throw LedgerException("Identity already exists");
        }

        secrets.emplace(identity, secret);
    }

    bool authenticate(const Transaction& tx) const {
        auto it = secrets.find(tx.sender);

        if (it == secrets.end()) return false;

        const std::string payload =
            tx.id + "|" + tx.sender + "|" + tx.receiver + "|" +
            std::to_string(tx.amount) + "|" +
            std::to_string(tx.nonce);

        // Demonstration-only authentication fingerprint.
        return tx.authentication ==
            Fingerprint::calculate(it->second + payload);
    }

    Transaction sign(
        const std::string& id,
        const std::string& sender,
        const std::string& receiver,
        std::int64_t amount,
        std::uint64_t nonce
    ) const {
        auto it = secrets.find(sender);

        if (it == secrets.end()) {
            throw LedgerException("Unknown sender");
        }

        Transaction tx{
            id, sender, receiver, amount, nonce, ""
        };

        const std::string payload =
            id + "|" + sender + "|" + receiver + "|" +
            std::to_string(amount) + "|" +
            std::to_string(nonce);

        tx.authentication =
            Fingerprint::calculate(it->second + payload);

        return tx;
    }
};

class LedgerNode {
private:
    std::string nodeId;
    const IdentityRegistry& registry;
    unsigned difficulty;
    std::size_t maximumTransactions;

    std::vector<Block> chain;
    std::vector<Transaction> mempool;

    std::map<std::string, std::int64_t> balances;
    std::set<std::string> confirmedIds;

    static std::string transactionData(const Transaction& tx) {
        return tx.id + "|" + tx.sender + "|" + tx.receiver + "|" +
            std::to_string(tx.amount) + "|" +
            std::to_string(tx.nonce) + "|" + tx.authentication;
    }

    static std::string blockData(const Block& block) {
        std::ostringstream data;

        data << block.index << '|'
             << block.timestamp << '|'
             << block.previousHash << '|'
             << block.nonce;

        for (const auto& tx : block.transactions) {
            data << '|' << transactionData(tx);
        }

        return data.str();
    }

    std::string calculateHash(const Block& block) const {
        return Fingerprint::calculate(blockData(block));
    }

    std::map<std::string, std::uint64_t> currentNonces() const {
        std::map<std::string, std::uint64_t> result;

        for (std::size_t i = 1; i < chain.size(); ++i) {
            for (const auto& tx : chain[i].transactions) {
                ++result[tx.sender];
            }
        }

        return result;
    }

    std::map<std::string, std::int64_t> validateTransactions(
        const std::vector<Transaction>& transactions,
        const std::map<std::string, std::int64_t>& initialBalances,
        std::map<std::string, std::uint64_t> nonces,
        const std::set<std::string>& previousIds
    ) const {
        auto result = initialBalances;
        std::set<std::string> seen;

        for (const auto& tx : transactions) {
            if (
                tx.id.empty() ||
                tx.sender.empty() ||
                tx.receiver.empty() ||
                tx.sender == tx.receiver ||
                tx.amount <= 0
            ) {
                throw LedgerException("Invalid transaction fields");
            }

            if (
                previousIds.count(tx.id) ||
                !seen.insert(tx.id).second
            ) {
                throw LedgerException("Duplicate transaction");
            }

            if (!registry.authenticate(tx)) {
                throw LedgerException("Authentication failure");
            }

            if (tx.nonce != nonces[tx.sender]) {
                throw LedgerException("Invalid transaction nonce");
            }

            if (result[tx.sender] < tx.amount) {
                throw LedgerException("Insufficient funds");
            }

            result[tx.sender] -= tx.amount;
            result[tx.receiver] += tx.amount;
            ++nonces[tx.sender];
        }

        return result;
    }

public:
    LedgerNode(
        std::string id,
        const IdentityRegistry& identities,
        unsigned proofDifficulty = 2,
        std::size_t capacity = 100
    )
        : nodeId(std::move(id)),
          registry(identities),
          difficulty(proofDifficulty),
          maximumTransactions(capacity) {

        if (nodeId.empty() || difficulty > 5 || difficulty < 1) {
            throw LedgerException("Invalid node configuration");
        }

        if (capacity == 0) {
            throw LedgerException("Block capacity cannot be zero");
        }

        Block genesis{
            0, 0, {}, std::string(16, '0'), 0, ""
        };

        genesis.hash = calculateHash(genesis);
        chain.push_back(genesis);
    }

    const std::string& id() const {
        return nodeId;
    }

    const Block& head() const {
        return chain.back();
    }

    std::size_t height() const {
        return chain.size() - 1;
    }

    const std::vector<Block>& blocks() const {
        return chain;
    }

    void setInitialBalance(
        const std::string& identity,
        std::int64_t amount
    ) {
        if (amount < 0 || chain.size() != 1) {
            throw LedgerException("Invalid genesis allocation");
        }

        balances[identity] = amount;
    }

    void submit(const Transaction& tx) {
        if (!registry.authenticate(tx)) {
            throw LedgerException("Invalid transaction authentication");
        }

        if (confirmedIds.count(tx.id)) {
            throw LedgerException("Transaction already confirmed");
        }

        for (const auto& pending : mempool) {
            if (pending.id == tx.id) {
                throw LedgerException("Duplicate pending transaction");
            }
        }

        auto nonces = currentNonces();

        std::uint64_t expected = nonces[tx.sender];

        std::int64_t reserved = 0;

        for (const auto& pending : mempool) {
            if (pending.sender == tx.sender) {
                if (pending.nonce != expected) {
                    throw LedgerException("Pending nonce sequence invalid");
                }

                reserved += pending.amount;
                ++expected;
            }
        }

        if (tx.nonce != expected) {
            throw LedgerException("Unexpected transaction nonce");
        }

        if (balances[tx.sender] - reserved < tx.amount) {
            throw LedgerException("Insufficient available balance");
        }

        mempool.push_back(tx);
    }

    Block mine() {
        if (mempool.empty()) {
            throw LedgerException("No pending transactions");
        }

        const std::size_t count = std::min(
            maximumTransactions,
            mempool.size()
        );

        std::vector<Transaction> selected(
            mempool.begin(),
            mempool.begin() + count
        );

        auto updatedBalances = validateTransactions(
            selected,
            balances,
            currentNonces(),
            confirmedIds
        );

        Block block{
            chain.size(),
            static_cast<std::uint64_t>(chain.size() * 1000),
            selected,
            head().hash,
            0,
            ""
        };

        const std::string target(difficulty, '0');

        do {
            block.hash = calculateHash(block);

            if (block.hash.substr(0, difficulty) == target) {
                break;
            }

            ++block.nonce;

        } while (block.nonce < 1000000000ULL);

        if (block.hash.substr(0, difficulty) != target) {
            throw LedgerException("Mining search limit reached");
        }

        chain.push_back(block);
        balances.swap(updatedBalances);

        for (const auto& tx : selected) {
            confirmedIds.insert(tx.id);
        }

        mempool.erase(
            mempool.begin(),
            mempool.begin() + count
        );

        return block;
    }

    ValidationResult validate() const {
        if (chain.empty()) {
            return {false, "Empty chain"};
        }

        std::map<std::string, std::int64_t> reconstructed;
        std::map<std::string, std::uint64_t> nonces;
        std::set<std::string> transactionIds;

        for (std::size_t i = 0; i < chain.size(); ++i) {
            const auto& block = chain[i];

            if (block.index != i) {
                return {false, "Invalid block index"};
            }

            if (calculateHash(block) != block.hash) {
                return {false, "Block hash mismatch"};
            }

            if (i == 0) {
                if (
                    block.timestamp != 0 ||
                    !block.transactions.empty() ||
                    block.previousHash != std::string(16, '0')
                ) {
                    return {false, "Invalid genesis block"};
                }

                continue;
            }

            if (block.previousHash != chain[i - 1].hash) {
                return {false, "Broken hash linkage"};
            }

            if (
                block.hash.substr(0, difficulty) !=
                std::string(difficulty, '0')
            ) {
                return {false, "Proof of work invalid"};
            }

            if (block.transactions.size() > maximumTransactions) {
                return {false, "Block capacity exceeded"};
            }

            try {
                for (const auto& tx : block.transactions) {
                    if (!transactionIds.insert(tx.id).second) {
                        return {false, "Duplicate transaction"};
                    }

                    if (!registry.authenticate(tx)) {
                        return {false, "Invalid authentication"};
                    }

                    if (
                        tx.amount <= 0 ||
                        tx.sender.empty() ||
                        tx.receiver.empty() ||
                        tx.sender == tx.receiver
                    ) {
                        return {false, "Invalid transaction"};
                    }

                    if (tx.nonce != nonces[tx.sender]) {
                        return {false, "Invalid transaction sequence"};
                    }

                    if (reconstructed[tx.sender] < tx.amount) {
                        return {false, "Insufficient funds"};
                    }

                    reconstructed[tx.sender] -= tx.amount;
                    reconstructed[tx.receiver] += tx.amount;
                    ++nonces[tx.sender];
                }
            } catch (const std::exception& error) {
                return {false, error.what()};
            }
        }

        return {true, "Chain verified"};
    }

    bool synchronize(const std::vector<Block>& candidate) {
        if (candidate.size() <= chain.size()) {
            return false;
        }

        const auto original = chain;
        chain = candidate;

        const auto result = validate();

        if (!result.valid) {
            chain = original;
            throw LedgerException(
                "Rejected candidate chain: " + result.message
            );
        }

        balances.clear();
        confirmedIds.clear();

        for (std::size_t i = 1; i < chain.size(); ++i) {
            for (const auto& tx : chain[i].transactions) {
                balances[tx.sender] -= tx.amount;
                balances[tx.receiver] += tx.amount;
                confirmedIds.insert(tx.id);
            }
        }

        mempool.erase(
            std::remove_if(
                mempool.begin(),
                mempool.end(),
                [&](const Transaction& tx) {
                    return confirmedIds.count(tx.id) != 0;
                }
            ),
            mempool.end()
        );

        return true;
    }

    void report() const {
        std::cout << "\nNode: " << nodeId
                  << "\nHeight: " << height()
                  << "\nBlocks: " << chain.size()
                  << "\nConfirmed transactions: "
                  << confirmedIds.size()
                  << "\nPending transactions: " << mempool.size()
                  << "\n";

        for (const auto& [identity, balance] : balances) {
            std::cout << "Balance " << identity
                      << ": " << balance << '\n';
        }
    }
};

class ConsensusEngine {
public:
    static std::size_t synchronize(
        const std::vector<LedgerNode*>& nodes
    ) {
        if (nodes.empty()) {
            throw LedgerException("No network participants");
        }

        std::vector<LedgerNode*> valid;

        for (auto* node : nodes) {
            if (node == nullptr) {
                throw LedgerException("Null network node");
            }

            if (node->validate().valid) {
                valid.push_back(node);
            }
        }

        if (valid.empty()) {
            throw LedgerException("No valid chain available");
        }

        std::sort(
            valid.begin(),
            valid.end(),
            [](const LedgerNode* a, const LedgerNode* b) {
                if (a->height() != b->height()) {
                    return a->height() > b->height();
                }

                return a->head().hash < b->head().hash;
            }
        );

        LedgerNode* leader = valid.front();
        std::size_t updated = 0;

        for (std::size_t i = 1; i < valid.size(); ++i) {
            if (valid[i]->synchronize(leader->blocks())) {
                ++updated;
            }
        }

        return updated;
    }
};

int main() {
    try {
        IdentityRegistry registry;

        registry.registerIdentity("BANK_A", "bank-a-secret-key-2026");
        registry.registerIdentity("BANK_B", "bank-b-secret-key-2026");
        registry.registerIdentity("BANK_C", "bank-c-secret-key-2026");

        LedgerNode nodeA("NODE_A", registry, 2);
        LedgerNode nodeB("NODE_B", registry, 2);

        nodeA.setInitialBalance("BANK_A", 1000);
        nodeA.setInitialBalance("BANK_B", 500);
        nodeA.setInitialBalance("BANK_C", 100);

        nodeB.setInitialBalance("BANK_A", 1000);
        nodeB.setInitialBalance("BANK_B", 500);
        nodeB.setInitialBalance("BANK_C", 100);

        auto tx1 = registry.sign(
            "TX-001", "BANK_A", "BANK_B", 150, 0
        );

        auto tx2 = registry.sign(
            "TX-002", "BANK_B", "BANK_C", 50, 0
        );

        nodeA.submit(tx1);
        nodeA.submit(tx2);

        const Block committed = nodeA.mine();

        std::cout << "Committed block: "
                  << committed.index
                  << "\nBlock hash: "
                  << committed.hash << '\n';

        auto validation = nodeA.validate();

        if (!validation.valid) {
            throw LedgerException(validation.message);
        }

        const std::size_t synchronized =
            ConsensusEngine::synchronize({&nodeA, &nodeB});

        if (!nodeB.validate().valid) {
            throw LedgerException("Replica synchronization failed");
        }

        nodeA.report();
        nodeB.report();

        std::cout << "\nConsensus synchronization count: "
                  << synchronized << '\n';

        // Invalid authentication must never enter the mempool.
        auto forged = tx1;
        forged.id = "TX-FORGED";
        forged.amount = 999999;

        try {
            nodeA.submit(forged);
            throw LedgerException("Forged transaction accepted");
        } catch (const LedgerException& error) {
            std::cout << "Security rejection: "
                      << error.what() << '\n';
        }

        std::cout << "Ledger verification successful\n";

        return 0;

    } catch (const std::exception& error) {
        std::cerr << "Ledger failure: "
                  << error.what() << '\n';

        return 1;
    }
}
