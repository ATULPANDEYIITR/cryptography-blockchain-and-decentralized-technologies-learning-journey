#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/sha.h>

/*
 * Introduction to Blockchain
 *
 * Repository-independent blockchain and governance simulation.
 *
 * Implements:
 * - SHA-256 hashing
 * - Transactions
 * - Merkle trees
 * - Blocks
 * - Proof-of-Work
 * - Mining rewards
 * - Chain validation
 * - Transaction accounting
 * - Tamper detection
 *
 * Build:
 * g++ -std=c++17 -O2 blockchain.cpp -lcrypto -o blockchain
 */

namespace blockchain {

using Amount = std::int64_t;

constexpr Amount COIN = 100000000;
constexpr Amount MINING_REWARD = 10 * COIN;
constexpr int DEFAULT_DIFFICULTY = 3;
constexpr std::size_t MAX_TRANSACTIONS = 1000;

std::string sha256(const std::string& input) {
    unsigned char digest[SHA256_DIGEST_LENGTH];

    SHA256(
        reinterpret_cast<const unsigned char*>(input.data()),
        input.size(),
        digest
    );

    std::ostringstream output;

    for (unsigned char byte : digest) {
        output << std::hex
               << std::setw(2)
               << std::setfill('0')
               << static_cast<int>(byte);
    }

    return output.str();
}

std::string formatAmount(Amount amount) {
    std::ostringstream output;

    output << amount / COIN
           << '.'
           << std::setw(8)
           << std::setfill('0')
           << std::llabs(amount % COIN);

    return output.str();
}

void validateAccount(const std::string& account) {
    if (account.empty() || account.size() > 128) {
        throw std::invalid_argument("Invalid account identifier");
    }

    for (unsigned char character : account) {
        if (
            !std::isalnum(character) &&
            character != '_' &&
            character != '-' &&
            character != '.'
        ) {
            throw std::invalid_argument(
                "Account identifier contains invalid characters"
            );
        }
    }
}

struct Transaction {
    std::string sender;
    std::string recipient;
    Amount amount;
    std::uint64_t timestamp;
    std::uint64_t nonce;
    std::string id;

    Transaction(
        std::string from,
        std::string to,
        Amount value,
        std::uint64_t transactionNonce
    )
        : sender(std::move(from)),
          recipient(std::move(to)),
          amount(value),
          timestamp(1700000000),
          nonce(transactionNonce) {

        validateAccount(sender);
        validateAccount(recipient);

        if (sender == recipient) {
            throw std::invalid_argument("Self-transfer not permitted");
        }

        if (amount <= 0 || amount > 1000000000LL * COIN) {
            throw std::invalid_argument("Invalid transaction amount");
        }

        id = calculateId();
    }

    std::string serialize() const {
        return sender + "|" +
               recipient + "|" +
               std::to_string(amount) + "|" +
               std::to_string(timestamp) + "|" +
               std::to_string(nonce);
    }

    std::string calculateId() const {
        return sha256(serialize());
    }
};

std::string calculateMerkleRoot(
    const std::vector<Transaction>& transactions
) {
    if (transactions.empty()) {
        return sha256("EMPTY_MERKLE_TREE");
    }

    std::vector<std::string> level;

    for (const auto& transaction : transactions) {
        level.push_back(transaction.id);
    }

    while (level.size() > 1) {
        if (level.size() % 2 != 0) {
            level.push_back(level.back());
        }

        std::vector<std::string> next;

        next.reserve(level.size() / 2);

        for (std::size_t i = 0; i < level.size(); i += 2) {
            next.push_back(
                sha256(level[i] + level[i + 1])
            );
        }

        level = std::move(next);
    }

    return level.front();
}

struct Block {
    std::uint64_t index;
    std::uint64_t timestamp;
    std::vector<Transaction> transactions;
    std::string previousHash;
    std::string merkleRoot;
    std::uint64_t nonce = 0;
    int difficulty;
    std::string hash;

    Block(
        std::uint64_t blockIndex,
        std::string previous,
        std::vector<Transaction> blockTransactions,
        int proofDifficulty
    )
        : index(blockIndex),
          timestamp(1700000000 + blockIndex),
          transactions(std::move(blockTransactions)),
          previousHash(std::move(previous)),
          difficulty(proofDifficulty) {

        merkleRoot = calculateMerkleRoot(transactions);
    }

    std::string serializeHeader() const {
        return std::to_string(index) + "|" +
               std::to_string(timestamp) + "|" +
               previousHash + "|" +
               merkleRoot + "|" +
               std::to_string(difficulty) + "|" +
               std::to_string(nonce);
    }

    std::string calculateHash() const {
        return sha256(serializeHeader());
    }

    std::uint64_t mine() {
        if (difficulty < 1 || difficulty > 6) {
            throw std::invalid_argument("Invalid difficulty");
        }

        const std::string target(difficulty, '0');

        std::uint64_t iterations = 0;

        while (true) {
            std::string candidate = calculateHash();

            ++iterations;

            if (candidate.compare(0, difficulty, target) == 0) {
                hash = candidate;
                return iterations;
            }

            if (nonce == std::numeric_limits<std::uint64_t>::max()) {
                throw std::overflow_error("Mining nonce exhausted");
            }

            ++nonce;
        }
    }
};

class Blockchain {
private:
    std::vector<Block> chain;
    std::vector<Transaction> mempool;
    std::set<std::string> confirmedIds;
    std::set<std::string> pendingIds;

    int difficulty;

public:
    explicit Blockchain(int proofDifficulty = DEFAULT_DIFFICULTY)
        : difficulty(proofDifficulty) {

        if (difficulty < 1 || difficulty > 6) {
            throw std::invalid_argument("Difficulty must be 1 through 6");
        }

        Block genesis(
            0,
            std::string(64, '0'),
            {},
            difficulty
        );

        genesis.timestamp = 1700000000;
        genesis.mine();

        chain.push_back(std::move(genesis));
    }

    const Block& latestBlock() const {
        return chain.back();
    }

    void addTransaction(const Transaction& transaction) {
        if (transaction.calculateId() != transaction.id) {
            throw std::runtime_error("Transaction integrity failure");
        }

        if (
            confirmedIds.count(transaction.id) ||
            pendingIds.count(transaction.id)
        ) {
            throw std::invalid_argument("Duplicate transaction");
        }

        if (mempool.size() >= MAX_TRANSACTIONS) {
            throw std::runtime_error("Mempool capacity exceeded");
        }

        mempool.push_back(transaction);
        pendingIds.insert(transaction.id);
    }

    std::uint64_t mineBlock(const std::string& minerAddress) {
        validateAccount(minerAddress);

        if (mempool.empty()) {
            throw std::runtime_error("No pending transactions");
        }

        std::vector<Transaction> transactions = mempool;

        Transaction reward(
            "NETWORK",
            minerAddress,
            MINING_REWARD,
            static_cast<std::uint64_t>(chain.size() + 1)
        );

        transactions.push_back(reward);

        Block block(
            chain.size(),
            latestBlock().hash,
            std::move(transactions),
            difficulty
        );

        std::uint64_t iterations = block.mine();

        // Commit only after successful mining.
        if (block.previousHash != latestBlock().hash) {
            throw std::runtime_error("Blockchain changed during mining");
        }

        for (const auto& transaction : mempool) {
            confirmedIds.insert(transaction.id);
            pendingIds.erase(transaction.id);
        }

        confirmedIds.insert(reward.id);

        chain.push_back(std::move(block));
        mempool.clear();

        return iterations;
    }

    Amount balanceOf(const std::string& account) const {
        validateAccount(account);

        Amount balance = 0;

        for (const auto& block : chain) {
            for (const auto& transaction : block.transactions) {
                if (transaction.sender == account) {
                    if (balance < std::numeric_limits<Amount>::min()
                                  + transaction.amount) {
                        throw std::overflow_error("Balance underflow");
                    }

                    balance -= transaction.amount;
                }

                if (transaction.recipient == account) {
                    if (balance > std::numeric_limits<Amount>::max()
                                  - transaction.amount) {
                        throw std::overflow_error("Balance overflow");
                    }

                    balance += transaction.amount;
                }
            }
        }

        return balance;
    }

    bool validateChain(std::string& error) const {
        if (chain.empty()) {
            error = "Blockchain is empty";
            return false;
        }

        const Block& genesis = chain.front();

        if (
            genesis.index != 0 ||
            genesis.previousHash != std::string(64, '0') ||
            genesis.hash != genesis.calculateHash()
        ) {
            error = "Invalid genesis block";
            return false;
        }

        std::set<std::string> seen;

        for (std::size_t i = 1; i < chain.size(); ++i) {
            const Block& current = chain[i];
            const Block& previous = chain[i - 1];

            if (current.index != i) {
                error = "Block index mismatch";
                return false;
            }

            if (current.previousHash != previous.hash) {
                error = "Previous hash mismatch";
                return false;
            }

            if (current.timestamp < previous.timestamp) {
                error = "Invalid block timestamp";
                return false;
            }

            if (current.hash != current.calculateHash()) {
                error = "Block hash mismatch";
                return false;
            }

            if (
                current.difficulty < 1 ||
                current.difficulty > 6 ||
                current.hash.compare(
                    0,
                    current.difficulty,
                    std::string(current.difficulty, '0')
                ) != 0
            ) {
                error = "Proof-of-Work validation failed";
                return false;
            }

            if (
                calculateMerkleRoot(current.transactions) !=
                current.merkleRoot
            ) {
                error = "Merkle root mismatch";
                return false;
            }

            for (const auto& transaction : current.transactions) {
                if (transaction.calculateId() != transaction.id) {
                    error = "Transaction hash mismatch";
                    return false;
                }

                if (!seen.insert(transaction.id).second) {
                    error = "Duplicate transaction";
                    return false;
                }
            }
        }

        error = "Blockchain is valid";
        return true;
    }

    void printChain() const {
        for (const auto& block : chain) {
            std::cout << "\nBlock " << block.index << '\n';
            std::cout << "Hash: " << block.hash << '\n';
            std::cout << "Previous: " << block.previousHash << '\n';
            std::cout << "Merkle root: " << block.merkleRoot << '\n';
            std::cout << "Nonce: " << block.nonce << '\n';
            std::cout << "Transactions: "
                      << block.transactions.size() << '\n';
        }
    }

    void printStatistics() const {
        std::size_t total = 0;

        for (const auto& block : chain) {
            total += block.transactions.size();
        }

        std::cout << "\nBlockchain statistics\n";
        std::cout << "Blocks: " << chain.size() << '\n';
        std::cout << "Confirmed transactions: " << total << '\n';
        std::cout << "Pending transactions: " << mempool.size() << '\n';
        std::cout << "Difficulty: " << difficulty << '\n';
    }

    const std::vector<Block>& blocks() const {
        return chain;
    }
};

} // namespace blockchain

int main() {
    using namespace blockchain;

    try {
        std::cout << "=== INTRODUCTION TO BLOCKCHAIN ===\n";

        Blockchain ledger(3);

        Transaction first(
            "Alice",
            "Bob",
            25 * COIN + 50000000,
            1
        );

        Transaction second(
            "Bob",
            "Charlie",
            5 * COIN + 25000000,
            2
        );

        Transaction third(
            "Charlie",
            "David",
            2 * COIN,
            3
        );

        ledger.addTransaction(first);
        ledger.addTransaction(second);
        ledger.addTransaction(third);

        std::cout << "\nMining block...\n";

        std::uint64_t iterations = ledger.mineBlock("Miner01");

        std::cout << "Mining iterations: " << iterations << '\n';

        ledger.printChain();

        std::cout << "\nAccount balances\n";

        for (const std::string& account : {
            "Alice", "Bob", "Charlie", "David", "Miner01"
        }) {
            std::cout << account << ": "
                      << formatAmount(ledger.balanceOf(account))
                      << '\n';
        }

        std::string validationMessage;

        bool valid = ledger.validateChain(validationMessage);

        std::cout << "\nValidation: " << validationMessage << '\n';

        if (!valid) {
            throw std::runtime_error("Blockchain validation failed");
        }

        ledger.printStatistics();

        // Merkle tree edge case.
        std::vector<Transaction> emptyTransactions;

        std::cout << "\nEmpty Merkle root: "
                  << calculateMerkleRoot(emptyTransactions)
                  << '\n';

        // Transaction validation edge case.
        try {
            Transaction invalid(
                "Alice",
                "Bob",
                -COIN,
                99
            );
        } catch (const std::invalid_argument& exception) {
            std::cout << "\nInvalid transaction rejected: "
                      << exception.what() << '\n';
        }

        std::cout << "\nExecution completed successfully.\n";

        return 0;

    } catch (const std::exception& exception) {
        std::cerr << "Blockchain error: "
                  << exception.what()
                  << '\n';

        return 1;
    }
}
