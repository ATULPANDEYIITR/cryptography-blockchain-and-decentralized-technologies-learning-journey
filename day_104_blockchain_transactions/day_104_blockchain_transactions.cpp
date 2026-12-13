/*
 * Blockchain Transaction Ledger
 * C++17 implementation using OpenSSL SHA-256.
 *
 * Compile:
 * g++ -std=c++17 -O2 main.cpp -o blockchain -lcrypto
 *
 * Input:
 * sender,recipient,amount_minor,timestamp_epoch
 */

#include <openssl/sha.h>

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

const string GENESIS_HASH(64, '0');

const regex ACCOUNT_PATTERN("^[a-zA-Z][a-zA-Z0-9_]{0,31}$");

struct Transaction {
    uint64_t id;
    string sender;
    string recipient;
    int64_t amount;
    int64_t timestamp;
    string previousHash;
    string transactionHash;
};

class BlockchainLedger {
private:
    map<string, int64_t> initialBalances;
    map<string, int64_t> balances;
    vector<Transaction> transactions;

    string lastHash = GENESIS_HASH;
    int64_t lastTimestamp = 0;

    static string calculateHash(
        uint64_t id,
        const string& sender,
        const string& recipient,
        int64_t amount,
        int64_t timestamp,
        const string& previousHash
    ) {
        string payload =
            to_string(id) + "|" +
            sender + "|" +
            recipient + "|" +
            to_string(amount) + "|" +
            to_string(timestamp) + "|" +
            previousHash;

        unsigned char digest[SHA256_DIGEST_LENGTH];

        SHA256(
            reinterpret_cast<const unsigned char*>(payload.data()),
            payload.size(),
            digest
        );

        stringstream result;
        result << hex << setfill('0');

        for (unsigned char byte : digest) {
            result << setw(2) << static_cast<int>(byte);
        }

        return result.str();
    }

public:
    explicit BlockchainLedger(map<string, int64_t> accounts)
        : initialBalances(std::move(accounts)),
          balances(initialBalances) {

        if (balances.empty()) {
            throw invalid_argument("At least one account is required.");
        }

        for (const auto& [account, balance] : balances) {
            if (!regex_match(account, ACCOUNT_PATTERN)) {
                throw invalid_argument("Invalid account name.");
            }

            if (balance < 0) {
                throw invalid_argument("Negative initial balance.");
            }
        }
    }

    Transaction transfer(
        const string& sender,
        const string& recipient,
        int64_t amount,
        int64_t timestamp
    ) {
        if (!regex_match(sender, ACCOUNT_PATTERN) ||
            !regex_match(recipient, ACCOUNT_PATTERN)) {
            throw invalid_argument("Invalid account name.");
        }

        if (balances.find(sender) == balances.end() ||
            balances.find(recipient) == balances.end()) {
            throw invalid_argument("Unknown account.");
        }

        if (sender == recipient) {
            throw invalid_argument("Self-transfers are not permitted.");
        }

        if (amount <= 0) {
            throw invalid_argument("Amount must be positive.");
        }

        if (timestamp <= 0 || timestamp < lastTimestamp) {
            throw invalid_argument("Invalid or out-of-order timestamp.");
        }

        if (balances.at(sender) < amount) {
            throw invalid_argument("Insufficient funds.");
        }

        if (balances.at(recipient) >
            numeric_limits<int64_t>::max() - amount) {
            throw overflow_error("Recipient balance overflow.");
        }

        uint64_t id = transactions.size() + 1;
        string previousHash = lastHash;

        string hash = calculateHash(
            id,
            sender,
            recipient,
            amount,
            timestamp,
            previousHash
        );

        Transaction tx{
            id,
            sender,
            recipient,
            amount,
            timestamp,
            previousHash,
            hash
        };

        // Update balances only after successful validation.
        balances.at(sender) -= amount;
        balances.at(recipient) += amount;

        transactions.push_back(tx);
        lastHash = hash;
        lastTimestamp = timestamp;

        return tx;
    }

    bool verifyChain() const {
        map<string, int64_t> reconstructed = initialBalances;
        string previousHash = GENESIS_HASH;
        int64_t previousTimestamp = 0;

        for (size_t i = 0; i < transactions.size(); ++i) {
            const Transaction& tx = transactions[i];

            if (tx.id != i + 1) return false;
            if (tx.previousHash != previousHash) return false;

            if (reconstructed.find(tx.sender) == reconstructed.end() ||
                reconstructed.find(tx.recipient) == reconstructed.end()) {
                return false;
            }

            if (tx.sender == tx.recipient || tx.amount <= 0) {
                return false;
            }

            if (tx.timestamp <= 0 ||
                tx.timestamp < previousTimestamp) {
                return false;
            }

            if (reconstructed.at(tx.sender) < tx.amount) {
                return false;
            }

            if (reconstructed.at(tx.recipient) >
                numeric_limits<int64_t>::max() - tx.amount) {
                return false;
            }

            string expected = calculateHash(
                tx.id,
                tx.sender,
                tx.recipient,
                tx.amount,
                tx.timestamp,
                tx.previousHash
            );

            if (expected != tx.transactionHash) {
                return false;
            }

            reconstructed.at(tx.sender) -= tx.amount;
            reconstructed.at(tx.recipient) += tx.amount;

            previousHash = tx.transactionHash;
            previousTimestamp = tx.timestamp;
        }

        return reconstructed == balances && previousHash == lastHash;
    }

    void print() const {
        cout << "\nBLOCKCHAIN LEDGER\n";

        for (const auto& tx : transactions) {
            cout << "{"
                 << "\"transaction_id\":" << tx.id
                 << ",\"sender\":\"" << tx.sender << "\""
                 << ",\"recipient\":\"" << tx.recipient << "\""
                 << ",\"amount_minor\":" << tx.amount
                 << ",\"timestamp\":" << tx.timestamp
                 << ",\"previous_hash\":\"" << tx.previousHash << "\""
                 << ",\"transaction_hash\":\"" << tx.transactionHash
                 << "\"}\n";
        }

        cout << "\nBALANCES\n";

        for (const auto& [account, balance] : balances) {
            cout << account << ": " << balance << '\n';
        }

        cout << "TRANSACTIONS: " << transactions.size() << '\n';
        cout << "CHAIN VALID: "
             << (verifyChain() ? "TRUE" : "FALSE") << '\n';
    }
};

int main() {
    try {
        BlockchainLedger ledger({
            {"alice", 100000},
            {"bob", 50000},
            {"carol", 0}
        });

        vector<string> lines;
        string line;

        while (getline(cin, line)) {
            if (!line.empty()) {
                lines.push_back(line);
            }
        }

        if (lines.empty()) {
            lines = {
                "alice,bob,10000,1765500000",
                "bob,carol,2500,1765500100"
            };
        }

        for (size_t i = 0; i < lines.size(); ++i) {
            try {
                stringstream ss(lines[i]);
                vector<string> fields;
                string field;

                while (getline(ss, field, ',')) {
                    fields.push_back(field);
                }

                if (fields.size() != 4) {
                    throw invalid_argument("Expected four fields.");
                }

                string sender = fields[0];
                string recipient = fields[1];

                int64_t amount = stoll(fields[2]);
                int64_t timestamp = stoll(fields[3]);

                Transaction tx = ledger.transfer(
                    sender,
                    recipient,
                    amount,
                    timestamp
                );

                cout << "ACCEPTED: Transaction #" << tx.id
                     << " Hash=" << tx.transactionHash << '\n';

            } catch (const exception& e) {
                cerr << "REJECTED: Line " << i + 1
                     << ": " << e.what() << '\n';
            }
        }

        ledger.print();

        if (!ledger.verifyChain()) {
            cerr << "SECURITY ERROR: Chain verification failed.\n";
            return 1;
        }

    } catch (const exception& e) {
        cerr << "FATAL ERROR: " << e.what() << '\n';
        return 1;
    }

    return 0;
}
