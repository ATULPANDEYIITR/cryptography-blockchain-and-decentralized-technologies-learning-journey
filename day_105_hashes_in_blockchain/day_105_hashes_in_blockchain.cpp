#include <algorithm>
#include <array>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/evp.h>

using namespace std;

constexpr size_t MAX_TRANSACTIONS = 1000;
const string GENESIS_PREVIOUS_HASH(64, '0');

string sha256(const unsigned char* data, size_t length) {
    EVP_MD_CTX* context = EVP_MD_CTX_new();

    if (context == nullptr) {
        throw runtime_error("Unable to create SHA-256 context.");
    }

    array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digestLength = 0;

    bool success =
        EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
        EVP_DigestUpdate(context, data, length) == 1 &&
        EVP_DigestFinal_ex(context, digest.data(), &digestLength) == 1;

    EVP_MD_CTX_free(context);

    if (!success || digestLength != 32) {
        throw runtime_error("SHA-256 calculation failed.");
    }

    ostringstream output;
    output << hex << setfill('0');

    for (unsigned int i = 0; i < digestLength; ++i) {
        output << setw(2) << static_cast<unsigned int>(digest[i]);
    }

    return output.str();
}

string sha256(const string& data) {
    return sha256(
        reinterpret_cast<const unsigned char*>(data.data()),
        data.size()
    );
}

vector<unsigned char> hexToBytes(const string& hexString) {
    if (hexString.size() % 2 != 0) {
        throw invalid_argument("Invalid hexadecimal string.");
    }

    vector<unsigned char> result;

    for (size_t i = 0; i < hexString.size(); i += 2) {
        unsigned int value = 0;
        istringstream input(hexString.substr(i, 2));

        input >> hex >> value;

        if (input.fail()) {
            throw invalid_argument("Invalid hexadecimal character.");
        }

        result.push_back(static_cast<unsigned char>(value));
    }

    return result;
}

string merkleRoot(const vector<string>& transactions) {
    if (transactions.empty()) {
        return sha256("");
    }

    vector<string> level;

    for (const auto& transaction : transactions) {
        level.push_back(sha256(transaction));
    }

    while (level.size() > 1) {
        if (level.size() % 2 != 0) {
            level.push_back(level.back());
        }

        vector<string> nextLevel;

        for (size_t i = 0; i < level.size(); i += 2) {
            vector<unsigned char> left = hexToBytes(level[i]);
            vector<unsigned char> right = hexToBytes(level[i + 1]);

            left.insert(left.end(), right.begin(), right.end());

            nextLevel.push_back(
                sha256(left.data(), left.size())
            );
        }

        level = move(nextLevel);
    }

    return level.front();
}

struct Block {
    size_t index;
    int64_t timestamp;
    vector<string> transactions;
    string previousHash;
    string root;
    uint64_t nonce;

    Block(
        size_t blockIndex,
        vector<string> blockTransactions,
        string previous
    )
        : index(blockIndex),
          timestamp(
              chrono::duration_cast<chrono::milliseconds>(
                  chrono::system_clock::now().time_since_epoch()
              ).count()
          ),
          transactions(move(blockTransactions)),
          previousHash(move(previous)),
          root(merkleRoot(transactions)),
          nonce(0) {}

    string calculateHash() const {
        ostringstream payload;

        payload << index << '|'
                << timestamp << '|'
                << previousHash << '|'
                << root << '|'
                << nonce << '|';

        for (const auto& transaction : transactions) {
            payload << transaction.size() << ':' << transaction;
        }

        return sha256(payload.str());
    }
};

class Blockchain {
private:
    vector<Block> chain;
    vector<string> hashes;

public:
    Blockchain() {
        Block genesis(
            0,
            {"Genesis Block"},
            GENESIS_PREVIOUS_HASH
        );

        hashes.push_back(genesis.calculateHash());
        chain.push_back(move(genesis));
    }

    void addBlock(const vector<string>& transactions) {
        if (transactions.empty()) {
            throw invalid_argument("Transactions cannot be empty.");
        }

        if (transactions.size() > MAX_TRANSACTIONS) {
            throw length_error("Maximum transaction limit exceeded.");
        }

        for (const auto& transaction : transactions) {
            if (transaction.empty() ||
                transaction.find_first_not_of(" \t\n\r") == string::npos) {
                throw invalid_argument("Empty transaction detected.");
            }
        }

        Block block(
            chain.size(),
            transactions,
            hashes.back()
        );

        hashes.push_back(block.calculateHash());
        chain.push_back(move(block));
    }

    pair<bool, string> verifyChain() const {
        if (chain.empty()) {
            return {false, "Blockchain is empty."};
        }

        for (size_t i = 0; i < chain.size(); ++i) {
            const Block& block = chain[i];

            if (block.index != i) {
                return {false, "Invalid block index."};
            }

            string expectedPrevious = i == 0
                ? GENESIS_PREVIOUS_HASH
                : hashes[i - 1];

            if (block.previousHash != expectedPrevious) {
                return {false, "Broken chain link at block " +
                               to_string(i)};
            }

            if (block.root != merkleRoot(block.transactions)) {
                return {false, "Invalid Merkle root at block " +
                               to_string(i)};
            }

            if (block.calculateHash() != hashes[i]) {
                return {false, "Block modified at index " +
                               to_string(i)};
            }
        }

        return {true, "Blockchain integrity verified."};
    }

    void tamperWithBlock(size_t index, const string& transaction) {
        if (index >= chain.size()) {
            throw out_of_range("Invalid block index.");
        }

        if (transaction.empty()) {
            throw invalid_argument("Transaction cannot be empty.");
        }

        chain[index].transactions[0] = transaction;
        chain[index].root = merkleRoot(
            chain[index].transactions
        );
    }

    void display() const {
        for (size_t i = 0; i < chain.size(); ++i) {
            const Block& block = chain[i];

            cout << "\nBlock: " << block.index
                 << "\nTimestamp: " << block.timestamp
                 << "\nPrevious Hash: " << block.previousHash
                 << "\nMerkle Root: " << block.root
                 << "\nHash: " << hashes[i]
                 << "\nTransactions:\n";

            for (const auto& transaction : block.transactions) {
                cout << "  - " << transaction << '\n';
            }
        }
    }
};

int main() {
    try {
        Blockchain blockchain;

        blockchain.addBlock({
            "Alice sends 10 coins to Bob",
            "Bob sends 3 coins to Charlie"
        });

        blockchain.addBlock({
            "Charlie sends 2 coins to David",
            "David sends 1 coin to Eve"
        });

        cout << "BLOCKCHAIN\n";
        blockchain.display();

        auto result = blockchain.verifyChain();

        cout << "\nInitial verification: "
             << result.second << '\n';

        cout << "\nTAMPERING WITH BLOCK 1\n";

        blockchain.tamperWithBlock(
            1,
            "Alice sends 1000 coins to Mallory"
        );

        result = blockchain.verifyChain();

        cout << "Verification after tampering: "
             << result.second << '\n';

        return result.first ? 1 : 0;

    } catch (const exception& error) {
        cerr << "Error: " << error.what() << '\n';
        return 1;
    }
}
