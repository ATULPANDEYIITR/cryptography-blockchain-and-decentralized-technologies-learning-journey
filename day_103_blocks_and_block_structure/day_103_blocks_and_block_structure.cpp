#include <openssl/evp.h>

#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

class Block {
public:
    int index;
    long long timestamp;
    std::string data;
    std::string previousHash;
    std::uint64_t nonce;
    std::string hash;

    Block(
        int blockIndex,
        long long blockTimestamp,
        const std::string& blockData,
        const std::string& previous
    ) : index(blockIndex),
        timestamp(blockTimestamp),
        data(blockData),
        previousHash(previous),
        nonce(0) {}

    std::string calculateHash() const {
        std::ostringstream payload;

        payload << index << '|'
                << timestamp << '|'
                << data.size() << ':'
                << data << '|'
                << previousHash << '|'
                << nonce;

        std::string input = payload.str();

        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int digestLength = 0;

        EVP_MD_CTX* context = EVP_MD_CTX_new();

        if (context == nullptr) {
            throw std::runtime_error("Unable to create hash context.");
        }

        bool success =
            EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
            EVP_DigestUpdate(context, input.data(), input.size()) == 1 &&
            EVP_DigestFinal_ex(context, digest, &digestLength) == 1;

        EVP_MD_CTX_free(context);

        if (!success) {
            throw std::runtime_error("SHA-256 calculation failed.");
        }

        std::ostringstream output;

        for (unsigned int i = 0; i < digestLength; ++i) {
            output << std::hex
                   << std::setw(2)
                   << std::setfill('0')
                   << static_cast<int>(digest[i]);
        }

        return output.str();
    }

    void mine(int difficulty) {
        const std::string target(difficulty, '0');

        while (true) {
            hash = calculateHash();

            if (hash.compare(0, difficulty, target) == 0) {
                break;
            }

            if (nonce == UINT64_MAX) {
                throw std::overflow_error("Nonce limit reached.");
            }

            ++nonce;
        }
    }
};

class Blockchain {
private:
    int difficulty;
    std::vector<Block> chain;

    static long long currentTimestamp() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count();
    }

    Block createGenesisBlock() {
        Block genesis(
            0,
            currentTimestamp(),
            "Genesis Block",
            "0"
        );

        genesis.mine(difficulty);
        return genesis;
    }

public:
    explicit Blockchain(int miningDifficulty = 3)
        : difficulty(miningDifficulty) {

        if (difficulty < 1 || difficulty > 5) {
            throw std::invalid_argument(
                "Difficulty must be between 1 and 5."
            );
        }

        chain.push_back(createGenesisBlock());
    }

    void addBlock(const std::string& data) {
        if (data.empty()) {
            throw std::invalid_argument("Block data cannot be empty.");
        }

        const Block& previous = chain.back();

        Block block(
            previous.index + 1,
            currentTimestamp(),
            data,
            previous.hash
        );

        block.mine(difficulty);
        chain.push_back(block);
    }

    bool validate() const {
        if (chain.empty()) {
            return false;
        }

        const std::string target(difficulty, '0');

        for (std::size_t i = 0; i < chain.size(); ++i) {
            const Block& current = chain[i];

            if (current.index != static_cast<int>(i)) {
                return false;
            }

            if (current.hash != current.calculateHash()) {
                return false;
            }

            if (current.hash.compare(0, difficulty, target) != 0) {
                return false;
            }

            if (i == 0) {
                if (current.previousHash != "0") {
                    return false;
                }
            } else {
                const Block& previous = chain[i - 1];

                if (current.previousHash != previous.hash) {
                    return false;
                }

                if (current.timestamp < previous.timestamp) {
                    return false;
                }
            }
        }

        return true;
    }

    void display() const {
        for (const Block& block : chain) {
            std::cout
                << "\nBlock: " << block.index
                << "\nTimestamp: " << block.timestamp
                << "\nData: " << block.data
                << "\nPrevious Hash: " << block.previousHash
                << "\nNonce: " << block.nonce
                << "\nHash: " << block.hash
                << "\n";
        }
    }

    void tamperBlock(std::size_t index, const std::string& newData) {
        if (index >= chain.size()) {
            throw std::out_of_range("Invalid block index.");
        }

        chain[index].data = newData;
    }
};

int main() {
    try {
        Blockchain blockchain(3);

        blockchain.addBlock("Alice -> Bob: 100");
        blockchain.addBlock("Bob -> Charlie: 40");
        blockchain.addBlock("Charlie -> David: 15");

        std::cout << "BLOCKCHAIN STRUCTURE\n";
        std::cout << "====================\n";

        blockchain.display();

        std::cout << "\nCHAIN VALIDATION\n";
        std::cout << "================\n";

        std::cout << std::boolalpha
                  << "Valid: " << blockchain.validate() << '\n';

        std::cout << "\nTAMPERING TEST\n";
        std::cout << "==============\n";

        blockchain.tamperBlock(1, "Alice -> Bob: 9999");

        std::cout << "Valid after modification: "
                  << blockchain.validate() << '\n';

    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
