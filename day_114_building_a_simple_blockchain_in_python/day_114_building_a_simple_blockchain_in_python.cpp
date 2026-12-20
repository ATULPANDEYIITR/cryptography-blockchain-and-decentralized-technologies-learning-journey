// Day 114: educational blockchain with toy proof of work.
// Build: g++ -std=c++17 -O2 day_114_building_a_simple_blockchain_in_python.cpp -lcrypto -o simple_chain

#include <openssl/sha.h>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
using namespace std;

string sha256(const string& data) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(data.data()), data.size(), hash);
    ostringstream out; out << hex << setfill('0');
    for (unsigned char b : hash) out << setw(2) << (int)b;
    return out.str();
}
struct Block {
    int index; long long timestamp; vector<string> transactions;
    string previousHash; unsigned long long nonce = 0; string hash;
    string calculate() const {
        string body = to_string(index) + "|" + to_string(timestamp) + "|" +
                      previousHash + "|" + to_string(nonce);
        for (const auto& tx : transactions) body += "|" + to_string(tx.size()) + ":" + tx;
        return sha256(body);
    }
    void mine(int difficulty) {
        if (difficulty < 0 || difficulty > 4) throw invalid_argument("Difficulty out of range.");
        string target(difficulty, '0');
        do { hash = calculate(); ++nonce; } while (hash.substr(0, difficulty) != target);
        --nonce;
    }
};
class Blockchain {
    int difficulty;
public:
    vector<Block> chain;
    explicit Blockchain(int d) : difficulty(d) {
        Block genesis{0, time(nullptr), {"genesis"}, string(64, '0')};
        genesis.mine(0); chain.push_back(genesis);
    }
    void add(const vector<string>& transactions) {
        if (transactions.empty()) throw invalid_argument("Block requires transactions.");
        const Block& parent = chain.back();
        Block b{static_cast<int>(chain.size()), time(nullptr), transactions,
                parent.hash};
        b.mine(difficulty); chain.push_back(b);
    }
    bool valid() const {
        for (size_t i = 0; i < chain.size(); ++i) {
            const auto& b = chain[i];
            if (b.index != static_cast<int>(i) || b.calculate() != b.hash) return false;
            if (i == 0) {
                if (b.previousHash != string(64, '0')) return false;
            } else if (b.previousHash != chain[i-1].hash ||
                       b.hash.substr(0, difficulty) != string(difficulty, '0')) return false;
        }
        return true;
    }
};
int main() {
    Blockchain chain(2);
    chain.add({"Alice pays Bob 10 units", "Carol pays Dan 4 units"});
    chain.add({"Bob pays Erin 3 units"});
    cout << boolalpha << "chain_valid=" << chain.valid() << "\n";
    chain.chain[1].transactions[0] = "tampered transaction";
    cout << "tampering_detected=" << !chain.valid() << "\n";
}
