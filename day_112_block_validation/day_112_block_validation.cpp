// Day 112: block validation lab using OpenSSL SHA-256.
// Build: g++ -std=c++17 -O2 day_112_block_validation.cpp -lcrypto -o block_validation

#include <openssl/sha.h>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
using namespace std;

string hashText(const string& text) {
    unsigned char output[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(text.data()), text.size(), output);
    ostringstream stream; stream << hex << setfill('0');
    for (unsigned char b : output) stream << setw(2) << (int)b;
    return stream.str();
}
string merkleRoot(const vector<string>& txs) {
    if (txs.empty()) return hashText("EMPTY");
    vector<string> level;
    for (const auto& tx : txs) level.push_back(hashText("LEAF|" + tx));
    while (level.size() > 1) {
        if (level.size() % 2) level.push_back(level.back());
        vector<string> next;
        for (size_t i = 0; i < level.size(); i += 2)
            next.push_back(hashText("NODE|" + level[i] + level[i + 1]));
        level = move(next);
    }
    return level.front();
}
struct Block {
    int height; string previous; long long timestamp;
    vector<string> transactions; string root; unsigned long long nonce; string hash;
};
string blockHash(const Block& b) {
    return hashText(to_string(b.height) + "|" + b.previous + "|" +
                    to_string(b.timestamp) + "|" + b.root + "|" + to_string(b.nonce));
}
bool validate(const Block& parent, const Block& b, int difficulty) {
    if (b.height != parent.height + 1 || b.previous != parent.hash ||
        b.timestamp <= parent.timestamp || b.transactions.empty() ||
        b.transactions.size() > 100 || b.root != merkleRoot(b.transactions))
        return false;
    string expected = blockHash(b);
    return expected == b.hash &&
           expected.substr(0, difficulty) == string(difficulty, '0');
}
int main() {
    Block genesis{0, string(64, '0'), time(nullptr) - 10, {"genesis"},
                  merkleRoot({"genesis"}), 0, "trusted-genesis"};
    Block candidate{1, genesis.hash, time(nullptr), {"tx-001", "tx-002"},
                    "", 0, ""};
    candidate.root = merkleRoot(candidate.transactions);
    do { candidate.hash = blockHash(candidate); ++candidate.nonce; }
    while (candidate.hash[0] != '0');
    --candidate.nonce;
    cout << boolalpha << "valid_block=" << validate(genesis, candidate, 1) << "\n";
    candidate.transactions[1] = "tampered";
    cout << "tampered_body_rejected=" << !validate(genesis, candidate, 1) << "\n";
}
