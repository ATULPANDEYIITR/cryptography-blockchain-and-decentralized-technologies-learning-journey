// Day 116: bounded proof-of-work search.
// Build: g++ -std=c++17 -O2 day_116_proof_of_work_and_mining.cpp -lcrypto -o pow_lab

#include <openssl/sha.h>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
using namespace std;

string sha256(const string& value) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(), digest);
    ostringstream out; out << hex << setfill('0');
    for (unsigned char b : digest) out << setw(2) << (int)b;
    return out.str();
}
string hashCandidate(const string& header, unsigned long long nonce) {
    if (header.empty()) throw invalid_argument("Header cannot be empty.");
    return sha256(header + "|" + to_string(nonce));
}
struct Proof { unsigned long long nonce; string digest; unsigned long long attempts; };
bool verify(const string& header, const Proof& proof, int difficulty) {
    if (difficulty < 0 || difficulty > 5) return false;
    string actual = hashCandidate(header, proof.nonce);
    return actual == proof.digest &&
           actual.substr(0, difficulty) == string(difficulty, '0');
}
Proof mine(const string& header, int difficulty, unsigned long long limit) {
    if (difficulty < 0 || difficulty > 5 || limit == 0)
        throw invalid_argument("Invalid difficulty or search limit.");
    for (unsigned long long nonce = 0; nonce < limit; ++nonce) {
        string digest = hashCandidate(header, nonce);
        if (digest.substr(0, difficulty) == string(difficulty, '0'))
            return {nonce, digest, nonce + 1};
    }
    throw runtime_error("Search limit exhausted.");
}
int main() {
    try {
        string header = "previous=000abc|merkle=123def|timestamp=1700000000";
        Proof proof = mine(header, 3, 2000000);
        cout << "nonce=" << proof.nonce << "\ndigest=" << proof.digest
             << "\nattempts=" << proof.attempts << "\n";
        cout << boolalpha << "valid=" << verify(header, proof, 3) << "\n";
        cout << "tamper_rejected=" << !verify(header + "|altered", proof, 3) << "\n";
    } catch (const exception& e) { cerr << e.what() << "\n"; return 1; }
}
