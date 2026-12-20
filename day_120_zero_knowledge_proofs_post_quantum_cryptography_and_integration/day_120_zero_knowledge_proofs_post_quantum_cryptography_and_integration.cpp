// Day 120: toy Schnorr-style proof verification and PQC role inventory.
// Build: g++ -std=c++17 -O2 day_120_zero_knowledge_proofs_post_quantum_cryptography_and_integration.cpp -o zk_pqc_lab
// WARNING: p=23 and q=11 are classroom values and are cryptographically insecure.

#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
using namespace std;

using Integer = long long;
const Integer P = 23, Q = 11, G = 2;

Integer modPow(Integer base, Integer exponent, Integer modulus) {
    if (exponent < 0 || modulus <= 1) throw invalid_argument("Invalid modular power.");
    Integer result = 1;
    base %= modulus;
    while (exponent > 0) {
        if (exponent & 1) result = (result * base) % modulus;
        base = (base * base) % modulus;
        exponent >>= 1;
    }
    return result;
}
struct Proof {
    Integer publicValue;
    Integer commitment;
    Integer challenge;
    Integer response;
};
Proof createToyProof(Integer secret) {
    if (secret <= 0 || secret >= Q) throw invalid_argument("Secret outside scalar range.");
    if (modPow(G, Q, P) != 1) throw logic_error("Unexpected subgroup order.");
    random_device rd;
    mt19937 generator(rd());
    uniform_int_distribution<Integer> nonceDistribution(1, Q - 1);
    uniform_int_distribution<Integer> challengeDistribution(0, Q - 1);
    Integer nonce = nonceDistribution(generator);
    Integer challenge = challengeDistribution(generator);
    Integer publicValue = modPow(G, secret, P);
    Integer commitment = modPow(G, nonce, P);
    Integer response = (nonce + challenge * secret) % Q;
    return {publicValue, commitment, challenge, response};
}
bool verify(const Proof& proof) {
    if (proof.publicValue <= 0 || proof.publicValue >= P ||
        proof.commitment <= 0 || proof.commitment >= P ||
        proof.challenge < 0 || proof.challenge >= Q ||
        proof.response < 0 || proof.response >= Q) return false;
    Integer left = modPow(G, proof.response, P);
    Integer right = (proof.commitment *
        modPow(proof.publicValue, proof.challenge, P)) % P;
    return left == right;
}
int main() {
    try {
        Proof proof = createToyProof(7);
        cout << "public_value=" << proof.publicValue
             << " commitment=" << proof.commitment
             << " challenge=" << proof.challenge
             << " response=" << proof.response << "\n";
        cout << boolalpha << "proof_verifies=" << verify(proof) << "\n";
        Proof altered = proof;
        altered.response = (altered.response + 1) % Q;
        cout << "altered_response_rejected=" << !verify(altered) << "\n";
        cout << "PQC roles: FIPS 203 ML-KEM (KEM); FIPS 204 ML-DSA (signature); "
             << "FIPS 205 SLH-DSA (hash-based signature).\n";
        cout << "WARNING: tiny group parameters are not secure.\n";
    } catch (const exception& error) {
        cerr << error.what() << "\n";
        return 1;
    }
}
