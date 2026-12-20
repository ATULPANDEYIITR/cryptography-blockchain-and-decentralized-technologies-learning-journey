// Day 110: Base58Check-style address encoding using OpenSSL SHA-256.
// Build: g++ -std=c++17 -O2 day_110_blockchain_addresses_and_keys.cpp -lcrypto -o address_lab

#include <openssl/sha.h>
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;
const string ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

vector<unsigned char> sha256(const vector<unsigned char>& input) {
    vector<unsigned char> output(SHA256_DIGEST_LENGTH);
    SHA256(input.data(), input.size(), output.data());
    return output;
}
vector<unsigned char> checksum(const vector<unsigned char>& input) {
    auto first = sha256(input);
    auto second = sha256(first);
    return vector<unsigned char>(second.begin(), second.begin() + 4);
}
string base58Encode(const vector<unsigned char>& bytes) {
    if (bytes.empty()) throw invalid_argument("Cannot encode empty data.");
    size_t zeroes = 0;
    while (zeroes < bytes.size() && bytes[zeroes] == 0) ++zeroes;
    vector<unsigned char> digits;
    for (size_t i = zeroes; i < bytes.size(); ++i) {
        int carry = bytes[i];
        for (auto& digit : digits) {
            carry += digit * 256;
            digit = carry % 58;
            carry /= 58;
        }
        while (carry) { digits.push_back(carry % 58); carry /= 58; }
    }
    string result(zeroes, '1');
    for (auto it = digits.rbegin(); it != digits.rend(); ++it)
        result += ALPHABET[*it];
    return result;
}
vector<unsigned char> base58Decode(const string& text) {
    if (text.empty()) throw invalid_argument("Address cannot be empty.");
    size_t zeroes = 0;
    while (zeroes < text.size() && text[zeroes] == '1') ++zeroes;
    vector<unsigned char> bytes;
    for (char c : text) {
        size_t digit = ALPHABET.find(c);
        if (digit == string::npos) throw invalid_argument("Invalid Base58 character.");
        int carry = static_cast<int>(digit);
        for (auto& byte : bytes) {
            carry += byte * 58;
            byte = carry & 0xff;
            carry >>= 8;
        }
        while (carry) { bytes.push_back(carry & 0xff); carry >>= 8; }
    }
    reverse(bytes.begin(), bytes.end());
    vector<unsigned char> result(zeroes, 0);
    result.insert(result.end(), bytes.begin(), bytes.end());
    return result;
}
string encodeAddress(unsigned char version, const vector<unsigned char>& payload) {
    if (payload.size() != 20) throw invalid_argument("Payload must be 20 bytes.");
    vector<unsigned char> body{version};
    body.insert(body.end(), payload.begin(), payload.end());
    auto check = checksum(body);
    body.insert(body.end(), check.begin(), check.end());
    return base58Encode(body);
}
bool verifyAddress(const string& address) {
    auto decoded = base58Decode(address);
    if (decoded.size() != 25) return false;
    vector<unsigned char> body(decoded.begin(), decoded.end() - 4);
    vector<unsigned char> supplied(decoded.end() - 4, decoded.end());
    return checksum(body) == supplied;
}
int main() {
    try {
        vector<unsigned char> payload(20, 0x11);
        string address = encodeAddress(0x6f, payload);
        cout << "address=" << address << "\n";
        cout << boolalpha << "checksum_valid=" << verifyAddress(address) << "\n";
    } catch (const exception& error) {
        cerr << "Error: " << error.what() << "\n"; return 1;
    }
}
