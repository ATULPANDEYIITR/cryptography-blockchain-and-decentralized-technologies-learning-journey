// Day 109: watch-only wallet metadata model.
// Build: g++ -std=c++17 -O2 day_109_wallets.cpp -lcrypto -o wallets

#include <openssl/sha.h>
#include <iomanip>
#include <iostream>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>

using namespace std;

string sha256Hex(const string& bytes) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), hash);
    ostringstream out;
    out << hex << setfill('0');
    for (unsigned char value : hash) out << setw(2) << (int)value;
    return out.str();
}

struct WatchOnlyWallet {
    string walletId;
    string network;
    string publicKeyHex;
    string fingerprint;
    bool canSign = false;
};

string decodeHex(const string& hexValue) {
    if (hexValue.size() < 64 || hexValue.size() % 2 != 0 ||
        !regex_match(hexValue, regex("[0-9a-fA-F]+")))
        throw invalid_argument("Public key must be valid hexadecimal of at least 32 bytes.");
    string bytes;
    for (size_t i = 0; i < hexValue.size(); i += 2)
        bytes.push_back(static_cast<char>(stoi(hexValue.substr(i, 2), nullptr, 16)));
    return bytes;
}

WatchOnlyWallet createWallet(const string& id, const string& network,
                             const string& publicKeyHex) {
    if (id.empty()) throw invalid_argument("Wallet identifier is required.");
    if (network != "mainnet" && network != "testnet" && network != "regtest")
        throw invalid_argument("Unsupported network label.");
    string bytes = decodeHex(publicKeyHex);
    return {id, network, publicKeyHex, sha256Hex(bytes).substr(0, 24), false};
}

int main() {
    try {
        auto wallet = createWallet("wallet-demo-01", "testnet",
                                   "04" + string(64, '1'));
        cout << "wallet_id=" << wallet.walletId << "\n"
             << "network=" << wallet.network << "\n"
             << "fingerprint=" << wallet.fingerprint << "\n"
             << boolalpha << "can_sign=" << wallet.canSign << "\n"
             << "private_key_stored=false\n";
    } catch (const exception& error) {
        cerr << "Error: " << error.what() << "\n";
        return 1;
    }
}
