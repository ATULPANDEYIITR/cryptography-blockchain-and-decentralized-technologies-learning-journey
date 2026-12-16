#include <openssl/evp.h>

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

using Hash = vector<unsigned char>;

class MerkleTree {
private:
    vector<string> leaves;
    vector<vector<Hash>> levels;
    Hash root;

    static Hash sha256(const Hash& input) {
        Hash digest(EVP_MAX_MD_SIZE);
        unsigned int digestLength = 0;

        EVP_MD_CTX* context = EVP_MD_CTX_new();

        if (context == nullptr) {
            throw runtime_error("Unable to create hash context.");
        }

        bool success =
            EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
            EVP_DigestUpdate(context, input.data(), input.size()) == 1 &&
            EVP_DigestFinal_ex(
                context,
                digest.data(),
                &digestLength
            ) == 1;

        EVP_MD_CTX_free(context);

        if (!success || digestLength != 32) {
            throw runtime_error("SHA-256 computation failed.");
        }

        digest.resize(digestLength);
        return digest;
    }

    static Hash hashLeaf(const string& data) {
        Hash input = {0x00};
        input.insert(input.end(), data.begin(), data.end());
        return sha256(input);
    }

    static Hash hashNode(const Hash& left, const Hash& right) {
        if (left.size() != 32 || right.size() != 32) {
            throw invalid_argument("Invalid child hash length.");
        }

        Hash input = {0x01};
        input.insert(input.end(), left.begin(), left.end());
        input.insert(input.end(), right.begin(), right.end());

        return sha256(input);
    }

    static Hash emptyRoot() {
        return sha256(Hash{0x02});
    }

    static string toHex(const Hash& hash) {
        ostringstream output;

        output << hex << setfill('0');

        for (unsigned char byte : hash) {
            output << setw(2) << static_cast<int>(byte);
        }

        return output.str();
    }

    static Hash fromHex(const string& hexString) {
        if (hexString.size() != 64) {
            throw invalid_argument("Hash must contain 64 hexadecimal characters.");
        }

        Hash result;
        result.reserve(32);

        for (size_t i = 0; i < hexString.size(); i += 2) {
            unsigned int value;

            istringstream input(hexString.substr(i, 2));

            if (!(input >> hex >> value) || value > 255) {
                throw invalid_argument("Invalid hexadecimal hash.");
            }

            result.push_back(static_cast<unsigned char>(value));
        }

        return result;
    }

public:
    struct ProofStep {
        string sibling;
        bool siblingIsLeft;
    };

    explicit MerkleTree(const vector<string>& inputLeaves)
        : leaves(inputLeaves) {

        if (leaves.empty()) {
            root = emptyRoot();
            return;
        }

        vector<Hash> firstLevel;

        for (const string& leaf : leaves) {
            firstLevel.push_back(hashLeaf(leaf));
        }

        levels.push_back(firstLevel);

        while (levels.back().size() > 1) {
            const vector<Hash>& current = levels.back();
            vector<Hash> next;

            for (size_t i = 0; i < current.size(); i += 2) {
                const Hash& left = current[i];

                const Hash& right =
                    (i + 1 < current.size())
                    ? current[i + 1]
                    : current[i];

                next.push_back(hashNode(left, right));
            }

            levels.push_back(move(next));
        }

        root = levels.back()[0];
    }

    string getRoot() const {
        return toHex(root);
    }

    vector<ProofStep> getProof(size_t index) const {
        if (index >= leaves.size()) {
            throw out_of_range("Leaf index out of range.");
        }

        vector<ProofStep> proof;
        size_t position = index;

        for (size_t level = 0; level + 1 < levels.size(); ++level) {
            const auto& current = levels[level];

            size_t siblingIndex = position ^ 1;

            if (siblingIndex >= current.size()) {
                siblingIndex = position;
            }

            proof.push_back({
                toHex(current[siblingIndex]),
                siblingIndex < position
            });

            position /= 2;
        }

        return proof;
    }

    static bool verify(
        const string& data,
        const vector<ProofStep>& proof,
        const string& expectedRoot
    ) {
        try {
            Hash current = hashLeaf(data);

            for (const auto& step : proof) {
                Hash sibling = fromHex(step.sibling);

                current = step.siblingIsLeft
                    ? hashNode(sibling, current)
                    : hashNode(current, sibling);
            }

            Hash expected = fromHex(expectedRoot);

            return current == expected;
        } catch (...) {
            return false;
        }
    }
};

int main(int argc, char* argv[]) {
    try {
        vector<string> leaves;
        int proofIndex = -1;

        for (int i = 1; i < argc; ++i) {
            string argument = argv[i];

            if (argument == "--proof") {
                if (i + 1 >= argc) {
                    throw invalid_argument(
                        "--proof requires an index."
                    );
                }

                string value = argv[++i];

                size_t consumed = 0;
                unsigned long long parsed = stoull(value, &consumed);

                if (consumed != value.size() ||
                    parsed > static_cast<unsigned long long>(2147483647)) {
                    throw invalid_argument("Invalid proof index.");
                }

                proofIndex = static_cast<int>(parsed);
            } else {
                leaves.push_back(argument);
            }
        }

        if (leaves.empty()) {
            string line;

            while (getline(cin, line)) {
                leaves.push_back(line);
            }
        }

        MerkleTree tree(leaves);

        cout << "{\n";
        cout << "  \"leaf_count\": " << leaves.size() << ",\n";
        cout << "  \"root\": \"" << tree.getRoot() << "\",\n";
        cout << "  \"empty\": "
             << (leaves.empty() ? "true" : "false");

        if (proofIndex >= 0) {
            auto proof = tree.getProof(
                static_cast<size_t>(proofIndex)
            );

            cout << ",\n  \"proof_index\": " << proofIndex;
            cout << ",\n  \"leaf\": \"" << leaves[proofIndex] << "\"";
            cout << ",\n  \"proof\": [";

            for (size_t i = 0; i < proof.size(); ++i) {
                cout << (i == 0 ? "\n" : ",\n");

                cout << "    {\"sibling\": \""
                     << proof[i].sibling
                     << "\", \"sibling_is_left\": "
                     << (proof[i].siblingIsLeft ? "true" : "false")
                     << "}";
            }

            cout << "\n  ]";

            cout << ",\n  \"verified\": "
                 << (MerkleTree::verify(
                         leaves[proofIndex],
                         proof,
                         tree.getRoot()
                     ) ? "true" : "false");
        }

        bool allVerified = true;

        for (size_t i = 0; i < leaves.size(); ++i) {
            if (!MerkleTree::verify(
                    leaves[i],
                    tree.getProof(i),
                    tree.getRoot()
                )) {
                allVerified = false;
                break;
            }
        }

        cout << ",\n  \"all_leaves_verified\": "
             << (allVerified ? "true" : "false");

        cout << "\n}\n";

    } catch (const exception& error) {
        cerr << "Error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
