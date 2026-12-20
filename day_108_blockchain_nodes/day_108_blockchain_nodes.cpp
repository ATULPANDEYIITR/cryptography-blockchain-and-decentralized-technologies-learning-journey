// C++17 educational blockchain-node network.
// Build: g++ -std=c++17 -O2 day_108_blockchain_nodes.cpp -lcrypto -o blockchain_nodes

#include <openssl/sha.h>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

string sha256(const string& input) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.data()),
           input.size(), digest);
    ostringstream out;
    out << hex << setfill('0');
    for (unsigned char byte : digest) out << setw(2) << (int)byte;
    return out.str();
}

struct Block {
    int height;
    string previousHash;
    string data;
    string hash;

    static Block create(int height, const string& previous, const string& data) {
        if (height < 0) throw invalid_argument("Block height cannot be negative.");
        string canonical = to_string(height) + "|" + previous + "|" + data;
        return {height, previous, data, sha256(canonical)};
    }
};

class Node {
public:
    string id;
    vector<Block> chain;
    set<string> peers;

    Node(const string& nodeId, const Block& genesis) : id(nodeId), chain{genesis} {
        if (id.empty() || genesis.height != 0)
            throw invalid_argument("Invalid node or genesis block.");
    }

    const Block& tip() const { return chain.back(); }

    bool accept(const Block& candidate) {
        const Block& current = tip();
        if (candidate.height != current.height + 1) return false;
        if (candidate.previousHash != current.hash) return false;
        if (candidate.hash != sha256(to_string(candidate.height) + "|" +
                                     candidate.previousHash + "|" + candidate.data))
            return false;
        chain.push_back(candidate);
        return true;
    }

    bool valid() const {
        if (chain.empty()) return false;
        for (size_t i = 0; i < chain.size(); ++i) {
            const Block& block = chain[i];
            if (block.hash != sha256(to_string(block.height) + "|" +
                                     block.previousHash + "|" + block.data))
                return false;
            if (i == 0) {
                if (block.height != 0 || block.previousHash != string(64, '0'))
                    return false;
            } else if (block.height != chain[i - 1].height + 1 ||
                       block.previousHash != chain[i - 1].hash) {
                return false;
            }
        }
        return true;
    }
};

class Network {
    map<string, Node*> nodes;
public:
    void add(Node& node) {
        if (nodes.count(node.id)) throw invalid_argument("Duplicate node id.");
        nodes[node.id] = &node;
    }

    void connect(const string& a, const string& b) {
        if (a == b) throw invalid_argument("Self-peering is not allowed.");
        if (!nodes.count(a) || !nodes.count(b))
            throw invalid_argument("Unknown peer.");
        nodes[a]->peers.insert(b);
        nodes[b]->peers.insert(a);
    }

    map<string, bool> relay(const string& sender, const Block& block) {
        if (!nodes.count(sender)) throw invalid_argument("Unknown sender.");
        map<string, bool> results;
        for (const string& peer : nodes[sender]->peers)
            results[peer] = nodes[peer]->accept(block);
        return results;
    }
};

int main() {
    try {
        const Block genesis = Block::create(0, string(64, '0'), "genesis");
        Node a("node-A", genesis), b("node-B", genesis), c("node-C", genesis);
        Network network;
        network.add(a); network.add(b); network.add(c);
        network.connect("node-A", "node-B");
        network.connect("node-A", "node-C");

        const Block next = Block::create(1, genesis.hash, "transaction batch 001");
        const bool accepted = a.accept(next);
        const auto relayed = accepted ? network.relay("node-A", next)
                                      : map<string, bool>{};

        cout << boolalpha << "sender_accepted=" << accepted << "\n";
        for (const auto& [peer, result] : relayed)
            cout << peer << "_accepted=" << result << "\n";
        cout << "heights=" << a.tip().height << "," << b.tip().height
             << "," << c.tip().height << "\n";
        cout << "chains_valid=" << (a.valid() && b.valid() && c.valid()) << "\n";
    } catch (const exception& error) {
        cerr << "Error: " << error.what() << "\n";
        return 1;
    }
    return 0;
}
