// Day 113: P2P gossip simulation.
// Build: g++ -std=c++17 -O2 day_113_peer_to_peer_blockchain_networks.cpp -lcrypto -o p2p_lab

#include <openssl/sha.h>
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <queue>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
using namespace std;

string hashText(const string& text) {
    unsigned char out[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(text.data()), text.size(), out);
    ostringstream s; s << hex << setfill('0');
    for (unsigned char b : out) s << setw(2) << (int)b;
    return s.str();
}
struct Message { string id, payload; int ttl; };
class P2PNetwork {
    map<string, set<string>> peers;
    map<string, set<string>> seen;
public:
    void addNode(const string& id) {
        if (id.empty() || peers.count(id)) throw invalid_argument("Duplicate node.");
        peers[id] = {}; seen[id] = {};
    }
    void connect(const string& a, const string& b) {
        if (a == b || !peers.count(a) || !peers.count(b))
            throw invalid_argument("Invalid peer connection.");
        peers[a].insert(b); peers[b].insert(a);
    }
    set<string> gossip(const string& origin, const Message& message) {
        if (!peers.count(origin)) throw invalid_argument("Unknown origin.");
        queue<pair<string, pair<Message, string>>> q;
        q.push({origin, {message, ""}});
        set<string> received;
        while (!q.empty()) {
            auto item = q.front(); q.pop();
            const string& node = item.first;
            Message current = item.second.first;
            const string sender = item.second.second;
            if (seen[node].count(current.id) || current.ttl < 0) continue;
            seen[node].insert(current.id); received.insert(node);
            if (current.ttl == 0) continue;
            for (const string& peer : peers[node]) {
                if (peer == sender) continue;
                q.push({peer, {{current.id, current.payload, current.ttl - 1}, node}});
            }
        }
        return received;
    }
};
int main() {
    P2PNetwork net;
    for (string id : {"A", "B", "C", "D", "E"}) net.addNode(id);
    for (auto edge : vector<pair<string,string>>{{"A","B"},{"A","C"},{"B","D"},{"C","D"},{"D","E"}})
        net.connect(edge.first, edge.second);
    Message message{hashText("A|new-block:height-42"), "new-block:height-42", 3};
    auto first = net.gossip("A", message);
    cout << "first_delivery=";
    for (const auto& id : first) cout << id << " ";
    cout << "\nduplicate_delivery_size=" << net.gossip("A", message).size() << "\n";
}
