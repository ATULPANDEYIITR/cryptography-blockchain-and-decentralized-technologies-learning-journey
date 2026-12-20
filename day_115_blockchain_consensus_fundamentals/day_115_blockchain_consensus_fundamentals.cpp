// Day 115: quorum sizing and simplified committee voting.
// Build: g++ -std=c++17 -O2 day_115_blockchain_consensus_fundamentals.cpp -o consensus_lab

#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
using namespace std;

class Committee {
    set<string> members;
    int f;
public:
    Committee(set<string> voters, int faults) : members(move(voters)), f(faults) {
        if (members.empty() || f < 0 ||
            static_cast<int>(members.size()) < 3 * f + 1)
            throw invalid_argument("Committee must satisfy n >= 3f + 1.");
    }
    int quorum() const { return 2 * f + 1; }
    string decide(const vector<pair<string,string>>& votes) const {
        set<string> used;
        map<string,int> counts;
        for (const auto& vote : votes) {
            if (!members.count(vote.first)) throw invalid_argument("Unknown voter.");
            if (!used.insert(vote.first).second) throw invalid_argument("Duplicate voter.");
            ++counts[vote.second];
        }
        string winner;
        for (const auto& item : counts) {
            if (item.second >= quorum()) {
                if (!winner.empty()) return "";
                winner = item.first;
            }
        }
        return winner;
    }
};
int main() {
    try {
        Committee committee({"V1","V2","V3","V4"}, 1);
        vector<pair<string,string>> votes = {
            {"V1","block-42"},{"V2","block-42"},{"V3","block-42"},{"V4","block-41"}
        };
        cout << "quorum=" << committee.quorum() << "\n";
        cout << "decision=" << committee.decide(votes) << "\n";
        votes.pop_back(); votes.pop_back();
        cout << "two_vote_decision=" << committee.decide(votes) << "\n";
    } catch (const exception& e) { cerr << e.what() << "\n"; return 1; }
}
