// Day 118: cumulative-work fork-choice teaching model with finality guard.
// Build: g++ -std=c++17 -O2 day_118_forks_finality_and_blockchain_security.cpp -o fork_lab

#include <iostream>
#include <stdexcept>
#include <string>
using namespace std;

struct Fork {
    string id;
    int commonAncestorHeight;
    int tipHeight;
    long long cumulativeWork;
};
class ForkChoice {
    int finalizedHeight;
    Fork current;
public:
    ForkChoice(int finalized, Fork selected) : finalizedHeight(finalized), current(selected) {
        if (finalized < 0) throw invalid_argument("Invalid finalized height.");
    }
    bool consider(const Fork& candidate, string& reason) {
        if (candidate.id.empty() || candidate.cumulativeWork < 0 ||
            candidate.tipHeight < candidate.commonAncestorHeight) {
            reason = "malformed candidate"; return false;
        }
        if (candidate.commonAncestorHeight < finalizedHeight) {
            reason = "candidate conflicts with finality"; return false;
        }
        if (candidate.cumulativeWork <= current.cumulativeWork) {
            reason = "candidate is not preferred"; return false;
        }
        current = candidate; reason = "candidate selected"; return true;
    }
    const Fork& selected() const { return current; }
};
int main() {
    ForkChoice choice(5, {"branch-A",5,8,100});
    string reason;
    cout << boolalpha << "branch_B=" << choice.consider({"branch-B",5,9,125}, reason)
         << " (" << reason << ")\n";
    cout << "branch_C=" << choice.consider({"branch-C",4,12,999}, reason)
         << " (" << reason << ")\n";
    cout << "selected=" << choice.selected().id << "\n";
}
