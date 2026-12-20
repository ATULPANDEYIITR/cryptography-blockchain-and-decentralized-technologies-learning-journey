// Day 117: stake-weighted validator selection simulator.
// Build: g++ -std=c++17 -O2 day_117_proof_of_stake_staking_and_validators.cpp -o pos_lab
// std::mt19937 is used for demonstration only, not protocol-grade randomness.

#include <algorithm>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>
using namespace std;

struct Validator { string id; long long stake; bool active; };
class ValidatorSet {
    vector<Validator> validators;
    long long minimumStake;
public:
    ValidatorSet(vector<Validator> values, long long minimum)
        : validators(move(values)), minimumStake(minimum) {
        if (minimum <= 0) throw invalid_argument("Minimum stake must be positive.");
        for (size_t i = 0; i < validators.size(); ++i) {
            if (validators[i].id.empty() || validators[i].stake < 0)
                throw invalid_argument("Invalid validator.");
            for (size_t j = i + 1; j < validators.size(); ++j)
                if (validators[i].id == validators[j].id)
                    throw invalid_argument("Duplicate validator.");
        }
    }
    vector<Validator> eligible() const {
        vector<Validator> result;
        for (const auto& v : validators)
            if (v.active && v.stake >= minimumStake) result.push_back(v);
        return result;
    }
    string selectProposer() const {
        auto candidates = eligible();
        long long total = 0;
        for (const auto& v : candidates) total += v.stake;
        if (total <= 0) throw runtime_error("No eligible stake.");
        random_device rd; mt19937_64 generator(rd());
        uniform_int_distribution<long long> distribution(0, total - 1);
        long long ticket = distribution(generator), cumulative = 0;
        for (const auto& v : candidates) {
            cumulative += v.stake;
            if (ticket < cumulative) return v.id;
        }
        throw logic_error("Weighted selection invariant failed.");
    }
    void slash(const string& id, long long amount) {
        if (amount < 0) throw invalid_argument("Penalty cannot be negative.");
        auto it = find_if(validators.begin(), validators.end(),
                          [&](const Validator& v){ return v.id == id; });
        if (it == validators.end()) throw invalid_argument("Unknown validator.");
        it->stake = max(0LL, it->stake - amount);
    }
    const vector<Validator>& all() const { return validators; }
};
int main() {
    try {
        ValidatorSet set({{"A",60000,true},{"B",30000,true},
                          {"C",5000,true},{"D",90000,false}}, 10000);
        cout << "selected_proposer=" << set.selectProposer() << "\n";
        set.slash("B", 2000);
        for (const auto& v : set.all())
            cout << v.id << "_stake=" << v.stake << "\n";
    } catch (const exception& e) { cerr << e.what() << "\n"; return 1; }
}
