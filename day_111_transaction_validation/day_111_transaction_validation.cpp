// Day 111: simplified UTXO transaction validation.
// Build: g++ -std=c++17 -O2 day_111_transaction_validation.cpp -o tx_validation

#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>
using namespace std;

struct Output { string owner; long long amount; };
struct Transaction {
    string id;
    vector<string> inputs; // "transaction_id:index"
    vector<Output> outputs;
    long long fee;
};

class Ledger {
    map<string, Output> utxos;
    set<string> spent;
public:
    explicit Ledger(map<string, Output> initial) : utxos(move(initial)) {}

    bool validateAndApply(const Transaction& tx) {
        if (tx.id.empty() || tx.inputs.empty() || tx.outputs.empty() || tx.fee < 0)
            return false;
        set<string> uniqueInputs(tx.inputs.begin(), tx.inputs.end());
        if (uniqueInputs.size() != tx.inputs.size()) return false;

        long long totalIn = 0, totalOut = 0;
        for (const string& input : tx.inputs) {
            if (spent.count(input) || !utxos.count(input)) return false;
            if (totalIn > 9'000'000'000'000'000LL - utxos.at(input).amount) return false;
            totalIn += utxos.at(input).amount;
        }
        for (const auto& output : tx.outputs) {
            if (output.owner.empty() || output.amount <= 0) return false;
            if (totalOut > 9'000'000'000'000'000LL - output.amount) return false;
            totalOut += output.amount;
        }
        if (totalIn != totalOut + tx.fee) return false;

        // Apply only after every validation check has passed.
        for (const string& input : tx.inputs) {
            spent.insert(input);
            utxos.erase(input);
        }
        for (size_t i = 0; i < tx.outputs.size(); ++i)
            utxos[tx.id + ":" + to_string(i)] = tx.outputs[i];
        return true;
    }
};

int main() {
    Ledger ledger({
        {"funding-tx:0", {"Alice", 100000}},
        {"funding-tx:1", {"Alice", 50000}}
    });
    Transaction tx{"payment-001", {"funding-tx:0"},
                   {{"Bob", 60000}, {"Alice-change", 39000}}, 1000};
    cout << boolalpha << "accepted=" << ledger.validateAndApply(tx) << "\n";
    cout << "replay_rejected=" << !ledger.validateAndApply(tx) << "\n";
}
