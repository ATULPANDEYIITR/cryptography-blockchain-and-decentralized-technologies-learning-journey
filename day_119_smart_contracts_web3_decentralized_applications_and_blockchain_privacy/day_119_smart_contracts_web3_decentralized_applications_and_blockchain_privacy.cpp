// Day 119: escrow state-machine model.
// Build: g++ -std=c++17 -O2 day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.cpp -o escrow_lab

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace std;

enum class State { Created, Funded, Released, Refunded };
string stateName(State s) {
    switch (s) {
        case State::Created: return "CREATED";
        case State::Funded: return "FUNDED";
        case State::Released: return "RELEASED";
        case State::Refunded: return "REFUNDED";
    }
    return "UNKNOWN";
}
class Escrow {
    string id, buyer, seller, arbiter;
    long long amount;
    State state = State::Created;
    vector<string> events;
    void record(const string& action) {
        events.push_back(id + "|" + action + "|" + stateName(state));
    }
public:
    Escrow(string contractId, string b, string s, string a, long long value)
        : id(move(contractId)), buyer(move(b)), seller(move(s)),
          arbiter(move(a)), amount(value) {
        if (id.empty() || buyer.empty() || seller.empty() || arbiter.empty() ||
            buyer == seller || buyer == arbiter || seller == arbiter || amount <= 0)
            throw invalid_argument("Invalid escrow configuration.");
    }
    void fund(const string& caller, long long value) {
        if (caller != buyer || state != State::Created || value != amount)
            throw runtime_error("Only buyer may fund the exact amount once.");
        state = State::Funded; record("FUNDED");
    }
    void release(const string& caller) {
        if ((caller != buyer && caller != arbiter) || state != State::Funded)
            throw runtime_error("Unauthorised release.");
        state = State::Released; record("RELEASED");
    }
    void refund(const string& caller) {
        if (caller != arbiter || state != State::Funded)
            throw runtime_error("Only arbiter can refund funded escrow.");
        state = State::Refunded; record("REFUNDED");
    }
    void report() const {
        cout << "state=" << stateName(state) << "\n";
        for (const auto& e : events) cout << "event=" << e << "\n";
    }
};
int main() {
    try {
        Escrow escrow("escrow-demo-01", "buyer-key", "seller-key", "arbiter-key", 25000);
        escrow.fund("buyer-key", 25000);
        escrow.release("buyer-key");
        escrow.report();
    } catch (const exception& e) { cerr << e.what() << "\n"; return 1; }
}
