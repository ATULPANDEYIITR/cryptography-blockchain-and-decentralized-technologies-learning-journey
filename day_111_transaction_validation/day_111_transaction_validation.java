// Day 111: simplified UTXO transaction validation.
// Compile: javac day_111_transaction_validation.java

import java.util.*;

public class day_111_transaction_validation {
    record TxOutput(String owner, long amount) {}
    record Transaction(String id, List<String> inputs,
                       List<TxOutput> outputs, long fee) {}

    static final class Ledger {
        private final Map<String, TxOutput> utxos = new HashMap<>();
        private final Set<String> spent = new HashSet<>();
        Ledger(Map<String, TxOutput> initial) { utxos.putAll(initial); }

        boolean validateAndApply(Transaction tx) {
            if (tx == null || tx.id() == null || tx.id().isBlank() ||
                    tx.inputs() == null || tx.outputs() == null ||
                    tx.inputs().isEmpty() || tx.outputs().isEmpty() || tx.fee() < 0)
                return false;
            if (new HashSet<>(tx.inputs()).size() != tx.inputs().size()) return false;

            long totalIn = 0, totalOut = 0;
            try {
                for (String input : tx.inputs()) {
                    if (spent.contains(input) || !utxos.containsKey(input)) return false;
                    totalIn = Math.addExact(totalIn, utxos.get(input).amount());
                }
                for (TxOutput output : tx.outputs()) {
                    if (output.owner() == null || output.owner().isBlank() ||
                            output.amount() <= 0) return false;
                    totalOut = Math.addExact(totalOut, output.amount());
                }
                if (totalIn != Math.addExact(totalOut, tx.fee())) return false;
            } catch (ArithmeticException error) { return false; }

            // State mutation is delayed until validation is complete.
            for (String input : tx.inputs()) {
                spent.add(input);
                utxos.remove(input);
            }
            for (int i = 0; i < tx.outputs().size(); i++)
                utxos.put(tx.id() + ":" + i, tx.outputs().get(i));
            return true;
        }
    }

    public static void main(String[] args) {
        Map<String, TxOutput> initial = Map.of(
            "funding-tx:0", new TxOutput("Alice", 100000),
            "funding-tx:1", new TxOutput("Alice", 50000)
        );
        Ledger ledger = new Ledger(initial);
        Transaction payment = new Transaction(
            "payment-001", List.of("funding-tx:0"),
            List.of(new TxOutput("Bob", 60000),
                    new TxOutput("Alice-change", 39000)), 1000
        );
        System.out.println("accepted=" + ledger.validateAndApply(payment));
        System.out.println("replay_rejected=" + !ledger.validateAndApply(payment));
    }
}
