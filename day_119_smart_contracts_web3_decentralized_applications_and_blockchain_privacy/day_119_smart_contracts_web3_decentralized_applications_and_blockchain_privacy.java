// Day 119: escrow state machine with role checks.
// Java 17: javac day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.java

import java.util.*;

public class day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy {
    enum State { CREATED, FUNDED, RELEASED, REFUNDED }
    static final class Escrow {
        final String id, buyer, seller, arbiter;
        final long amount;
        State state = State.CREATED;
        final List<String> events = new ArrayList<>();
        Escrow(String id, String buyer, String seller, String arbiter, long amount) {
            if (id == null || id.isBlank() ||
                new HashSet<>(List.of(buyer, seller, arbiter)).size() != 3 || amount <= 0)
                throw new IllegalArgumentException("Invalid escrow configuration.");
            this.id=id; this.buyer=buyer; this.seller=seller;
            this.arbiter=arbiter; this.amount=amount;
        }
        void record(String action) {
            events.add(id + "|" + action + "|" + state);
        }
        void fund(String caller, long value) {
            if (!buyer.equals(caller) || state != State.CREATED || value != amount)
                throw new SecurityException("Only buyer may fund exact amount once.");
            state=State.FUNDED; record("FUNDED");
        }
        void release(String caller) {
            if ((!buyer.equals(caller) && !arbiter.equals(caller)) || state != State.FUNDED)
                throw new SecurityException("Unauthorised release.");
            state=State.RELEASED; record("RELEASED");
        }
        void refund(String caller) {
            if (!arbiter.equals(caller) || state != State.FUNDED)
                throw new SecurityException("Only arbiter may refund.");
            state=State.REFUNDED; record("REFUNDED");
        }
    }
    public static void main(String[] args) {
        Escrow escrow = new Escrow("escrow-demo-01","buyer-key","seller-key","arbiter-key",25000);
        escrow.fund("buyer-key",25000);
        escrow.release("buyer-key");
        System.out.println("state=" + escrow.state);
        System.out.println("events=" + escrow.events);
    }
}
