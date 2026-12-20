"use strict";

/** Day 119: simple escrow state machine. This is not a deployed smart contract. */
class Escrow {
    constructor({ id, buyer, seller, arbiter, amount }) {
        if (!id || new Set([buyer, seller, arbiter]).size !== 3 ||
            !Number.isSafeInteger(amount) || amount <= 0) {
            throw new Error("Invalid escrow configuration.");
        }
        this.id = id;
        this.buyer = buyer;
        this.seller = seller;
        this.arbiter = arbiter;
        this.amount = amount;
        this.state = "CREATED";
        this.events = [];
    }
    record(action) {
        // Do not publish names, contact details, or other personal information.
        this.events.push({ contractId: this.id, action, state: this.state });
    }
    fund(caller, amount) {
        if (caller !== this.buyer || this.state !== "CREATED" || amount !== this.amount)
            throw new Error("Only buyer may fund the exact amount once.");
        this.state = "FUNDED";
        this.record("FUNDED");
    }
    release(caller) {
        if (![this.buyer, this.arbiter].includes(caller) || this.state !== "FUNDED")
            throw new Error("Release requires funded state and authorised caller.");
        this.state = "RELEASED";
        this.record("RELEASED");
    }
    refund(caller) {
        if (caller !== this.arbiter || this.state !== "FUNDED")
            throw new Error("Only arbiter may refund a funded escrow.");
        this.state = "REFUNDED";
        this.record("REFUNDED");
    }
}

const escrow = new Escrow({
    id: "escrow-demo-01", buyer: "buyer-key-01",
    seller: "seller-key-01", arbiter: "arbiter-key-01", amount: 25000
});
escrow.fund("buyer-key-01", 25000);
escrow.release("buyer-key-01");
console.log("final state:", escrow.state);
console.log("public events:", escrow.events);
