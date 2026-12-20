"use strict";

/** Day 117: stake-weighted proposer selection; classroom model only. */
const crypto = require("node:crypto");

class ValidatorSet {
    constructor(validators, minimumStake) {
        const ids = validators.map(v => v.id);
        if (!Number.isSafeInteger(minimumStake) || minimumStake <= 0 ||
            new Set(ids).size !== ids.length ||
            validators.some(v => !Number.isSafeInteger(v.stake) || v.stake < 0)) {
            throw new Error("Invalid validator set.");
        }
        this.validators = validators.map(v => ({ ...v }));
        this.minimumStake = minimumStake;
    }
    eligible() {
        return this.validators.filter(v => v.active && v.stake >= this.minimumStake);
    }
    selectProposer() {
        const candidates = this.eligible();
        const total = candidates.reduce((sum, v) => sum + v.stake, 0);
        if (!Number.isSafeInteger(total) || total <= 0)
            throw new Error("No eligible stake.");
        const ticket = crypto.randomInt(total);
        let cumulative = 0;
        for (const validator of candidates) {
            cumulative += validator.stake;
            if (ticket < cumulative) return validator;
        }
        throw new Error("Weighted selection invariant failed.");
    }
    reward(id, amount) {
        if (!Number.isSafeInteger(amount) || amount < 0) throw new Error("Invalid reward.");
        const v = this.find(id); v.stake += amount;
    }
    slash(id, amount) {
        if (!Number.isSafeInteger(amount) || amount < 0) throw new Error("Invalid penalty.");
        const v = this.find(id); v.stake = Math.max(0, v.stake - amount);
    }
    find(id) {
        const validator = this.validators.find(v => v.id === id);
        if (!validator) throw new Error("Unknown validator.");
        return validator;
    }
}

const set = new ValidatorSet([
    { id: "validator-A", stake: 60000, active: true },
    { id: "validator-B", stake: 30000, active: true },
    { id: "validator-C", stake: 5000, active: true },
    { id: "validator-D", stake: 90000, active: false }
], 10000);
const proposer = set.selectProposer();
set.reward(proposer.id, 500);
set.slash("validator-B", 2000);
console.log({
    eligible: set.eligible().map(v => v.id),
    proposer: proposer.id,
    stakes: Object.fromEntries(set.validators.map(v => [v.id, v.stake]))
});
