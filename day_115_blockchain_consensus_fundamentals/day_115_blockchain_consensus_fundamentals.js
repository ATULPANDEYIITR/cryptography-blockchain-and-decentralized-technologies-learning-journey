"use strict";

/** Day 115: quorum calculation and a simplified BFT-style committee vote. */
class Committee {
    constructor(members, maxByzantine) {
        if (!Array.isArray(members) || members.length === 0 ||
            new Set(members).size !== members.length ||
            !Number.isInteger(maxByzantine) || maxByzantine < 0 ||
            members.length < 3 * maxByzantine + 1) {
            throw new Error("Committee must satisfy unique members and n >= 3f + 1.");
        }
        this.members = new Set(members);
        this.f = maxByzantine;
        this.quorum = 2 * maxByzantine + 1;
    }

    decide(votes) {
        const accepted = new Map();
        for (const vote of votes) {
            if (!this.members.has(vote.voter)) throw new Error("Unknown voter.");
            if (accepted.has(vote.voter)) throw new Error("Duplicate voter.");
            accepted.set(vote.voter, vote.proposal);
        }
        const counts = new Map();
        for (const proposal of accepted.values())
            counts.set(proposal, (counts.get(proposal) || 0) + 1);
        const winners = [...counts].filter(([, count]) => count >= this.quorum);
        return winners.length === 1 ? winners[0][0] : null;
    }
}

const committee = new Committee(["V1", "V2", "V3", "V4"], 1);
const votes = [
    { voter: "V1", proposal: "block-42" },
    { voter: "V2", proposal: "block-42" },
    { voter: "V3", proposal: "block-42" },
    { voter: "V4", proposal: "block-41" }
];
console.log({ committeeSize: committee.members.size, faultTolerance: committee.f,
    quorum: committee.quorum, decision: committee.decide(votes),
    twoVoteDecision: committee.decide(votes.slice(0, 2)) });
