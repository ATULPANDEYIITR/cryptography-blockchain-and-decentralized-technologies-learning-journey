"use strict";

/** Day 118: fork selection by cumulative work without crossing finality. */
class ForkChoice {
    constructor(finalizedHeight, current) {
        if (!Number.isSafeInteger(finalizedHeight) || finalizedHeight < 0)
            throw new Error("Invalid finalized height.");
        this.finalizedHeight = finalizedHeight;
        this.current = current;
    }

    consider(candidate) {
        if (!candidate.id || candidate.work < 0 ||
            candidate.tipHeight < candidate.commonAncestorHeight)
            return { selected: false, reason: "malformed candidate" };
        if (candidate.commonAncestorHeight < this.finalizedHeight)
            return { selected: false, reason: "candidate conflicts with finality" };
        if (candidate.work <= this.current.work)
            return { selected: false, reason: "candidate is not preferred" };
        this.current = candidate;
        return { selected: true, reason: "candidate selected" };
    }
}

const choice = new ForkChoice(5, {
    id: "branch-A", commonAncestorHeight: 5, tipHeight: 8, work: 100
});
console.log("higher-work branch:", choice.consider({
    id: "branch-B", commonAncestorHeight: 5, tipHeight: 9, work: 125
}));
console.log("conflicting branch:", choice.consider({
    id: "branch-C", commonAncestorHeight: 4, tipHeight: 12, work: 999
}));
console.log("selected:", choice.current);
