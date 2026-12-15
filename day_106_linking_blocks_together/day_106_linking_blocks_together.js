"use strict";

/**
 * Linked Blocks: Singly Linked List Implementation.
 *
 * Supports appending, prepending, searching, deletion,
 * traversal, reversal, and cycle detection.
 */

class Block {
    constructor(value) {
        if (!Number.isSafeInteger(value)) {
            throw new TypeError("Block value must be a safe integer.");
        }

        this.value = value;
        this.next = null;
    }
}

class LinkedBlocks {
    constructor() {
        this.head = null;
        this.size = 0;
    }

    append(value) {
        const block = new Block(value);

        if (this.head === null) {
            this.head = block;
        } else {
            let current = this.head;

            while (current.next !== null) {
                current = current.next;
            }

            current.next = block;
        }

        this.size++;
    }

    prepend(value) {
        const block = new Block(value);
        block.next = this.head;
        this.head = block;
        this.size++;
    }

    search(value) {
        if (!Number.isSafeInteger(value)) {
            throw new TypeError("Search value must be a safe integer.");
        }

        let current = this.head;

        while (current !== null) {
            if (current.value === value) {
                return true;
            }

            current = current.next;
        }

        return false;
    }

    delete(value) {
        if (!Number.isSafeInteger(value)) {
            throw new TypeError("Delete value must be a safe integer.");
        }

        if (this.head === null) {
            return false;
        }

        if (this.head.value === value) {
            this.head = this.head.next;
            this.size--;
            return true;
        }

        let current = this.head;

        while (current.next !== null) {
            if (current.next.value === value) {
                current.next = current.next.next;
                this.size--;
                return true;
            }

            current = current.next;
        }

        return false;
    }

    reverse() {
        let previous = null;
        let current = this.head;

        while (current !== null) {
            const nextBlock = current.next;
            current.next = previous;
            previous = current;
            current = nextBlock;
        }

        this.head = previous;
    }

    detectCycle() {
        let slow = this.head;
        let fast = this.head;

        while (fast !== null && fast.next !== null) {
            slow = slow.next;
            fast = fast.next.next;

            if (slow === fast) {
                return true;
            }
        }

        return false;
    }

    traverse() {
        if (this.detectCycle()) {
            throw new Error("Cycle detected in linked blocks.");
        }

        const result = [];
        let current = this.head;

        while (current !== null) {
            result.push(current.value);
            current = current.next;
        }

        return result;
    }

    clear() {
        this.head = null;
        this.size = 0;
    }

    get length() {
        return this.size;
    }

    toString() {
        return this.traverse().join(" -> ") + " -> null";
    }
}

function main() {
    const chain = new LinkedBlocks();

    [10, 20, 30, 40].forEach(value => chain.append(value));

    console.log("Initial chain:", chain.toString());

    chain.prepend(5);
    console.log("After prepend:", chain.toString());

    console.log("Search 30:", chain.search(30));
    console.log("Search 99:", chain.search(99));

    console.log("Delete 20:", chain.delete(20));
    console.log("After deletion:", chain.toString());

    chain.reverse();
    console.log("Reversed chain:", chain.toString());

    console.log("Block count:", chain.length);
    console.log("Cycle detected:", chain.detectCycle());

    chain.clear();

    console.log("After clearing:", chain.toString());
    console.log("Block count:", chain.length);
}

if (require.main === module) {
    main();
}

module.exports = { Block, LinkedBlocks };
