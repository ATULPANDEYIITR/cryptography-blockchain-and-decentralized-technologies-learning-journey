#!/usr/bin/env python3
"""
Linked Blocks: Singly Linked List Implementation

Connects individual blocks through references and supports:
- Append and prepend
- Search and deletion
- Traversal
- Reversal
- Cycle detection
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Iterator


@dataclass
class Block:
    value: int
    next: Optional["Block"] = None


class LinkedBlocks:
    def __init__(self) -> None:
        self.head: Optional[Block] = None
        self.size = 0

    def append(self, value: int) -> None:
        self._validate(value)
        new_block = Block(value)

        if self.head is None:
            self.head = new_block
        else:
            current = self.head
            while current.next is not None:
                current = current.next
            current.next = new_block

        self.size += 1

    def prepend(self, value: int) -> None:
        self._validate(value)
        new_block = Block(value, self.head)
        self.head = new_block
        self.size += 1

    def search(self, value: int) -> bool:
        self._validate(value)
        current = self.head

        while current is not None:
            if current.value == value:
                return True
            current = current.next

        return False

    def delete(self, value: int) -> bool:
        self._validate(value)

        if self.head is None:
            return False

        if self.head.value == value:
            self.head = self.head.next
            self.size -= 1
            return True

        current = self.head

        while current.next is not None:
            if current.next.value == value:
                current.next = current.next.next
                self.size -= 1
                return True
            current = current.next

        return False

    def reverse(self) -> None:
        previous = None
        current = self.head

        while current is not None:
            next_block = current.next
            current.next = previous
            previous = current
            current = next_block

        self.head = previous

    def detect_cycle(self) -> bool:
        slow = self.head
        fast = self.head

        while fast is not None and fast.next is not None:
            slow = slow.next
            fast = fast.next.next

            if slow is fast:
                return True

        return False

    def traverse(self) -> list[int]:
        if self.detect_cycle():
            raise RuntimeError("Cycle detected in linked blocks")

        return [block.value for block in self._iterate()]

    def _iterate(self) -> Iterator[Block]:
        current = self.head

        while current is not None:
            yield current
            current = current.next

    def clear(self) -> None:
        self.head = None
        self.size = 0

    @staticmethod
    def _validate(value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("Block value must be an integer")

    def __len__(self) -> int:
        return self.size

    def __str__(self) -> str:
        return " -> ".join(map(str, self.traverse())) + " -> None"


def main() -> None:
    chain = LinkedBlocks()

    for value in [10, 20, 30, 40]:
        chain.append(value)

    print("Initial chain:", chain)

    chain.prepend(5)
    print("After prepend:", chain)

    print("Search 30:", chain.search(30))
    print("Search 99:", chain.search(99))

    print("Delete 20:", chain.delete(20))
    print("After deletion:", chain)

    chain.reverse()
    print("Reversed chain:", chain)

    print("Block count:", len(chain))
    print("Cycle detected:", chain.detect_cycle())

    chain.clear()
    print("After clearing:", chain)
    print("Block count:", len(chain))


if __name__ == "__main__":
    main()
