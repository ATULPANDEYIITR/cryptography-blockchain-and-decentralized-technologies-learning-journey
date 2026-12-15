#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

class Block {
public:
    int value;
    std::unique_ptr<Block> next;

    explicit Block(int v) : value(v), next(nullptr) {}
};

class LinkedBlocks {
private:
    std::unique_ptr<Block> head;
    std::size_t blockCount;

public:
    LinkedBlocks() : head(nullptr), blockCount(0) {}

    LinkedBlocks(const LinkedBlocks&) = delete;
    LinkedBlocks& operator=(const LinkedBlocks&) = delete;

    LinkedBlocks(LinkedBlocks&&) noexcept = default;
    LinkedBlocks& operator=(LinkedBlocks&&) noexcept = default;

    void append(int value) {
        auto block = std::make_unique<Block>(value);

        if (!head) {
            head = std::move(block);
        } else {
            Block* current = head.get();

            while (current->next) {
                current = current->next.get();
            }

            current->next = std::move(block);
        }

        ++blockCount;
    }

    void prepend(int value) {
        auto block = std::make_unique<Block>(value);
        block->next = std::move(head);
        head = std::move(block);
        ++blockCount;
    }

    bool search(int value) const {
        const Block* current = head.get();

        while (current != nullptr) {
            if (current->value == value) {
                return true;
            }

            current = current->next.get();
        }

        return false;
    }

    bool remove(int value) {
        if (!head) {
            return false;
        }

        if (head->value == value) {
            head = std::move(head->next);
            --blockCount;
            return true;
        }

        Block* current = head.get();

        while (current->next) {
            if (current->next->value == value) {
                current->next =
                    std::move(current->next->next);

                --blockCount;
                return true;
            }

            current = current->next.get();
        }

        return false;
    }

    void reverse() {
        std::unique_ptr<Block> previous = nullptr;

        while (head) {
            auto nextBlock = std::move(head->next);
            head->next = std::move(previous);
            previous = std::move(head);
            head = std::move(nextBlock);
        }

        head = std::move(previous);
    }

    bool detectCycle() const {
        const Block* slow = head.get();
        const Block* fast = head.get();

        while (fast != nullptr && fast->next != nullptr) {
            slow = slow->next.get();
            fast = fast->next->next.get();

            if (slow == fast) {
                return true;
            }
        }

        return false;
    }

    void traverse() const {
        if (detectCycle()) {
            throw std::runtime_error(
                "Cycle detected in linked blocks."
            );
        }

        const Block* current = head.get();

        while (current != nullptr) {
            std::cout << current->value << " -> ";
            current = current->next.get();
        }

        std::cout << "NULL\n";
    }

    std::size_t size() const {
        return blockCount;
    }

    void clear() {
        // Iterative destruction avoids recursive chain cleanup.
        while (head) {
            auto nextBlock = std::move(head->next);
            head = std::move(nextBlock);
        }

        blockCount = 0;
    }

    ~LinkedBlocks() {
        clear();
    }
};

int main() {
    try {
        LinkedBlocks chain;

        for (int value : {10, 20, 30, 40}) {
            chain.append(value);
        }

        std::cout << "Initial chain: ";
        chain.traverse();

        chain.prepend(5);

        std::cout << "After prepend: ";
        chain.traverse();

        std::cout << "Search 30: "
                  << std::boolalpha
                  << chain.search(30) << '\n';

        std::cout << "Search 99: "
                  << chain.search(99) << '\n';

        std::cout << "Delete 20: "
                  << chain.remove(20) << '\n';

        std::cout << "After deletion: ";
        chain.traverse();

        chain.reverse();

        std::cout << "Reversed chain: ";
        chain.traverse();

        std::cout << "Block count: "
                  << chain.size() << '\n';

        std::cout << "Cycle detected: "
                  << chain.detectCycle() << '\n';

        chain.clear();

        std::cout << "After clearing: ";
        chain.traverse();

        std::cout << "Block count: "
                  << chain.size() << '\n';

    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
