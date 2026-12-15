import java.util.ArrayList;
import java.util.List;

/**
 * Linked Blocks: Singly Linked List Implementation.
 *
 * Connects blocks using references and provides
 * insertion, searching, deletion, reversal, and traversal.
 */
public class Main {

    private static final class Block {
        private final int value;
        private Block next;

        private Block(int value) {
            this.value = value;
            this.next = null;
        }
    }

    private static final class LinkedBlocks {
        private Block head;
        private int size;

        public LinkedBlocks() {
            head = null;
            size = 0;
        }

        public void append(int value) {
            Block block = new Block(value);

            if (head == null) {
                head = block;
            } else {
                Block current = head;

                while (current.next != null) {
                    current = current.next;
                }

                current.next = block;
            }

            size++;
        }

        public void prepend(int value) {
            Block block = new Block(value);
            block.next = head;
            head = block;
            size++;
        }

        public boolean search(int value) {
            Block current = head;

            while (current != null) {
                if (current.value == value) {
                    return true;
                }

                current = current.next;
            }

            return false;
        }

        public boolean delete(int value) {
            if (head == null) {
                return false;
            }

            if (head.value == value) {
                head = head.next;
                size--;
                return true;
            }

            Block current = head;

            while (current.next != null) {
                if (current.next.value == value) {
                    current.next = current.next.next;
                    size--;
                    return true;
                }

                current = current.next;
            }

            return false;
        }

        public void reverse() {
            Block previous = null;
            Block current = head;

            while (current != null) {
                Block nextBlock = current.next;
                current.next = previous;
                previous = current;
                current = nextBlock;
            }

            head = previous;
        }

        public boolean detectCycle() {
            Block slow = head;
            Block fast = head;

            while (fast != null && fast.next != null) {
                slow = slow.next;
                fast = fast.next.next;

                if (slow == fast) {
                    return true;
                }
            }

            return false;
        }

        public List<Integer> traverse() {
            if (detectCycle()) {
                throw new IllegalStateException(
                    "Cycle detected in linked blocks."
                );
            }

            List<Integer> result = new ArrayList<>();
            Block current = head;

            while (current != null) {
                result.add(current.value);
                current = current.next;
            }

            return result;
        }

        public int size() {
            return size;
        }

        public void clear() {
            head = null;
            size = 0;
        }

        @Override
        public String toString() {
            return String.join(
                " -> ",
                traverse().stream()
                    .map(String::valueOf)
                    .toList()
            ) + " -> null";
        }
    }

    public static void main(String[] args) {
        try {
            LinkedBlocks chain = new LinkedBlocks();

            for (int value : new int[]{10, 20, 30, 40}) {
                chain.append(value);
            }

            System.out.println(
                "Initial chain: " + chain
            );

            chain.prepend(5);

            System.out.println(
                "After prepend: " + chain
            );

            System.out.println(
                "Search 30: " + chain.search(30)
            );

            System.out.println(
                "Search 99: " + chain.search(99)
            );

            System.out.println(
                "Delete 20: " + chain.delete(20)
            );

            System.out.println(
                "After deletion: " + chain
            );

            chain.reverse();

            System.out.println(
                "Reversed chain: " + chain
            );

            System.out.println(
                "Block count: " + chain.size()
            );

            System.out.println(
                "Cycle detected: " + chain.detectCycle()
            );

            chain.clear();

            System.out.println(
                "After clearing: " + chain
            );

            System.out.println(
                "Block count: " + chain.size()
            );

        } catch (IllegalStateException exception) {
            System.err.println(
                "Error: " + exception.getMessage()
            );

            System.exit(1);
        }
    }
}
