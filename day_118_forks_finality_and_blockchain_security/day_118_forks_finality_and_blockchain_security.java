// Day 118: fork choice constrained by a finality checkpoint.
// Java 17: javac day_118_forks_finality_and_blockchain_security.java

public class day_118_forks_finality_and_blockchain_security {
    record Fork(String id, int commonAncestorHeight, int tipHeight, long cumulativeWork) {}
    static final class ForkChoice {
        final int finalizedHeight;
        Fork current;
        ForkChoice(int finalizedHeight, Fork current) {
            if (finalizedHeight < 0) throw new IllegalArgumentException("Invalid finality height.");
            this.finalizedHeight = finalizedHeight; this.current = current;
        }
        String consider(Fork candidate) {
            if (candidate.id() == null || candidate.id().isBlank() ||
                    candidate.cumulativeWork() < 0 ||
                    candidate.tipHeight() < candidate.commonAncestorHeight())
                return "rejected: malformed candidate";
            if (candidate.commonAncestorHeight() < finalizedHeight)
                return "rejected: conflicts with finality";
            if (candidate.cumulativeWork() <= current.cumulativeWork())
                return "rejected: not preferred";
            current = candidate;
            return "selected";
        }
    }
    public static void main(String[] args) {
        ForkChoice choice = new ForkChoice(5, new Fork("branch-A",5,8,100));
        System.out.println("branch-B: " +
                choice.consider(new Fork("branch-B",5,9,125)));
        System.out.println("branch-C: " +
                choice.consider(new Fork("branch-C",4,12,999)));
        System.out.println("selected=" + choice.current.id());
    }
}
