// Day 115: committee sizing and a simplified quorum vote.
// Java 17: javac day_115_blockchain_consensus_fundamentals.java

import java.util.*;

public class day_115_blockchain_consensus_fundamentals {
    static final class Committee {
        final Set<String> members;
        final int f;
        final int quorum;
        Committee(Set<String> members, int f) {
            if (members == null || members.isEmpty() || f < 0 ||
                    members.size() < 3 * f + 1)
                throw new IllegalArgumentException("Require n >= 3f + 1.");
            this.members = Set.copyOf(members);
            this.f = f;
            this.quorum = 2 * f + 1;
        }
        String decide(List<String[]> votes) {
            Set<String> used = new HashSet<>();
            Map<String, Integer> counts = new HashMap<>();
            for (String[] vote : votes) {
                if (vote.length != 2 || !members.contains(vote[0]))
                    throw new IllegalArgumentException("Unknown or malformed voter.");
                if (!used.add(vote[0]))
                    throw new IllegalArgumentException("Duplicate voter.");
                counts.merge(vote[1], 1, Integer::sum);
            }
            List<String> winners = counts.entrySet().stream()
                    .filter(e -> e.getValue() >= quorum).map(Map.Entry::getKey).toList();
            return winners.size() == 1 ? winners.get(0) : null;
        }
    }
    public static void main(String[] args) {
        Committee c = new Committee(Set.of("V1","V2","V3","V4"), 1);
        List<String[]> votes = List.of(
            new String[]{"V1","block-42"}, new String[]{"V2","block-42"},
            new String[]{"V3","block-42"}, new String[]{"V4","block-41"}
        );
        System.out.println("quorum=" + c.quorum);
        System.out.println("decision=" + c.decide(votes));
        System.out.println("two_vote_decision=" + c.decide(votes.subList(0, 2)));
    }
}
