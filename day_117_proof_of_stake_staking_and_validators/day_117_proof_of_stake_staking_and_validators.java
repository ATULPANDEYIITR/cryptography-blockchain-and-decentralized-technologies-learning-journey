// Day 117: stake-weighted validator simulation.
// Java 17: javac day_117_proof_of_stake_staking_and_validators.java

import java.security.SecureRandom;
import java.util.*;

public class day_117_proof_of_stake_staking_and_validators {
    static final class Validator {
        final String id; long stake; final boolean active;
        Validator(String id, long stake, boolean active) {
            if (id == null || id.isBlank() || stake < 0)
                throw new IllegalArgumentException("Invalid validator.");
            this.id = id; this.stake = stake; this.active = active;
        }
    }
    static final class ValidatorSet {
        final List<Validator> validators;
        final long minimumStake;
        final SecureRandom random = new SecureRandom();
        ValidatorSet(List<Validator> values, long minimumStake) {
            if (minimumStake <= 0) throw new IllegalArgumentException("Minimum stake.");
            Set<String> ids = new HashSet<>();
            for (Validator v : values)
                if (!ids.add(v.id)) throw new IllegalArgumentException("Duplicate validator.");
            this.validators = new ArrayList<>(values);
            this.minimumStake = minimumStake;
        }
        List<Validator> eligible() {
            return validators.stream().filter(v -> v.active && v.stake >= minimumStake).toList();
        }
        Validator select() {
            List<Validator> candidates = eligible();
            long total = candidates.stream().mapToLong(v -> v.stake).sum();
            if (total <= 0) throw new IllegalStateException("No eligible stake.");
            long ticket = random.nextLong(total), cumulative = 0;
            for (Validator v : candidates) {
                cumulative += v.stake;
                if (ticket < cumulative) return v;
            }
            throw new IllegalStateException("Weighted selection invariant failed.");
        }
        void slash(String id, long amount) {
            if (amount < 0) throw new IllegalArgumentException("Negative penalty.");
            Validator v = validators.stream().filter(x -> x.id.equals(id))
                    .findFirst().orElseThrow();
            v.stake = Math.max(0, v.stake - amount);
        }
    }
    public static void main(String[] args) {
        ValidatorSet set = new ValidatorSet(List.of(
            new Validator("A",60000,true), new Validator("B",30000,true),
            new Validator("C",5000,true), new Validator("D",90000,false)
        ), 10000);
        System.out.println("eligible=" + set.eligible().stream().map(v -> v.id).toList());
        System.out.println("selected_proposer=" + set.select().id);
        set.slash("B", 2000);
        set.validators.forEach(v -> System.out.println(v.id + "_stake=" + v.stake));
    }
}
