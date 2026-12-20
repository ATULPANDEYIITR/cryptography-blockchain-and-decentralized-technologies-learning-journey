-- Day 115: committee membership and quorum decisions.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;

CREATE TABLE IF NOT EXISTS consensus_committee (
    committee_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    PRIMARY KEY (committee_id, member_id)
);
CREATE TABLE IF NOT EXISTS consensus_vote (
    committee_id TEXT NOT NULL,
    round_id BIGINT NOT NULL,
    voter_id TEXT NOT NULL,
    proposal_id TEXT NOT NULL,
    PRIMARY KEY (committee_id, round_id, voter_id),
    FOREIGN KEY (committee_id, voter_id)
        REFERENCES consensus_committee(committee_id, member_id)
);

CREATE OR REPLACE FUNCTION learning.bft_quorum(p_member_count INTEGER,
                                                p_faults INTEGER)
RETURNS INTEGER LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    IF p_member_count <= 0 OR p_faults < 0
       OR p_member_count < 3 * p_faults + 1 THEN
        RAISE EXCEPTION 'Committee must satisfy n >= 3f + 1';
    END IF;
    RETURN 2 * p_faults + 1;
END;
$$;

CREATE OR REPLACE FUNCTION learning.consensus_decision(
    p_committee TEXT, p_round BIGINT, p_faults INTEGER
) RETURNS TEXT LANGUAGE plpgsql STABLE AS $$
DECLARE v_members INTEGER; v_quorum INTEGER; v_proposal TEXT;
BEGIN
    SELECT count(*) INTO v_members
    FROM consensus_committee WHERE committee_id = p_committee;
    v_quorum := learning.bft_quorum(v_members, p_faults);

    SELECT proposal_id INTO v_proposal
    FROM consensus_vote
    WHERE committee_id = p_committee AND round_id = p_round
    GROUP BY proposal_id
    HAVING count(*) >= v_quorum
    ORDER BY proposal_id
    LIMIT 1;
    RETURN v_proposal;
END;
$$;

INSERT INTO consensus_committee(committee_id, member_id)
VALUES ('committee-demo','V1'), ('committee-demo','V2'),
       ('committee-demo','V3'), ('committee-demo','V4')
ON CONFLICT DO NOTHING;
INSERT INTO consensus_vote(committee_id, round_id, voter_id, proposal_id)
VALUES ('committee-demo',1,'V1','block-42'),
       ('committee-demo',1,'V2','block-42'),
       ('committee-demo',1,'V3','block-42'),
       ('committee-demo',1,'V4','block-41')
ON CONFLICT DO NOTHING;

SELECT learning.bft_quorum(4,1) AS quorum,
       learning.consensus_decision('committee-demo',1,1) AS decided_proposal;
