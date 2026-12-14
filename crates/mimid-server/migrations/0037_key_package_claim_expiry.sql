-- KeyPackage claims expire (bead mimid-hehk.304; decision mimid-1wgh.12.38
-- as amended 2026-12-12): the message sweep deletes a claim made longer
-- ago than both the longest KeyPackage lifetime and the retention that no
-- stored Welcome names, a batch at a time, oldest first. The index lets it
-- find them without reading every claim.
CREATE INDEX key_package_claim_by_claimed_at ON key_package_claim (claimed_at);
