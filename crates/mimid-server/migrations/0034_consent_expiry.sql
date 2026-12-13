-- Consent rows end (bead mimid-hehk.301; decision mimid-1wgh.7.35 as
-- amended 2026-12-12): an unanswered request expires after the message
-- retention window, a peer's open requests per local user are capped, and
-- destroyed records are pruned past the same window. Migration 0008's
-- "never pruned in v1" no longer holds.

-- When the record was destroyed, in milliseconds since the UNIX epoch.
-- Rows from before this migration get 0, so the first sweep prunes them.
ALTER TABLE consent_destroyed ADD COLUMN destroyed_ms INTEGER NOT NULL DEFAULT 0
    CHECK (destroyed_ms >= 0);

CREATE INDEX consent_destroyed_by_time ON consent_destroyed (destroyed_ms);

-- Per account, the highest modseq of a destroyed record pruned: a
-- Consent/changes from a state before it cannot be answered
-- (cannotCalculateChanges), and the account's state never falls below it.
CREATE TABLE consent_pruned (
    owner_uri TEXT PRIMARY KEY NOT NULL,
    modseq INTEGER NOT NULL CHECK (modseq > 0)
) STRICT;

-- A peer's open requests for one local user, oldest first: the cap's
-- count and its eviction.
CREATE INDEX consent_request_by_peer ON consent_request (target_uri, from_domain, received_at);

-- Requests by age, for the expiry.
CREATE INDEX consent_request_by_time ON consent_request (received_at);

-- Outstanding requests by age, for the expiry of the records.
CREATE INDEX consent_record_requested ON consent_record (updated_ms) WHERE requested = 1;
