-- Outbox rows expire with the message retention (bead mimid-hehk.303;
-- decision mimid-1wgh.6.19 as amended 2026-12-12): the message sweep
-- deletes rows enqueued a retention or longer ago, a batch at a time.
-- The index lets it find them without reading every queued row, whose
-- bodies `enqueued_at`, added after them by migration 0030, sits behind.
CREATE INDEX outbox_by_enqueued_at ON outbox (enqueued_at);
