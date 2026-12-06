-- A cap on each destination's share of the fanout outbox (bead
-- mimid-1wgh.6.89; decision mimid-1wgh.360). INVENTED, NOT FROM SPEC.
--
-- `outbox_depth` keeps, per destination domain, how many rows and body
-- bytes are queued. Triggers keep it, so every path that inserts or
-- deletes an outbox row (the hub, delivery, a cascade, `danger sql`)
-- moves it, in the same transaction, and a restart reads it back as it
-- was. The cap is checked against it where rows are enqueued
-- (`store::log`), in the enqueuing transaction.

-- When a row was enqueued, milliseconds since the UNIX epoch: the age
-- of a destination's oldest row is what an operator asks first.
-- `next_attempt_at` moves with each attempt, so it cannot say. Rows
-- older than this migration take their next attempt's time, which is
-- no earlier than their enqueue.
ALTER TABLE outbox ADD COLUMN enqueued_at INTEGER NOT NULL DEFAULT 0
    CHECK (enqueued_at >= 0);
UPDATE outbox SET enqueued_at = next_attempt_at;

-- A destination's queue in order, for its worker's heads and its
-- oldest row.
CREATE INDEX outbox_by_domain ON outbox (domain, id);

CREATE TABLE outbox_depth (
    domain TEXT PRIMARY KEY,
    -- Rows queued for the domain.
    rows INTEGER NOT NULL DEFAULT 0 CHECK (rows >= 0),
    -- The octets of their bodies.
    bytes INTEGER NOT NULL DEFAULT 0 CHECK (bytes >= 0),
    -- Fanouts not queued for the domain because it was at its cap,
    -- since the database was made. Kept in room_fanout for catch-up.
    shed_rows INTEGER NOT NULL DEFAULT 0 CHECK (shed_rows >= 0),
    -- When the last was, milliseconds since the UNIX epoch.
    last_shed_at INTEGER CHECK (last_shed_at >= 0)
) STRICT;

INSERT INTO outbox_depth (domain, rows, bytes)
    SELECT domain, count(*), sum(length(body)) FROM outbox GROUP BY domain;

CREATE TRIGGER outbox_depth_insert AFTER INSERT ON outbox BEGIN
    INSERT OR IGNORE INTO outbox_depth (domain) VALUES (NEW.domain);
    UPDATE outbox_depth
        SET rows = rows + 1, bytes = bytes + length(NEW.body)
        WHERE domain = NEW.domain;
END;

CREATE TRIGGER outbox_depth_delete AFTER DELETE ON outbox BEGIN
    UPDATE outbox_depth
        SET rows = rows - 1, bytes = bytes - length(OLD.body)
        WHERE domain = OLD.domain;
END;

-- A row's domain and body are written once; an UPDATE of either (only
-- `danger sql` could) moves its count to where it now is.
CREATE TRIGGER outbox_depth_update AFTER UPDATE OF domain, body ON outbox BEGIN
    UPDATE outbox_depth
        SET rows = rows - 1, bytes = bytes - length(OLD.body)
        WHERE domain = OLD.domain;
    INSERT OR IGNORE INTO outbox_depth (domain) VALUES (NEW.domain);
    UPDATE outbox_depth
        SET rows = rows + 1, bytes = bytes + length(NEW.body)
        WHERE domain = NEW.domain;
END;
