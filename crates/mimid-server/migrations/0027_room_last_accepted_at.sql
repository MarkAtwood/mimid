-- The latest accepted_at the hub has stamped in each room, so that a room's
-- next event is never dated before its last one when the wall clock steps
-- back (bug mimid-7n7n.35; decision mimid-1wgh.244).
--
-- Kept here rather than read as MAX(room_event.accepted_at) for the reason
-- next_fanout_seq is (0018_fanout_sequence.sql): retention deletes event
-- rows (0014_retention.sql), and after a prune the maximum would forget a
-- timestamp members already have.
--
-- 0 for a room with no event yet. Rooms stored before this migration take
-- the latest of their events still in the log.
ALTER TABLE room ADD COLUMN last_accepted_at INTEGER NOT NULL DEFAULT 0
    CHECK (last_accepted_at >= 0);

UPDATE room SET last_accepted_at = coalesce(
    (SELECT max(accepted_at) FROM room_event WHERE room_event.room_id = room.room_id),
    0
);
