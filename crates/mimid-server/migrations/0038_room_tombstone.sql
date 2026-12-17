-- The room IDs of rooms closed automatically when idle (bead
-- mimid-hehk.335; decision mimid-1wgh.374 as amended 2026-12-13).
--
-- An operator's `close-room` keeps every row of the room (migration
-- 0032). The idle close exists to bound the disk a CreateRoom loop
-- costs, so it deletes the room's rows: the snapshot, its log, pending
-- proposals, fanout, the local follower projection and the replay cache.
-- This row is all that remains, and it keeps the room ID from being
-- created again. It is deliberately small: no group state and no
-- snapshot to rebuild.
CREATE TABLE room_tombstone (
    room_id TEXT PRIMARY KEY,
    -- When the idle sweep closed it, milliseconds since the UNIX epoch.
    closed_at INTEGER NOT NULL CHECK (closed_at >= 0)
) STRICT;

-- The store's insert path checks first, so the hub can answer RoomExists;
-- this trigger is the invariant for every other writer, `danger sql`
-- included.
CREATE TRIGGER room_id_tombstoned BEFORE INSERT ON room
WHEN EXISTS (SELECT 1 FROM room_tombstone WHERE room_id = NEW.room_id)
BEGIN
    SELECT RAISE(ABORT, 'room ID is tombstoned');
END;