-- Room/create joins Room/send and Room/update in the accepted-request
-- replay cache (bead mimid-hehk.269; findings log F11): an agent whose
-- answer was lost sends the same request again and is answered with the
-- Chat id the first one made, instead of the hub refusing the room ID
-- as already in use. The table's CHECK is rebuilt, so the rows already
-- recorded keep their 30-day retention.
CREATE TABLE accepted_request_new (
    user_uri TEXT NOT NULL,
    room_id TEXT NOT NULL,
    -- 'send' for Room/send (a SubmitMessageRequest), 'update' for
    -- Room/update (an UpdateRequest), 'create_room' for Room/create.
    kind TEXT NOT NULL CHECK (kind IN ('send', 'update', 'create_room')),
    -- SHA-256 of the request as it was relayed, or, for Room/create,
    -- the domain-separated hash of its room, GroupInfo and ratchet tree.
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    -- The hub's response, exactly as received (Room/create: the Chat id).
    response BLOB NOT NULL,
    -- When it was recorded, milliseconds since the UNIX epoch.
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (user_uri, room_id, kind, hash)
) STRICT;

INSERT INTO accepted_request_new (user_uri, room_id, kind, hash, response, recorded_at)
SELECT user_uri, room_id, kind, hash, response, recorded_at FROM accepted_request;

DROP TABLE accepted_request;
ALTER TABLE accepted_request_new RENAME TO accepted_request;

CREATE INDEX accepted_request_by_time ON accepted_request (recorded_at);