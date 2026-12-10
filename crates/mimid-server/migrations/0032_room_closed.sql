-- When an operator closed the room with `mimid admin close-room`, in
-- milliseconds since the UNIX epoch; NULL for a room the hub hosts.
-- INVENTED, NOT FROM SPEC: protocol-07 has no room deletion (decision
-- mimid-1wgh.374; bead mimid-2pwx).
--
-- Only an abandoned room is closed: one whose pending proposals remove
-- every member, so no member is left to commit. Its rows here and in
-- every other table are kept, for inspection. The hub does not rebuild a
-- closed room at start, so every request for it is answered as for a
-- room this provider does not host, and its ID is not created again.
ALTER TABLE room ADD COLUMN closed_at INTEGER
    CHECK (closed_at IS NULL OR closed_at >= 0);
