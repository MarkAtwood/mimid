-- What each peer has been seen doing (docs/design/peer-posture.md §5.4;
-- decision mimid-1wgh.371). INVENTED, NOT FROM SPEC.
--
-- One row per (peer, kind): a deviation of the catalogue (§6), or a
-- pin (kind `franks`, class `pin`: the peer's clients were seen
-- franking, §4.1). It holds no content, no user, and no time finer than
-- the first and last sighting. Written only for authenticated peers,
-- never for this provider's own domain.
CREATE TABLE peer_observation (
    peer TEXT NOT NULL,
    kind TEXT NOT NULL,
    -- surprising, wrong, downgrade, or pin. The latest observation's.
    class TEXT NOT NULL
        CHECK (class IN ('surprising', 'wrong', 'downgrade', 'pin')),
    -- Milliseconds since the UNIX epoch.
    first_seen_ms INTEGER NOT NULL CHECK (first_seen_ms >= 0),
    last_seen_ms INTEGER NOT NULL CHECK (last_seen_ms >= first_seen_ms),
    count INTEGER NOT NULL CHECK (count >= 1),
    PRIMARY KEY (peer, kind)
) STRICT;
