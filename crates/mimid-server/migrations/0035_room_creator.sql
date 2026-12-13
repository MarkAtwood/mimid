-- The user who created the room with CreateRoom, as the BasicCredential
-- identity of its one leaf; NULL for a room created before this column.
-- INVENTED, NOT FROM SPEC (bead mimid-hehk.302; decision mimid-1wgh.374
-- as amended 2026-12-12): a room left to its creator alone, with no
-- activity for the retention window, is closed automatically, and only
-- this column says who the creator was. A room whose creator is NULL is
-- closed automatically only when it is abandoned.
ALTER TABLE room ADD COLUMN creator BLOB;
