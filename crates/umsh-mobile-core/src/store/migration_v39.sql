-- v39: where the body of a message that came in part is missing some of
-- itself: a big-endian u16 for each gap, as `umsh_text::gaps::Gaps` packs
-- them; NULL for none. Until now markers in the body said so. The step ends
-- in `gaps::unmark`, which takes them out.

ALTER TABLE chat_message ADD COLUMN gaps BLOB;

-- An edit carries the whole message, whatever of the original came.
UPDATE chat_message SET complete = 1 WHERE complete = 0 AND edited = 1;
