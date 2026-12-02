-- v36: message requests. Messages from a sender the identity has not
-- accepted are kept in a request rather than a conversation. A request is
-- keyed by its conversation address, as the messages are, and holds no
-- node: it never keeps a transient row from retention.
--
-- A sender is accepted when it is the identity itself, its node is saved,
-- on the device's identity, or has a system role, or a direct conversation
-- with it exists. A group-unicast address (`chd:<group>:<member>`) is
-- judged by its member.

CREATE TABLE message_request (
    owner_identity_id TEXT NOT NULL
        REFERENCES local_identity(id) ON DELETE CASCADE,
    conversation_address TEXT NOT NULL,
    sender_address TEXT NOT NULL,
    first_seen_at_ms INTEGER NOT NULL,
    last_read_at_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (owner_identity_id, conversation_address)
) WITHOUT ROWID;

-- When a request last raised a notification, per identity. Seeded to now,
-- so nothing this migration adopts notifies.
CREATE TABLE request_notice (
    owner_identity_id TEXT PRIMARY KEY NOT NULL
        REFERENCES local_identity(id) ON DELETE CASCADE,
    last_notified_at_ms INTEGER NOT NULL
) WITHOUT ROWID;

INSERT INTO request_notice (owner_identity_id, last_notified_at_ms)
SELECT id, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) FROM local_identity;

-- Conversations an arrival opened with a sender no one accepted: its node
-- is transient, it holds a message from them and nothing of ours, and its
-- draft is empty. They become requests, read as far as they were.
INSERT INTO message_request (
    owner_identity_id, conversation_address, sender_address, first_seen_at_ms, last_read_at_ms
)
SELECT c.owner_identity_id, n.public_address, n.public_address,
    COALESCE((
        SELECT MIN(m.created_at_ms) FROM chat_message m
        WHERE m.owner_identity_id = c.owner_identity_id
            AND m.conversation_address = n.public_address
    ), c.created_at_ms),
    c.last_read_at_ms
FROM direct_conversation c
JOIN node n ON n.id = c.node_id
JOIN local_identity i ON i.id = c.owner_identity_id
WHERE n.is_saved = 0 AND n.on_dev_identity = 0 AND n.system_role IS NULL
    AND n.public_address <> i.public_address
    AND c.draft_text = ''
    AND EXISTS (
        SELECT 1 FROM chat_message m
        WHERE m.owner_identity_id = c.owner_identity_id
            AND m.conversation_address = n.public_address AND m.direction = 0
    )
    AND NOT EXISTS (
        SELECT 1 FROM chat_message m
        WHERE m.owner_identity_id = c.owner_identity_id
            AND m.conversation_address = n.public_address AND m.direction = 1
    );

DELETE FROM direct_conversation WHERE id IN (
    SELECT c.id FROM direct_conversation c
    JOIN node n ON n.id = c.node_id
    JOIN message_request r
        ON r.owner_identity_id = c.owner_identity_id
        AND r.conversation_address = n.public_address
);

-- Messages no conversation lists, from a peer now accepted: their
-- conversation opens.
INSERT OR IGNORE INTO direct_conversation (owner_identity_id, node_id, created_at_ms)
SELECT n.owner_identity_id, n.id, MIN(m.created_at_ms)
FROM chat_message m
JOIN node n
    ON n.owner_identity_id = m.owner_identity_id AND n.public_address = m.conversation_address
WHERE (n.is_saved = 1 OR n.on_dev_identity = 1 OR n.system_role IS NOT NULL)
    AND NOT EXISTS (
        SELECT 1 FROM message_request r
        WHERE r.owner_identity_id = m.owner_identity_id
            AND r.conversation_address = m.conversation_address
    )
GROUP BY n.owner_identity_id, n.id;

-- Every other such address, direct or group-unicast, is a request from a
-- sender no one accepted, already read.
CREATE TEMP TABLE orphan (
    owner_identity_id TEXT NOT NULL,
    conversation_address TEXT NOT NULL,
    sender_address TEXT NOT NULL,
    first_seen_at_ms INTEGER NOT NULL,
    last_at_ms INTEGER NOT NULL
);

INSERT INTO temp.orphan
SELECT m.owner_identity_id, m.conversation_address,
    CASE WHEN m.conversation_address LIKE 'chd:%'
        THEN substr(m.conversation_address, 5 + instr(substr(m.conversation_address, 5), ':'))
        ELSE m.conversation_address END,
    MIN(m.created_at_ms), MAX(m.created_at_ms)
FROM chat_message m
WHERE m.conversation_address NOT LIKE 'ch:%'
    AND (m.conversation_address NOT LIKE 'chd:%'
        OR instr(substr(m.conversation_address, 5), ':') > 0)
    AND NOT EXISTS (
        SELECT 1 FROM direct_conversation c
        JOIN node n ON n.id = c.node_id
        WHERE c.owner_identity_id = m.owner_identity_id
            AND n.public_address = m.conversation_address
    )
    AND NOT EXISTS (
        SELECT 1 FROM message_request r
        WHERE r.owner_identity_id = m.owner_identity_id
            AND r.conversation_address = m.conversation_address
    )
GROUP BY m.owner_identity_id, m.conversation_address;

INSERT INTO message_request (
    owner_identity_id, conversation_address, sender_address, first_seen_at_ms, last_read_at_ms
)
SELECT o.owner_identity_id, o.conversation_address, o.sender_address,
    o.first_seen_at_ms, o.last_at_ms
FROM temp.orphan o
JOIN local_identity i ON i.id = o.owner_identity_id
WHERE o.sender_address <> i.public_address
    AND NOT EXISTS (
        SELECT 1 FROM node n
        WHERE n.owner_identity_id = o.owner_identity_id
            AND n.public_address = o.sender_address
            AND (n.is_saved = 1 OR n.on_dev_identity = 1 OR n.system_role IS NOT NULL
                OR n.id IN (
                    SELECT node_id FROM direct_conversation
                    WHERE owner_identity_id = o.owner_identity_id
                ))
    );

DROP TABLE temp.orphan;
