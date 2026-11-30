-- v34: a message asked for again after its engine session ended is
-- reassembled under a handle of the session that asks. Mutations under
-- that handle revise the row it stands for, named here.
CREATE TABLE chat_message_alias (
    owner_identity_id TEXT NOT NULL
        REFERENCES local_identity(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    handle INTEGER NOT NULL,
    target_session_id TEXT NOT NULL,
    target_handle INTEGER NOT NULL,
    PRIMARY KEY (owner_identity_id, session_id, handle)
);
