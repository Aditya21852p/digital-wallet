-- schema.sql -- the entire persistent state of the wallet.
-- Money is stored ONLY as integer paise. Never REAL, never rupees-as-float.
-- Loaded once at startup by Database.initialize(); safe to re-run (IF NOT EXISTS).

CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY,                    -- alias for rowid
    username       TEXT    NOT NULL COLLATE NOCASE UNIQUE,
    password_hash  TEXT    NOT NULL,                       -- bcrypt: salt is inside
    balance_paise  INTEGER NOT NULL DEFAULT 0
                   CHECK (balance_paise >= 0),             -- last line of defence
    created_at     TEXT    NOT NULL
                   DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;

CREATE TABLE IF NOT EXISTS transactions (
    id           INTEGER PRIMARY KEY,
    from_user    INTEGER REFERENCES users(id),             -- NULL = money from outside
    to_user      INTEGER REFERENCES users(id),             -- NULL = money to outside
    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
    type         TEXT    NOT NULL
                 CHECK (type IN ('deposit', 'withdrawal', 'transfer')),
    status       TEXT    NOT NULL DEFAULT 'completed'
                 CHECK (status IN ('completed', 'failed')),
    created_at   TEXT    NOT NULL
                 DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),

    -- A row must touch at least one real user.
    CHECK (from_user IS NOT NULL OR to_user IS NOT NULL),

    -- No self-transfers.
    CHECK (from_user IS NULL OR to_user IS NULL OR from_user <> to_user),

    -- The populated side(s) must match the type. This is what makes the
    -- nullable columns safe instead of a source of nonsense rows.
    CHECK (
        (type = 'transfer'   AND from_user IS NOT NULL AND to_user IS NOT NULL) OR
        (type = 'deposit'    AND from_user IS NULL     AND to_user IS NOT NULL) OR
        (type = 'withdrawal' AND from_user IS NOT NULL AND to_user IS NULL)
    )
) STRICT;

-- History is "this user's rows, newest first"; the composite index answers
-- the filter and the ordering from one structure.
CREATE INDEX IF NOT EXISTS idx_tx_from ON transactions(from_user, created_at);
CREATE INDEX IF NOT EXISTS idx_tx_to   ON transactions(to_user,   created_at);
