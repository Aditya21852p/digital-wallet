"""database.py -- connection handling and the transaction helper.

Two ideas in this file matter more than the rest of the project:

1. isolation_level=None. Python's sqlite3 module will otherwise open
   transactions *implicitly* before certain statements, which makes it very
   hard to say when a transaction actually begins. We turn that off and issue
   BEGIN / COMMIT / ROLLBACK ourselves, so the boundaries are visible in code.

2. BEGIN IMMEDIATE. A plain BEGIN is DEFERRED: the write lock is only taken at
   the first write, so two connections can both read, then both try to write,
   and one fails late with "database is locked". IMMEDIATE takes the write
   lock up front, which serialises writers and makes read-then-write safe.
"""

import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


class Database:
    """Owns the file path and hands out configured connections."""

    def __init__(self, path: str = "wallet.db"):
        # Note: ":memory:" does NOT work with this design. Every service call
        # opens its own connection, and each connection to ":memory:" gets a
        # brand new empty database. Tests use a temp file instead.
        self.path = path

    def connect(self) -> sqlite3.Connection:
        """Open a fresh connection. Callers are responsible for closing it."""
        conn = sqlite3.connect(self.path, isolation_level=None, timeout=5.0)

        # Address columns by name instead of by position: row["balance_paise"]
        conn.row_factory = sqlite3.Row

        # Foreign keys default to OFF in SQLite and are per-connection, not
        # stored in the file. Forgetting this silently disables every
        # REFERENCES clause in schema.sql.
        conn.execute("PRAGMA foreign_keys = ON")

        # If another connection holds the write lock, wait up to 5s instead of
        # failing instantly.
        conn.execute("PRAGMA busy_timeout = 5000")

        # WAL lets readers proceed while a writer is active. Not available for
        # in-memory databases, hence the check.
        if self.path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL")
        return conn

    def initialize(self) -> None:
        """Create tables and indexes if they do not exist yet."""
        with closing(self.connect()) as conn:
            conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))

    @contextmanager
    def transaction(self, conn: sqlite3.Connection):
        """All-or-nothing block: commit on success, roll back on any exception.

        We catch BaseException, not Exception, so that even Ctrl-C or
        KeyboardInterrupt rolls back instead of leaving a half-written transfer
        for the next connection to trip over.
        """
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        else:
            conn.execute("COMMIT")
