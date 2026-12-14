"""wallet.py -- Account (a read-only snapshot of a row) and WalletService (the rules).

Layering, so each piece is independently explainable:

    main.py         parses text, prints text. No money logic.
    wallet.py       business rules: who may do what, and the SQL that does it.
    database.py     connections + transaction boundaries.
    schema.sql      invariants that survive any bug above.

There is no UPDATE of balance in Python. Balances are only ever changed by SQL
arithmetic (balance_paise = balance_paise + ?), so the database does the maths
and a stale copy in memory can never be written back over a newer one.
"""

import sqlite3
from contextlib import closing
from dataclasses import dataclass

from database import Database
from errors import (
    AuthError,
    DuplicateUser,
    InsufficientFunds,
    SelfTransfer,
    UnknownUser,
    ValidationError,
    WalletError,
)
from money import format_paise, validate_paise
from security import hash_password, verify_password


@dataclass(frozen=True)
class Account:
    """An immutable snapshot. Never mutate this and expect the DB to change."""

    id: int
    username: str
    balance_paise: int

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Account":
        return cls(
            id=row["id"],
            username=row["username"],
            balance_paise=row["balance_paise"],
        )

    @property
    def balance(self) -> str:
        return format_paise(self.balance_paise)

    def __str__(self) -> str:
        return f"{self.username} (#{self.id}) balance={self.balance}"


class WalletService:
    def __init__(self, db: Database):
        self.db = db

    # ---------------------------------------------------------------- accounts

    def register(self, username: str, password: str) -> Account:
        clean = (username or "").strip()
        if not (3 <= len(clean) <= 32):
            raise ValidationError("username must be 3-32 characters")
        if not all(c.isalnum() or c == "_" for c in clean):
            raise ValidationError("username may contain only letters, digits and _")

        # bcrypt is intentionally slow; do it OUTSIDE the transaction so we do
        # not hold the write lock for 300ms.
        password_hash = hash_password(password)

        with closing(self.db.connect()) as conn:
            try:
                cur = conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (clean, password_hash),
                )
            except sqlite3.IntegrityError:
                # Let the UNIQUE index be the source of truth. A SELECT-then-
                # INSERT check would be a race between two registrations.
                raise DuplicateUser(f"username '{clean}' is already taken") from None
            return self._get(conn, cur.lastrowid)

    def login(self, username: str, password: str) -> Account:
        with closing(self.db.connect()) as conn:
            row = conn.execute(
                "SELECT id, username, password_hash, balance_paise "
                "FROM users WHERE username = ?",
                ((username or "").strip(),),
            ).fetchone()

        # Same error for "no such user" and "wrong password": otherwise the
        # login form becomes a free tool for discovering valid usernames.
        if row is None or not verify_password(password, row["password_hash"]):
            raise AuthError("invalid username or password")
        return Account.from_row(row)

    def get_account(self, user_id: int) -> Account:
        with closing(self.db.connect()) as conn:
            return self._get(conn, user_id)

    def account_by_username(self, username: str) -> Account:
        """Recipient lookup for transfers. Case-insensitive via COLLATE NOCASE."""
        with closing(self.db.connect()) as conn:
            row = conn.execute(
                "SELECT id, username, balance_paise FROM users WHERE username = ?",
                ((username or "").strip(),),
            ).fetchone()
        if row is None:
            raise UnknownUser(f"no user named '{username}'")
        return Account.from_row(row)

    # ------------------------------------------------------------------- money

    def deposit(self, user_id: int, amount_paise: int) -> Account:
        """Money entering from outside the system: from_user stays NULL."""
        amount = validate_paise(amount_paise)
        with closing(self.db.connect()) as conn:
            with self.db.transaction(conn):
                cur = conn.execute(
                    "UPDATE users SET balance_paise = balance_paise + ? WHERE id = ?",
                    (amount, user_id),
                )
                # No row matched => no such user. Caught inside the transaction
                # so the ledger insert never happens.
                if cur.rowcount != 1:
                    raise UnknownUser(f"no user with id {user_id}")
                conn.execute(
                    "INSERT INTO transactions (from_user, to_user, amount_paise, type, status) "
                    "VALUES (NULL, ?, ?, 'deposit', 'completed')",
                    (user_id, amount),
                )
            return self._get(conn, user_id)

    def withdraw(self, user_id: int, amount_paise: int) -> Account:
        """Money leaving the system: to_user stays NULL."""
        amount = validate_paise(amount_paise)
        with closing(self.db.connect()) as conn:
            with self.db.transaction(conn):
                row = conn.execute(
                    "SELECT balance_paise FROM users WHERE id = ?", (user_id,)
                ).fetchone()
                if row is None:
                    raise UnknownUser(f"no user with id {user_id}")
                if row["balance_paise"] < amount:
                    raise InsufficientFunds(
                        f"balance {format_paise(row['balance_paise'])} "
                        f"is not enough for {format_paise(amount)}"
                    )
                conn.execute(
                    "UPDATE users SET balance_paise = balance_paise - ? WHERE id = ?",
                    (amount, user_id),
                )
                conn.execute(
                    "INSERT INTO transactions (from_user, to_user, amount_paise, type, status) "
                    "VALUES (?, NULL, ?, 'withdrawal', 'completed')",
                    (user_id, amount),
                )
            return self._get(conn, user_id)

    def transfer(self, from_user_id: int, to_user_id: int, amount_paise: int) -> Account:
        """Move money between two users. ATOMIC: debit and credit together.

        CONTRACT -- implement this yourself; every bullet is testable:

        1. validate_paise(amount_paise) first (rejects 0, negatives, non-int).
        2. from_user_id == to_user_id -> raise SelfTransfer, before any SQL.
        3. Reject unknown sender or recipient -> UnknownUser.
        4. Reject an overdraft -> InsufficientFunds.
        5. Exactly one BEGIN IMMEDIATE ... COMMIT. Debit, credit and the single
           ledger row all happen inside it. Any exception -> ROLLBACK, so the
           database can never hold half a transfer.
        6. Pass type='transfer' and status='completed'; the schema CHECK will
           reject the row if from_user/to_user are wrong.
        7. Return the sender's updated Account.

        Things to decide and be ready to defend:
          Design notes (the review questions above, answered):

          * The debit is ONE conditional UPDATE, so the overdraft rule is
            enforced by the predicate itself rather than by a value read into
            Python. A statement cannot be split, so there is no gap to race in.
          * rowcount == 0 on the debit is genuinely ambiguous: no such sender,
            or not enough money. We diagnose with a read *inside this same
            transaction*, after the transfer has already failed and will be
            rolled back anyway -- so the read cannot influence the outcome,
            only the message.
          * No manual ROLLBACK here. Database.transaction() rolls back when the
            exception escapes; doing it ourselves would make the helper try to
            roll back a transaction that no longer exists.
          * Row locking order is moot in SQLite: BEGIN IMMEDIATE grants one
            write lock for the whole database, so there is no lock to acquire in
            the "wrong" order and no deadlock to avoid. In PostgreSQL this would
            need SELECT ... FOR UPDATE in a fixed id order.
        """
        amount = validate_paise(amount_paise)
        if from_user_id == to_user_id:
            raise SelfTransfer("cannot transfer to the same account")

        with closing(self.db.connect()) as conn:
            with self.db.transaction(conn):
                # 1. Debit the sender. The balance condition is part of the
                #    statement, so it cannot be evaluated against a stale row.
                debited = conn.execute(
                    "UPDATE users SET balance_paise = balance_paise - ? "
                    "WHERE id = ? AND balance_paise >= ?",
                    (amount, from_user_id, amount),
                )
                if debited.rowcount != 1:
                    raise self._explain_debit_failure(conn, from_user_id, amount)

                # 2. Credit the recipient. A missing recipient is not fatal to
                #    correctness (the FK would reject the ledger row and unwind
                #    the debit) but a checked rowcount gives a clean error
                #    instead of an IntegrityError leaking out of the service.
                credited = conn.execute(
                    "UPDATE users SET balance_paise = balance_paise + ? WHERE id = ?",
                    (amount, to_user_id),
                )
                if credited.rowcount != 1:
                    raise UnknownUser(f"no user with id {to_user_id}")

                # 3. One ledger row, in the same transaction, so the books and
                #    the balances can never disagree.
                conn.execute(
                    "INSERT INTO transactions (from_user, to_user, amount_paise, type, status) "
                    "VALUES (?, ?, ?, 'transfer', 'completed')",
                    (from_user_id, to_user_id, amount),
                )
            return self._get(conn, from_user_id)

    @staticmethod
    def _explain_debit_failure(conn: sqlite3.Connection, user_id: int, amount: int) -> WalletError:
        """Turn an ambiguous rowcount == 0 into a precise exception.

        Only ever called on the failure path, inside the doomed transaction:
        we are about to roll back, so this read is just message construction.
        """
        row = conn.execute(
            "SELECT balance_paise FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if row is None:
            return UnknownUser(f"no sender with id {user_id}")
        return InsufficientFunds(
            f"balance {format_paise(row['balance_paise'])} "
            f"is not enough for {format_paise(amount)}"
        )

    # ------------------------------------------------------------------ reports

    def history(self, user_id: int, limit: int = 20) -> list[dict]:
        """Newest first. LEFT JOIN because one side is NULL for deposits/withdrawals."""
        sql = """
            SELECT t.id, t.type, t.status, t.amount_paise, t.created_at,
                   fu.username AS from_username,
                   tu.username AS to_username
            FROM transactions AS t
            LEFT JOIN users AS fu ON fu.id = t.from_user
            LEFT JOIN users AS tu ON tu.id = t.to_user
            WHERE t.from_user = ? OR t.to_user = ?
            ORDER BY t.created_at DESC, t.id DESC
            LIMIT ?
        """
        with closing(self.db.connect()) as conn:
            rows = conn.execute(sql, (user_id, user_id, limit)).fetchall()
        return [dict(row) for row in rows]

    def monthly_summary(self, user_id: int) -> list[dict]:
        """Per-month money in / money out, aggregated by the database.

        substr(created_at, 1, 7) is 'YYYY-MM' because created_at is ISO-8601.
        GROUP BY runs on that expression; SUM(CASE WHEN ...) splits the same
        rows into two columns in one pass. (SQLite 3.30+ also offers
        SUM(x) FILTER (WHERE ...) -- same result, newer syntax.)
        """
        sql = """
            SELECT substr(created_at, 1, 7) AS month,
                   SUM(CASE WHEN to_user   = :uid THEN amount_paise ELSE 0 END) AS in_paise,
                   SUM(CASE WHEN from_user = :uid THEN amount_paise ELSE 0 END) AS out_paise,
                   COUNT(*) AS tx_count
            FROM transactions
            WHERE (from_user = :uid OR to_user = :uid)
              AND status = 'completed'
            GROUP BY month
            ORDER BY month DESC
        """
        with closing(self.db.connect()) as conn:
            rows = conn.execute(sql, {"uid": user_id}).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------ helper

    @staticmethod
    def _get(conn: sqlite3.Connection, user_id: int) -> Account:
        row = conn.execute(
            "SELECT id, username, balance_paise FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if row is None:
            raise UnknownUser(f"no user with id {user_id}")
        return Account.from_row(row)
