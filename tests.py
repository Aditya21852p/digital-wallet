"""tests.py -- the adversarial suite: it tries to break the wallet.

    python -m unittest tests -v

Every test runs against a throwaway SQLite file, so nothing touches wallet.db.
"""

import glob
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing

from database import Database
from errors import (
    AuthError,
    DuplicateUser,
    InsufficientFunds,
    SelfTransfer,
    UnknownUser,
    ValidationError,
)
from money import format_paise, parse_rupees
from security import hash_password, verify_password
from wallet import WalletService

PASSWORD = "password123"  # >= 8 chars, satisfies security.MIN_PASSWORD_LENGTH
RS = 100                  # one rupee in paise


class WalletTestCase(unittest.TestCase):
    """Fresh database per test. Isolation is the whole point of setUp."""

    def setUp(self) -> None:
        fd, self.path = tempfile.mkstemp(prefix="wallet_test_", suffix=".db")
        os.close(fd)
        self.db = Database(self.path)
        self.db.initialize()
        self.service = WalletService(self.db)

    def tearDown(self) -> None:
        # WAL leaves -wal/-shm siblings; Windows refuses to delete open files.
        for name in glob.glob(self.path + "*"):
            try:
                os.remove(name)
            except OSError:
                pass

    # helpers ---------------------------------------------------------------

    def user(self, name: str, balance_rupees: int = 0):
        account = self.service.register(name, PASSWORD)
        if balance_rupees:
            account = self.service.deposit(account.id, balance_rupees * RS)
        return account

    def balance(self, user_id: int) -> int:
        return self.service.get_account(user_id).balance_paise

    def total_money(self) -> int:
        with closing(self.db.connect()) as conn:
            return conn.execute("SELECT COALESCE(SUM(balance_paise), 0) AS t FROM users").fetchone()["t"]

    def ledger_count(self) -> int:
        with closing(self.db.connect()) as conn:
            return conn.execute("SELECT COUNT(*) AS n FROM transactions").fetchone()["n"]


class TestSchema(WalletTestCase):
    def test_tables_exist(self) -> None:
        with closing(self.db.connect()) as conn:
            names = {r["name"] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
        self.assertIn("users", names)
        self.assertIn("transactions", names)

    def test_money_columns_are_integers(self) -> None:
        with closing(self.db.connect()) as conn:
            for table, column in (("users", "balance_paise"), ("transactions", "amount_paise")):
                row = conn.execute(
                    "SELECT type FROM pragma_table_info(?) WHERE name = ?", (table, column)
                ).fetchone()
                self.assertEqual(row["type"], "INTEGER")

    def test_raw_float_is_rejected(self) -> None:
        # Bypass the service entirely: the schema alone must refuse a float.
        with closing(self.db.connect()) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO users (username, password_hash, balance_paise) VALUES (?, ?, ?)",
                    ("floaty", hash_password(PASSWORD), 10.5),
                )

    def test_zero_and_negative_amounts_rejected_by_schema(self) -> None:
        alice = self.user("alice")
        with closing(self.db.connect()) as conn:
            for amount in (0, -1):
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        "INSERT INTO transactions (from_user, to_user, amount_paise, type, status) "
                        "VALUES (?, ?, ?, 'transfer', 'completed')",
                        (alice.id, alice.id, amount),
                    )

    def test_self_transfer_row_rejected_by_schema(self) -> None:
        alice = self.user("alice")
        with closing(self.db.connect()) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO transactions (from_user, to_user, amount_paise, type, status) "
                    "VALUES (?, ?, 100, 'transfer', 'completed')",
                    (alice.id, alice.id),
                )

    def test_malformed_deposit_row_rejected_by_schema(self) -> None:
        # A deposit must have exactly one populated side.
        alice = self.user("alice")
        with closing(self.db.connect()) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO transactions (from_user, to_user, amount_paise, type, status) "
                    "VALUES (?, ?, 100, 'deposit', 'completed')",
                    (alice.id, alice.id),
                )

    def test_foreign_key_is_enforced(self) -> None:
        with closing(self.db.connect()) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO transactions (from_user, to_user, amount_paise, type, status) "
                    "VALUES (99999, NULL, 100, 'withdrawal', 'completed')",
                )


class TestPasswords(WalletTestCase):
    def test_plaintext_is_never_stored(self) -> None:
        self.user("alice")
        with closing(self.db.connect()) as conn:
            stored = conn.execute("SELECT password_hash FROM users").fetchone()["password_hash"]
        self.assertNotEqual(stored, PASSWORD)
        self.assertNotIn(PASSWORD, stored)
        self.assertTrue(stored.startswith("$2b$"))

    def test_same_password_gets_different_hashes(self) -> None:
        # Salt is per-hash, so identical passwords must not collide.
        self.assertNotEqual(hash_password(PASSWORD), hash_password(PASSWORD))

    def test_wrong_password_is_rejected(self) -> None:
        self.user("alice")
        with self.assertRaises(AuthError):
            self.service.login("alice", "wrong-password")

    def test_unknown_user_and_wrong_password_look_identical(self) -> None:
        self.user("alice")
        messages = set()
        for username, password in (("alice", "wrong-password"), ("nobody", PASSWORD)):
            with self.assertRaises(AuthError) as ctx:
                self.service.login(username, password)
            messages.add(str(ctx.exception))
        self.assertEqual(len(messages), 1, "errors must not reveal which part was wrong")

    def test_login_is_case_insensitive(self) -> None:
        self.user("Alice")
        self.assertEqual(self.service.login("aLiCe", PASSWORD).username, "Alice")

    def test_duplicate_username_different_case_rejected(self) -> None:
        self.user("Alice")
        with self.assertRaises(DuplicateUser):
            self.service.register("alice", PASSWORD)

    def test_short_password_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            self.service.register("shorty", "abc")

    def test_corrupt_hash_does_not_crash_login(self) -> None:
        alice = self.user("alice")
        with closing(self.db.connect()) as conn:
            conn.execute("UPDATE users SET password_hash = 'not-a-bcrypt-hash' WHERE id = ?",
                         (alice.id,))
        with self.assertRaises(AuthError):
            self.service.login("alice", PASSWORD)

    def test_verify_password_directly(self) -> None:
        hashed = hash_password(PASSWORD)
        self.assertTrue(verify_password(PASSWORD, hashed))
        self.assertFalse(verify_password(PASSWORD + "x", hashed))


class TestAmounts(WalletTestCase):
    def test_negative_amount_rejected_everywhere(self) -> None:
        alice = self.user("alice", 100)
        bob = self.user("bob")
        for action in (
            lambda: self.service.deposit(alice.id, -500),
            lambda: self.service.withdraw(alice.id, -500),
            lambda: self.service.transfer(alice.id, bob.id, -500),
        ):
            with self.assertRaises(ValidationError):
                action()

    def test_zero_amount_rejected(self) -> None:
        alice = self.user("alice")
        with self.assertRaises(ValidationError):
            self.service.deposit(alice.id, 0)

    def test_float_and_bool_rejected(self) -> None:
        alice = self.user("alice")
        for bad in (10.5, True, "100", None):
            with self.assertRaises(ValidationError):
                self.service.deposit(alice.id, bad)

    def test_negative_amount_does_not_add_money(self) -> None:
        # The subtle one: balance - (-500) would *increase* the balance, and
        # CHECK (balance >= 0) would not notice. Validation must happen first.
        alice = self.user("alice", 100)
        before = self.balance(alice.id)
        with self.assertRaises(ValidationError):
            self.service.withdraw(alice.id, -50 * RS)
        self.assertEqual(self.balance(alice.id), before)


class TestParseRupees(unittest.TestCase):
    def test_round_amounts(self) -> None:
        self.assertEqual(parse_rupees("12.34"), 1234)
        self.assertEqual(parse_rupees("0.01"), 1)
        self.assertEqual(parse_rupees(" 1,000.50 "), 100050)
        self.assertEqual(parse_rupees("7"), 700)

    def test_bad_amounts(self) -> None:
        for text in ("", "abc", "0", "-5", "12.345", "NaN", "Infinity"):
            with self.assertRaises(ValidationError, msg=f"accepted {text!r}"):
                parse_rupees(text)

    def test_formatting_never_loses_paise(self) -> None:
        self.assertEqual(format_paise(1234), "Rs 12.34")
        self.assertEqual(format_paise(5), "Rs 0.05")
        self.assertEqual(format_paise(0), "Rs 0.00")
        self.assertEqual(format_paise(-1234), "-Rs 12.34")


class TestDepositWithdraw(WalletTestCase):
    def test_deposit_adds_money(self) -> None:
        alice = self.user("alice")
        self.assertEqual(self.service.deposit(alice.id, 250 * RS).balance_paise, 25000)

    def test_withdraw_subtracts_money(self) -> None:
        alice = self.user("alice", 100)
        self.assertEqual(self.service.withdraw(alice.id, 40 * RS).balance_paise, 6000)

    def test_withdraw_whole_balance_is_allowed(self) -> None:
        alice = self.user("alice", 100)
        self.assertEqual(self.service.withdraw(alice.id, 100 * RS).balance_paise, 0)

    def test_overdraft_rejected_and_balance_untouched(self) -> None:
        alice = self.user("alice", 100)
        with self.assertRaises(InsufficientFunds):
            self.service.withdraw(alice.id, 100 * RS + 1)
        self.assertEqual(self.balance(alice.id), 10000)

    def test_deposit_to_unknown_user_rejected(self) -> None:
        with self.assertRaises(UnknownUser):
            self.service.deposit(424242, 100)

    def test_unknown_user_leaves_no_ledger_row(self) -> None:
        with self.assertRaises(UnknownUser):
            self.service.deposit(424242, 100)
        self.assertEqual(self.ledger_count(), 0)


class TestTransfer(WalletTestCase):
    def test_happy_path_moves_money_both_sides(self) -> None:
        alice = self.user("alice", 100)
        bob = self.user("bob", 50)
        self.service.transfer(alice.id, bob.id, 30 * RS)
        self.assertEqual(self.balance(alice.id), 7000)
        self.assertEqual(self.balance(bob.id), 8000)
        self.assertEqual(self.total_money(), 15000)

    def test_one_ledger_row_per_transfer(self) -> None:
        alice = self.user("alice", 100)
        bob = self.user("bob")
        self.service.transfer(alice.id, bob.id, 10 * RS)
        with closing(self.db.connect()) as conn:
            rows = conn.execute("SELECT * FROM transactions WHERE type = 'transfer'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["from_user"], alice.id)
        self.assertEqual(rows[0]["to_user"], bob.id)
        self.assertEqual(rows[0]["amount_paise"], 1000)
        self.assertEqual(rows[0]["status"], "completed")

    def test_entire_balance_can_be_transferred(self) -> None:
        alice = self.user("alice", 100)
        bob = self.user("bob")
        self.service.transfer(alice.id, bob.id, 100 * RS)
        self.assertEqual(self.balance(alice.id), 0)
        self.assertEqual(self.balance(bob.id), 10000)

    def test_self_transfer_rejected(self) -> None:
        alice = self.user("alice", 100)
        with self.assertRaises(SelfTransfer):
            self.service.transfer(alice.id, alice.id, 10 * RS)
        self.assertEqual(self.balance(alice.id), 10000)

    def test_overdraft_rejected_and_balances_untouched(self) -> None:
        alice = self.user("alice", 100)
        bob = self.user("bob", 50)
        with self.assertRaises(InsufficientFunds):
            self.service.transfer(alice.id, bob.id, 100 * RS + 1)
        self.assertEqual(self.balance(alice.id), 10000)
        self.assertEqual(self.balance(bob.id), 5000)

    def test_unknown_sender_rejected(self) -> None:
        bob = self.user("bob")
        with self.assertRaises(UnknownUser):
            self.service.transfer(424242, bob.id, 100)
        self.assertEqual(self.balance(bob.id), 0)

    def test_unknown_recipient_rolls_back_the_debit(self) -> None:
        # "Failed mid-way": the debit runs first, then the credit finds nobody.
        # If the transaction were not atomic, alice would be 100 short.
        alice = self.user("alice", 100)
        with self.assertRaises(UnknownUser):
            self.service.transfer(alice.id, 424242, 40 * RS)
        self.assertEqual(self.balance(alice.id), 10000)
        self.assertEqual(self.ledger_count(), 1)  # only the deposit

    def test_crash_after_debit_rolls_everything_back(self) -> None:
        """Force a failure after the money has already moved.

        A trigger aborts the ledger INSERT -- i.e. the last step -- so both
        UPDATEs have already run. Only the transaction can undo them.
        """
        alice = self.user("alice", 100)
        bob = self.user("bob", 0)
        with closing(self.db.connect()) as conn:
            conn.execute(
                "CREATE TRIGGER boom BEFORE INSERT ON transactions "
                "WHEN NEW.type = 'transfer' "
                "BEGIN SELECT RAISE(ABORT, 'simulated crash'); END"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.service.transfer(alice.id, bob.id, 50 * RS)

        self.assertEqual(self.balance(alice.id), 10000)
        self.assertEqual(self.balance(bob.id), 0)
        self.assertEqual(self.total_money(), 10000)
        with closing(self.db.connect()) as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM transactions WHERE type = 'transfer'"
                ).fetchone()["n"],
                0,
            )

    def test_money_is_conserved_across_many_transfers(self) -> None:
        alice = self.user("alice", 100)
        bob = self.user("bob", 100)
        for _ in range(10):
            self.service.transfer(alice.id, bob.id, 7 * RS)
            self.service.transfer(bob.id, alice.id, 3 * RS)
        self.assertEqual(self.total_money(), 20000)

    def test_concurrent_transfers_lose_no_money(self) -> None:
        """Two writers at once: BEGIN IMMEDIATE serialises them or we fail."""
        alice = self.user("alice", 1000)
        bob = self.user("bob", 1000)
        errors: list[BaseException] = []
        start = threading.Barrier(2)

        def worker(src: int, dst: int) -> None:
            try:
                start.wait(timeout=5)
                for _ in range(10):
                    self.service.transfer(src, dst, 1 * RS)
            except BaseException as exc:  # noqa: BLE001 - recorded, then asserted
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(alice.id, bob.id)),
            threading.Thread(target=worker, args=(bob.id, alice.id)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        self.assertEqual(errors, [], f"concurrent transfers raised: {errors}")
        self.assertEqual(self.total_money(), 200000)


class TestReports(WalletTestCase):
    def test_history_shows_both_directions(self) -> None:
        alice = self.user("alice", 100)
        bob = self.user("bob")
        self.service.transfer(alice.id, bob.id, 25 * RS)
        self.service.deposit(bob.id, 5 * RS)

        rows = self.service.history(alice.id)
        self.assertEqual(len(rows), 2)  # her deposit in, her transfer out
        transfer_row = next(r for r in rows if r["type"] == "transfer")
        self.assertEqual(transfer_row["from_username"], "alice")
        self.assertEqual(transfer_row["to_username"], "bob")
        deposit_row = next(r for r in rows if r["type"] == "deposit")
        self.assertIsNone(deposit_row["from_username"])
        self.assertEqual(deposit_row["to_username"], "alice")

        # The same transfer must appear in the recipient's history too, from
        # the other side, plus his own deposit.
        bob_rows = self.service.history(bob.id)
        self.assertEqual(len(bob_rows), 2)
        self.assertEqual(
            {r["type"] for r in bob_rows}, {"deposit", "transfer"}
        )
        bob_transfer = next(r for r in bob_rows if r["type"] == "transfer")
        self.assertEqual(bob_transfer["from_username"], "alice")
        self.assertEqual(bob_transfer["to_username"], "bob")

    def test_history_is_newest_first(self) -> None:
        alice = self.user("alice", 100)
        for amount in (10, 20, 30):
            self.service.withdraw(alice.id, amount * RS)
        rows = [r for r in self.service.history(alice.id) if r["type"] == "withdrawal"]
        self.assertEqual([r["amount_paise"] for r in rows], [3000, 2000, 1000])

    def test_monthly_summary_groups_by_month(self) -> None:
        alice = self.user("alice", 100)
        bob = self.user("bob")
        self.service.deposit(alice.id, 50 * RS)
        self.service.transfer(alice.id, bob.id, 25 * RS)
        self.service.withdraw(alice.id, 10 * RS)

        summary = self.service.monthly_summary(alice.id)
        self.assertEqual(len(summary), 1)
        month = summary[0]
        self.assertRegex(month["month"], r"^\d{4}-\d{2}$")
        self.assertEqual(month["in_paise"], 15000)   # 100 + 50 in
        self.assertEqual(month["out_paise"], 3500)   # 25 + 10 out
        self.assertEqual(month["tx_count"], 4)

    def test_failed_transfers_do_not_appear_in_history(self) -> None:
        alice = self.user("alice", 100)
        bob = self.user("bob")
        before = len(self.service.history(alice.id))
        with self.assertRaises(InsufficientFunds):
            self.service.transfer(alice.id, bob.id, 500 * RS)
        self.assertEqual(len(self.service.history(alice.id)), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
