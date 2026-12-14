# Digital Wallet (CLI)

A command-line wallet in Python 3 backed by SQLite. Register, log in, deposit,
withdraw and transfer money between users, with a full transaction history and a
monthly summary. Money is stored as **integer paise**, passwords are **bcrypt**,
and every transfer is a **single atomic SQL transaction**.

Standard library only, plus `bcrypt`.

```
$ python main.py
=== Digital Wallet ===

  1) Register
  2) Log in
  0) Quit
```

---

## Setup

```bash
git clone <repo-url>
cd <repo>

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements.txt  # bcrypt
python main.py
```

The database file (`wallet.db`) is created on first run. Delete it to start over.
Pass a path to use a different one: `python main.py my_wallet.db`.

Run the test suite:

```bash
python -m unittest tests -v
```

It takes ~30 seconds, and that is not a bug: bcrypt hashing is deliberately slow.

---

## Features

| Feature | Notes |
|---|---|
| Register / login | bcrypt hashes, per-password salt, case-insensitive usernames |
| Deposit | Money entering the system; ledger row has `from_user = NULL` |
| Withdraw | Money leaving; refuses overdrafts |
| Transfer | Atomic debit + credit + one ledger row |
| History | Per user, newest first, both directions, with counterparty names |
| Monthly summary | `GROUP BY` month, money in / out / net / count |

Rejected inputs, each with a distinct error message: zero or negative amounts,
non-integer amounts, amounts with more than 2 decimal places, overdrafts,
self-transfers, unknown users, duplicate usernames, wrong passwords.

---

## Project layout

| File | Responsibility |
|---|---|
| `schema.sql` | Tables, constraints, indexes. The invariants that survive code bugs. |
| `database.py` | `Database`: connections, PRAGMAs, `transaction()` context manager. |
| `wallet.py` | `Account` (frozen snapshot) and `WalletService` (all business rules). |
| `security.py` | bcrypt hashing and verification. |
| `money.py` | Integer paise ↔ rupee text. Decimal parsing, formatting, amount guards. |
| `errors.py` | `WalletError` hierarchy for expected, user-facing failures. |
| `main.py` | Menu loop. Presentation only. |
| `tests.py` | Adversarial suite (43 tests), including a crash mid-transfer. |

The layering is deliberate: `main.py` never touches SQL, and `wallet.py` never
prints. The same rules would apply unchanged behind a web API.

---

## Schema

```sql
users(id, username UNIQUE COLLATE NOCASE, password_hash, balance_paise, created_at)

transactions(id, from_user, to_user, amount_paise, type, status, created_at)
```

**Money is `INTEGER` paise, never `REAL`.** IEEE-754 cannot represent `0.10`
exactly, so float balances drift and equal-looking values stop comparing equal.
Integers make arithmetic exact. Rupees exist only as text at the CLI boundary.

**The schema enforces invariants independently of the code:**

- `CHECK (balance_paise >= 0)` — an overdraft is impossible, even from a bug.
- `CHECK (amount_paise > 0)` — zero and negative amounts cannot be stored.
- `CHECK (from_user <> to_user)` — no self-transfers.
- A shape `CHECK` requires `transfer` to have both sides, `deposit` only
  `to_user`, `withdrawal` only `from_user`.
- `REFERENCES users(id)` — the ledger cannot point at a nonexistent user.
- Tables are `STRICT`, so `'abc'` cannot land in a money column.

`from_user`/`to_user` are nullable on purpose: a deposit has no payer and a
withdrawal has no payee. One time-ordered ledger keeps "my history" and the
monthly `GROUP BY` simple, while the shape `CHECK` prevents nonsense rows.
The alternative — a fake "bank" user with `id = 1` — would need an exemption
from the non-negative balance rule and would contaminate every `SUM` over users.

---

## ACID, and what each letter means here

**Atomicity** — a transfer is debit, credit and ledger row, or nothing. There is
no state where money left one account and did not arrive in the other. Enforced
by `BEGIN IMMEDIATE ... COMMIT`, with `ROLLBACK` on any exception.

**Consistency** — the database moves from one valid state to another. Every
transfer either satisfies all constraints (non-negative balances, matching
ledger shape, existing user ids) or is rolled back. Invariants never hold
"partially".

**Isolation** — concurrent transfers cannot see each other's half-finished work.
`BEGIN IMMEDIATE` takes SQLite's single write lock up front, so writers are
serialised: a second transfer waits (up to `busy_timeout = 5s`) instead of
reading a stale balance. This is also why the `rowcount` check is trustworthy.

**Durability** — once `COMMIT` returns, the change survives a power cut. WAL mode
plus `synchronous = FULL` (the default for rollback-mode commits) means a
committed transfer is on disk before the user sees success.

---

## How `transfer()` works

```python
with closing(self.db.connect()) as conn:
    with self.db.transaction(conn):                  # BEGIN IMMEDIATE
        debited = conn.execute(                      # 1. debit
            "UPDATE users SET balance_paise = balance_paise - ? "
            "WHERE id = ? AND balance_paise >= ?",
            (amount, from_user_id, amount),
        )
        if debited.rowcount != 1:
            raise self._explain_debit_failure(...)   # rolls back

        credited = conn.execute(                     # 2. credit
            "UPDATE users SET balance_paise = balance_paise + ? WHERE id = ?",
            (amount, to_user_id),
        )
        if credited.rowcount != 1:
            raise UnknownUser(...)                   # rolls back

        conn.execute(                                # 3. ledger row
            "INSERT INTO transactions (...) VALUES (..., 'transfer', 'completed')"
        )
    return self._get(conn, from_user_id)             # COMMIT happened here
```

Five decisions worth explaining:

1. **Balances are changed by SQL arithmetic**, never read into Python and written
   back. A stale in-memory balance cannot overwrite a newer one.

2. **The overdraft rule is in the `WHERE` clause.** `balance_paise >= ?` is
   evaluated by the statement against the row it is about to update, so check and
   write cannot be separated. `rowcount` then reports what happened.

3. **`rowcount == 0` is ambiguous** — no such sender, or insufficient funds. The
   code diagnoses it with a `SELECT` *inside the same transaction*, after the
   transfer has already failed and will be rolled back anyway. That read can only
   choose the error message, never change the outcome.

4. **`_get` runs after the `with` block, not inside it.** The `with` block's
   `__exit__` issues `COMMIT`; reading before that would return pre-transfer
   values. (Alternative: read inside the block, after the insert, which also
   works.)

5. **No manual `ROLLBACK`.** `Database.transaction()` rolls back when an exception
   escapes. Calling `ROLLBACK` yourself makes the helper try to roll back a
   transaction that no longer exists, raising
   `sqlite3.OperationalError: cannot rollback - no transaction is active` and
   masking the real error at the worst possible moment.

Why `BEGIN IMMEDIATE` rather than the default `BEGIN DEFERRED`: a deferred
transaction only takes the write lock at the first write, so two connections can
both read, then both try to write, and one fails late with `database is locked`.
`IMMEDIATE` takes the lock at `BEGIN`, so writers queue at the door.

Row-locking order is not an issue here: SQLite has one write lock for the whole
database, so there is no deadlock to avoid. In PostgreSQL this would need
`SELECT ... FOR UPDATE` in a fixed id order.

---

## Tests

`tests.py` is written to fail if the implementation is sloppy:

- **Crash mid-transfer** — a trigger aborts the ledger `INSERT`, i.e. the last
  step, after both `UPDATE`s have run. Balances and ledger must be unchanged.
- **Missing recipient** — debit runs first, then the credit finds nobody; the
  debit must be rolled back, not merely reported.
- **Negative amount** — `balance - (-500)` would *add* money and
  `CHECK (balance >= 0)` would not notice; validation catches it before any SQL.
- **Overdraft, self-transfer, unknown sender** — balances must be byte-identical
  afterwards, and no ledger row may appear.
- **Wrong password, unknown user, corrupt hash** — same message, no crash, no
  username enumeration.
- **Raw SQL attacks** — a float or `'abc'` inserted directly is rejected by the
  schema, not just by the service.
- **Concurrency** — two threads transferring in opposite directions, 10 times
  each; total money must be conserved and no call may fail.
- **Money conservation** — sum of all balances equals deposits minus withdrawals.

---

## Limitations

Kept deliberately small, but known:

- `status = 'failed'` exists in the schema yet is never written: a failed
  transfer rolls back and leaves no row. Persisting failure audits would need a
  *separate* transaction after the rollback, which is a feature, not a fix.
- No rate limiting or lockout on login attempts; bcrypt's cost is the only brake.
- No idempotency keys, so a retried client request could move money twice.
- Single-file SQLite: one writer at a time. Fine for a CLI, not for a service.
- No account deletion or money escrow; `withdraw` assumes money simply leaves.
- Amounts are capped at `10**13` paise (100 crore rupees) to stay well inside
  64-bit range.
