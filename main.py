"""main.py -- the menu loop. Text in, text out, no business logic.

Everything here is presentation: read a line, convert rupees to paise at the
boundary, call one service method, print a result. Every rule lives in wallet.py,
so the same rules apply whether the caller is a menu, a test, or a web API.
"""

import sqlite3
import sys

from database import Database
from errors import AuthError, WalletError
from money import format_paise, parse_rupees
from wallet import Account, WalletService


def ask(prompt: str) -> str:
    return input(prompt).strip()


def ask_amount() -> int:
    """Rupees as typed -> integer paise. Raises ValidationError on junk."""
    return parse_rupees(ask("Amount (rupees, e.g. 250.00): "))


def pause() -> None:
    input("\n[enter to continue]")


def show(account: Account) -> None:
    print(f"\n  {account.username}  |  balance: {account.balance}")


def show_history(service: WalletService, account: Account) -> None:
    rows = service.history(account.id)
    if not rows:
        print("\n  No transactions yet.")
        return
    print(f"\n  {'id':>4}  {'when':<20}  {'type':<10}  {'amount':>12}  {'from':<10} {'to':<10}")
    print("  " + "-" * 78)
    for row in rows:
        print(
            f"  {row['id']:>4}  {row['created_at'][:19]:<20}  "
            f"{row['type']:<10}  {format_paise(row['amount_paise']):>12}  "
            f"{(row['from_username'] or '-'):<10} {(row['to_username'] or '-'):<10}"
        )


def show_summary(service: WalletService, account: Account) -> None:
    rows = service.monthly_summary(account.id)
    if not rows:
        print("\n  Nothing to summarise yet.")
        return
    print(f"\n  {'month':<8}  {'in':>12}  {'out':>12}  {'net':>12}  {'txns':>5}")
    print("  " + "-" * 60)
    for row in rows:
        net = row["in_paise"] - row["out_paise"]
        print(
            f"  {row['month']:<8}  {format_paise(row['in_paise']):>12}  "
            f"{format_paise(row['out_paise']):>12}  {format_paise(net):>12}  "
            f"{row['tx_count']:>5}"
        )


def logged_in_menu(service: WalletService, account: Account) -> None:
    while True:
        print(
            f"\n--- {account.username} | balance {account.balance} ---\n"
            "  1) Deposit\n"
            "  2) Withdraw\n"
            "  3) Transfer\n"
            "  4) History\n"
            "  5) Monthly summary\n"
            "  6) Refresh balance\n"
            "  0) Log out\n"
        )
        choice = ask("> ")
        try:
            if choice == "1":
                amount = ask_amount()
                account = service.deposit(account.id, amount)
                print(f"  Deposited {format_paise(amount)}. New balance {account.balance}.")
            elif choice == "2":
                amount = ask_amount()
                account = service.withdraw(account.id, amount)
                print(f"  Withdrew {format_paise(amount)}. New balance {account.balance}.")
            elif choice == "3":
                recipient = service.account_by_username(ask("Recipient username: "))
                amount = ask_amount()
                account = service.transfer(account.id, recipient.id, amount)
                print(f"  Sent {format_paise(amount)} to {recipient.username}. New balance {account.balance}.")
            elif choice == "4":
                show_history(service, account)
                pause()
            elif choice == "5":
                show_summary(service, account)
                pause()
            elif choice == "6":
                account = service.get_account(account.id)
                show(account)
            elif choice == "0":
                print("  Logged out.")
                return
            else:
                print("  Unknown option.")
        except NotImplementedError:
            print("  Not implemented yet -- transfer() is the exercise.")
        except WalletError as exc:
            # Expected, user-facing failure. The transaction (if any) already
            # rolled back inside the service.
            print(f"  ✗ {exc}")
        except sqlite3.Error as exc:
            print(f"  Database error: {exc}")


def main(argv: list[str]) -> int:
    db = Database(argv[1] if len(argv) > 1 else "wallet.db")
    db.initialize()
    service = WalletService(db)

    print("=== Digital Wallet ===")
    while True:
        print("\n  1) Register\n  2) Log in\n  0) Quit\n")
        choice = ask("> ")
        try:
            if choice == "1":
                account = service.register(ask("Username: "), ask("Password: "))
                print(f"  Welcome, {account.username}.")
                logged_in_menu(service, account)
            elif choice == "2":
                account = service.login(ask("Username: "), ask("Password: "))
                logged_in_menu(service, account)
            elif choice == "0":
                print("Bye.")
                return 0
            else:
                print("  Unknown option.")
        except AuthError as exc:
            print(f"  ✗ {exc}")
        except WalletError as exc:
            print(f"  ✗ {exc}")
        except sqlite3.Error as exc:
            print(f"  Database error: {exc}")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (KeyboardInterrupt, EOFError):
        print("\nBye.")
        sys.exit(130)
