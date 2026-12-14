"""money.py -- the only place rupees and paise meet.

Rule for the whole project: paise are integers and live in the database;
rupees exist only as text at the CLI boundary. There is no float anywhere.

Decimal, not float, for parsing: float("0.1") is already 0.1000000000000000055,
and multiplying by 100 can land on 9.999999999999998, which int() truncates to 9.
Decimal does base-10 arithmetic exactly, so "0.1" is exactly one tenth.
"""

from decimal import Decimal, InvalidOperation

from errors import ValidationError

# 100 crore rupees in paise. A cap keeps a typo like 1e12 from being accepted
# and keeps everything inside SQLite's 64-bit INTEGER.
MAX_AMOUNT_PAISE = 10**13


def validate_paise(amount_paise: int) -> int:
    """Guard used by every service method: positive, integral, sane."""
    # bool is a subclass of int in Python: True would sail through as 1.
    if isinstance(amount_paise, bool) or not isinstance(amount_paise, int):
        raise ValidationError("amount must be an integer number of paise")
    if amount_paise <= 0:
        raise ValidationError("amount must be greater than zero")
    if amount_paise > MAX_AMOUNT_PAISE:
        raise ValidationError("amount is unreasonably large")
    return amount_paise


def parse_rupees(text: str) -> int:
    """'12.34' -> 1234. Rejects anything that is not an exact rupee amount."""
    cleaned = (text or "").strip().replace(",", "")
    if not cleaned:
        raise ValidationError("amount is required")
    try:
        amount = Decimal(cleaned)
    except InvalidOperation:
        raise ValidationError(f"'{text}' is not a number") from None
    if not amount.is_finite():
        raise ValidationError("amount must be a finite number")
    if amount != amount.quantize(Decimal("0.01")):
        raise ValidationError("amount may have at most 2 decimal places")
    paise = int(amount * 100)
    return validate_paise(paise)


def format_paise(paise: int) -> str:
    """1234 -> 'Rs 12.34'. String formatting only; no division into a float."""
    sign = "-" if paise < 0 else ""
    paise = abs(paise)
    return f"{sign}Rs {paise // 100}.{paise % 100:02d}"
