import base64
import hashlib
import hmac
import struct
from typing import Optional, Tuple

ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
MAX_COUNTER = 2**64 - 1


def hotp(key: bytes, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    if not 0 <= counter <= MAX_COUNTER or digits not in (6, 7, 8):
        raise ValueError("invalid counter or digits")
    digest = hmac.new(key, struct.pack(">Q", counter), ALGORITHMS[algorithm]).digest()
    offset = digest[-1] & 15
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff
    return str(value % 10**digits).zfill(digits)


def time_step(unix_time: int, period: int = 30, t0: int = 0) -> int:
    if unix_time < t0:
        raise ValueError("time before origin")
    return (unix_time - t0) // period


def totp(key: bytes, unix_time: int, period: int = 30, t0: int = 0,
         digits: int = 6, algorithm: str = "SHA1") -> str:
    return hotp(key, time_step(unix_time, period, t0), digits, algorithm)


def decode_base32(text: str) -> Tuple[Optional[bytes], Optional[str], bool]:
    if not text:
        return None, "the secret is empty", False
    if len(text) > 1024:
        return None, "the secret is longer than 1024 characters", False
    data = text.rstrip("=")
    pad = len(text) - len(data)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    for i, c in enumerate(data, 1):
        if c not in alphabet:
            reason = ("padding before the end" if c == "=" else
                      "lowercase letter" if "a" <= c <= "z" else
                      "space" if c == " " else "character not in the Base32 alphabet")
            return None, "%s at position %d" % (reason, i), False
    if not data:
        return None, "the secret is empty", False
    if len(data) % 8 in (1, 3, 6):
        return None, "invalid length (%d characters without padding)" % len(data), False
    need = -len(data) % 8
    if pad and pad != need:
        return None, "padding is not the exact count to reach a multiple of 8", False
    unused = len(data) * 5 % 8
    if alphabet.index(data[-1]) & ((1 << unused) - 1):
        return None, "the unused trailing bits are not zero", False
    return base64.b32decode(data + "=" * need), None, pad > 0


def decode_hex(text: str) -> Tuple[Optional[bytes], Optional[str]]:
    if not text:
        return None, "the secret is empty"
    if len(text) > 1280:
        return None, "the secret is longer than 1280 characters"
    for i, c in enumerate(text, 1):
        if c not in "0123456789abcdefABCDEF":
            return None, "character not a hex digit at position %d" % i
    if len(text) % 2:
        return None, "odd number of hex digits"
    return bytes.fromhex(text), None
