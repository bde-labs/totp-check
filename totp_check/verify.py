import hmac
from typing import NamedTuple
from totp_check import otp


class Attempt(NamedTuple):
    time: int
    code: str


class Settings(NamedTuple):
    period: int = 30
    t0: int = 0
    digits: int = 6
    algorithm: str = "SHA1"
    back: int = 1
    forward: int = 0


def window_offsets(back, forward):
    yield 0
    for d in range(1, max(back, forward) + 1):
        if d <= back:
            yield -d
        if d <= forward:
            yield d


def verify_attempts(key, attempts, settings):
    rows = []
    highest = None
    for index, attempt in enumerate(attempts, 1):
        result, offset, matched = "malformed", None, None
        if len(attempt.code) == settings.digits and all(c in "0123456789" for c in attempt.code):
            result = "no_match"
            current = otp.time_step(attempt.time, settings.period, settings.t0)
            for delta in window_offsets(settings.back, settings.forward):
                step = current + delta
                if 0 <= step <= otp.MAX_COUNTER and hmac.compare_digest(
                        attempt.code, otp.hotp(key, step, settings.digits, settings.algorithm)):
                    offset, matched = delta, step
                    if highest is not None and step <= highest:
                        result = "replay"
                    else:
                        result, highest = "accepted", step
                    break
        rows.append(dict(index=index, time=attempt.time, result=result, offset=offset, step=matched))
    return rows
