import json
from typing import NamedTuple
from totp_check.otp import decode_base32, MAX_COUNTER


class Finding(NamedTuple):
    severity: str
    code: str
    message: str


def percent_decode(text):
    data = bytearray()
    i = 0
    while i < len(text):
        if text[i] == "%":
            if i + 2 >= len(text) or any(c not in "0123456789abcdefABCDEF" for c in text[i+1:i+3]):
                return None
            data.append(int(text[i+1:i+3], 16))
            i += 3
        else:
            data.extend(text[i].encode("utf-8"))
            i += 1
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def lint_uri(text):
    findings = []
    def add(severity, code, message):
        findings.append(Finding(severity, code, message))
    def stop(code, message):
        add("error", code, message)
        return findings, None
    if not text:
        return stop("BAD_URI", "the file is empty")
    for i, c in enumerate(text, 1):
        if not 0x21 <= ord(c) <= 0x7e:
            return stop("BAD_URI", "character not allowed in a URI at position %d" % i)
    if text[:10].lower() != "otpauth://":
        return stop("BAD_SCHEME", "the URI does not start with otpauth://")
    if "#" in text:
        return stop("BAD_URI", "a fragment (#) is not allowed")
    if "/" not in text[10:]:
        return stop("BAD_URI", "no label: expected otpauth://TYPE/LABEL?PARAMETERS")
    kind, rest = text[10:].split("/", 1)
    if kind not in ("hotp", "totp"):
        return stop("BAD_TYPE", "the type must be hotp or totp")
    label, separator, query = rest.partition("?")
    parts = query.split("&") if query else []
    params, duplicates = {}, set()
    valid_name = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
    known = ("secret", "issuer", "algorithm", "digits", "counter", "period")
    for i, part in enumerate(parts, 1):
        name, eq, value = part.partition("=")
        if not part:
            add("error", "BAD_QUERY", "parameter %d is empty" % i)
        elif not eq or not name or any(c not in valid_name for c in name):
            add("error", "BAD_QUERY", "parameter %d is not name=value" % i)
        elif percent_decode(value) is None:
            add("error", "BAD_QUERY", "parameter %s has a bad percent escape or is not UTF-8" % json.dumps(name))
        elif name in params:
            if name not in duplicates:
                add("error", "DUPLICATE_PARAMETER", "parameter %s appears more than once" % json.dumps(name))
                duplicates.add(name)
        else:
            params[name] = percent_decode(value)
    for name in params:
        if name not in known:
            add("info", "UNKNOWN_PARAMETER", "parameter %s is not in the Key URI format" % json.dumps(name))
    decoded = percent_decode(label)
    prefix = None
    if decoded is None:
        add("error", "BAD_LABEL", "the label has a bad percent escape or is not UTF-8")
    elif decoded.count(":") > 1:
        add("error", "LABEL_COLONS", "the label has more than one colon")
    else:
        if ":" in decoded:
            prefix, account = decoded.split(":", 1)
            account = account.lstrip(" ")
            if not prefix:
                add("error", "BAD_LABEL", "the issuer before the colon is empty")
        else:
            account = decoded
        if not account:
            add("error", "MISSING_ACCOUNT", "the label has no account name")
    key = None
    if "secret" not in params:
        add("error", "MISSING_SECRET", "the secret parameter is missing")
    else:
        key, reason, padded = decode_base32(params["secret"])
        if reason:
            add("error", "BAD_SECRET", "the secret is not valid Base32: " + reason)
        else:
            if len(key) * 8 < 128:
                add("warning", "WEAK_SECRET", "the secret is %d bits; RFC 4226 R6 requires at least 128 bits" % (len(key)*8))
            if padded:
                add("warning", "SECRET_PADDING", "Base32 padding should be omitted")
    if not params.get("issuer"):
        add("warning", "NO_ISSUER", "the issuer parameter is missing or empty")
    elif prefix is not None and prefix != params["issuer"]:
        add("warning", "ISSUER_MISMATCH", "the label prefix and the issuer parameter differ")
    def ignored(value):
        add("info", "MAY_BE_IGNORED", value + " may be ignored by some Google Authenticator versions")
    if "algorithm" in params:
        value = params["algorithm"]
        if value not in ("SHA1", "SHA256", "SHA512"):
            add("error", "BAD_ALGORITHM", "algorithm must be SHA1, SHA256 or SHA512")
        elif value != "SHA1":
            ignored("algorithm=" + value)
    if "digits" in params:
        if params["digits"] not in ("6", "8"):
            add("error", "BAD_DIGITS", "digits must be 6 or 8")
        elif params["digits"] == "8":
            ignored("digits=8")
    def number(value, length, low, high):
        return bool(value) and len(value) <= length and all(c in "0123456789" for c in value) and low <= int(value) <= high
    if "counter" in params:
        if kind == "totp":
            add("warning", "UNUSED_PARAMETER", "counter is only used with hotp")
        elif not number(params["counter"], 20, 0, MAX_COUNTER):
            add("error", "BAD_COUNTER", "counter must be an integer from 0 to 2^64-1")
    elif kind == "hotp":
        add("error", "MISSING_COUNTER", "hotp needs a counter parameter")
    if "period" in params:
        value = params["period"]
        if kind == "hotp":
            add("warning", "UNUSED_PARAMETER", "period is only used with totp")
        elif not number(value, 5, 1, 86400):
            add("error", "BAD_PERIOD", "period must be an integer from 1 to 86400")
        elif int(value) != 30:
            ignored("period=%d" % int(value))
    echo = text[:10] + kind + "/" + label
    if separator:
        redacted = []
        for part in parts:
            name, eq, value = part.partition("=")
            if not part:
                redacted.append("")
            elif not eq or not name or any(c not in valid_name for c in name):
                redacted.append("<malformed>")
            elif name.lower() == "secret":
                redacted.append(name + ("=<redacted:%d bits>" % (len(key)*8) if key is not None else "=<redacted>"))
            elif name in known:
                redacted.append(part)
            else:
                redacted.append(name + "=<redacted>")
        echo += "?" + "&".join(redacted)
    return findings, echo
