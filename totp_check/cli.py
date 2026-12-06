import argparse
import json
import os
import sys
from totp_check import otp, vectors
from totp_check.keyuri import Finding, lint_uri
from totp_check.verify import Attempt, Settings, verify_attempts


def integer(low, high, length=None):
    def parse(value):
        if not value or (length is not None and len(value) > length) or any(c not in "0123456789" for c in value):
            raise argparse.ArgumentTypeError("invalid integer")
        significant = value.lstrip("0") or "0"
        if len(significant) > len(str(high)) or not low <= int(significant) <= high:
            raise argparse.ArgumentTypeError("invalid integer")
        return int(significant)
    return parse


def parser():
    p = argparse.ArgumentParser(prog="totp-check", allow_abbrev=False)
    subs = p.add_subparsers(dest="command", required=True)
    for name in ("vectors", "lint", "code", "verify"):
        sub = subs.add_parser(name, allow_abbrev=False)
        sub.add_argument("--json", action="store_true")
        if name == "lint":
            sub.add_argument("file")
        if name not in ("code", "verify"):
            continue
        source = sub.add_mutually_exclusive_group(required=True)
        source.add_argument("--secret-file")
        source.add_argument("--secret-env")
        sub.add_argument("--secret-format", choices=("base32", "hex"), default="base32")
        sub.add_argument("--algorithm", choices=tuple(otp.ALGORITHMS), default="SHA1")
        sub.add_argument("--digits", type=integer(6, 8), default=6)
        sub.add_argument("--period", type=integer(1, 86400), default=30)
        sub.add_argument("--t0", type=integer(0, 999999999999999, 15), default=0)
        timetype = integer(0, 999999999999999, 15)
        if name == "code":
            group = sub.add_mutually_exclusive_group(required=True)
            group.add_argument("--time", type=timetype)
            group.add_argument("--counter", type=integer(0, otp.MAX_COUNTER, 20))
        else:
            sub.add_argument("--time", type=timetype)
            sub.add_argument("--back", type=integer(0, 10), default=1)
            sub.add_argument("--forward", type=integer(0, 10), default=0)
            group = sub.add_mutually_exclusive_group(required=True)
            group.add_argument("--code")
            group.add_argument("--attempts")
    return p


class InputError(Exception):
    pass


def read_file(opener, path, kind, limit):
    try:
        with opener(path, "rb") as f:
            data = f.read(limit + 1)
    except OSError:
        raise InputError("cannot read the %s file" % kind)
    if len(data) > limit:
        raise InputError("the %s file is larger than %d bytes" % (kind, limit))
    return data


def strip_line(text):
    if text.endswith("\n"):
        text = text[:-1]
        if text.endswith("\r"):
            text = text[:-1]
    return text


def read_attempts(opener, path, t0):
    data = read_file(opener, path, "attempts", 1048576)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("the attempts file is not UTF-8")
    depth, inside, escaped = 0, False, False
    for c in text:
        if inside:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                inside = False
        elif c == '"':
            inside = True
        elif c in "[{":
            depth += 1
            if depth > 2:
                raise InputError("the attempts file is nested too deeply")
        elif c in "]}":
            depth -= 1
    class Pairs(list):
        pass
    def parse_int(value):
        if len(value) > 20:
            raise ValueError()
        return int(value)
    def reject(value):
        raise ValueError()
    try:
        data = json.loads(text, object_pairs_hook=Pairs, parse_int=parse_int, parse_constant=reject)
    except (ValueError, RecursionError):
        raise InputError("the attempts file is not valid JSON")
    if type(data) is not list or len(data) > 10000:
        raise InputError("the attempts file must be a JSON array of at most 10000 objects")
    attempts = []
    for i, row in enumerate(data, 1):
        if not isinstance(row, Pairs) or len(row) != 2 or set(k for k, v in row) != {"code", "time"}:
            raise InputError('attempt %d must be an object with exactly the keys "code" and "time"' % i)
        row = dict(row)
        if type(row["time"]) is not int or not 0 <= row["time"] <= 999999999999999:
            raise InputError("attempt %d: time must be an integer from 0 to 999999999999999" % i)
        if row["time"] < t0:
            raise InputError("attempt %d: time is before --t0" % i)
        if not isinstance(row["code"], str):
            raise InputError("attempt %d: code must be a string" % i)
        attempts.append(Attempt(row["time"], row["code"]))
    return attempts


def get_key(args, opener, environ):
    if args.secret_file is not None:
        text = read_file(opener, args.secret_file, "secret", 4096).decode("latin-1")
    else:
        if args.secret_env not in environ:
            raise InputError("the environment variable is not set")
        text = environ[args.secret_env]
        if len(text) > 4096:
            raise InputError("the secret is larger than 4096 bytes")
    text = strip_line(text)
    if any(not 0x20 <= ord(c) <= 0x7e for c in text):
        raise InputError("the secret is not printable ASCII on one line")
    if args.secret_format == "base32":
        key, reason, _ = otp.decode_base32(text)
        fmt = "Base32"
    else:
        key, reason = otp.decode_hex(text)
        fmt = "hex"
    if reason:
        raise InputError("the secret is not valid %s: %s" % (fmt, reason))
    return key


def finding_dict(f):
    return dict(severity=f.severity, code=f.code, message=f.message)


def main(argv=None, stdout=None, stderr=None, opener=open, environ=None):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    environ = os.environ if environ is None else environ
    try:
        args = parser().parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    lines = []
    def show(f):
        lines.append("%s: %s: %s" % f)
    try:
        if args.command == "lint":
            text = strip_line(read_file(opener, args.file, "URI", 4096).decode("latin-1"))
            findings, echo = lint_uri(text)
            counts = {s: sum(f.severity == s for f in findings) for s in ("error", "warning", "info")}
            failed = counts["error"] > 0
            report = dict(command="lint", file=args.file, uri=echo, findings=[finding_dict(f) for f in findings], counts=counts, verdict="fail" if failed else "pass")
            if echo is not None:
                lines.append("uri: " + echo)
            for f in findings:
                show(f)
            lines.append('%s: %s (%d errors, %d warnings, %d info)' % (json.dumps(args.file), "FAIL" if failed else "PASS", counts["error"], counts["warning"], counts["info"]))
        elif args.command == "vectors":
            rows = vectors.run_vectors(otp.hotp)
            matched = vectors.erratum_2866_matches(otp.hotp)
            passed = sum(r["pass"] for r in rows)
            failed = passed != len(rows)
            report = dict(command="vectors", counts=dict(passed=passed, failed=len(rows)-passed), erratum_2866=dict(checked=12, matched=matched), vectors=rows, verdict="fail" if failed else "pass")
            for r in rows:
                where = "counter %d" % r["counter"] if r["time"] is None else "time %d" % r["time"]
                prefix = "%s: %s %s %s: " % ("pass" if r["pass"] else "fail", r["source"], r["algorithm"], where)
                lines.append(prefix + (r["computed"] if r["pass"] else "expected %s, computed %s" % (r["expected"], r["computed"])))
            lines.append("info: ERRATUM_2866: with the 20-byte seed printed in RFC 6238 Appendix B, %d of 12 SHA256 and SHA512 values match; Appendix A uses 32- and 64-byte seeds" % matched)
            lines.append("vectors: %s (%d passed, %d failed)" % ("FAIL" if failed else "PASS", passed, len(rows)-passed))
        else:
            if args.command == "verify":
                if args.code is not None:
                    if args.time is None:
                        raise InputError("--code needs --time")
                    if args.time < args.t0:
                        raise InputError("--time is before --t0")
                    attempts = [Attempt(args.time, args.code)]
                else:
                    if args.time is not None:
                        raise InputError("--time is only used with --code")
                    attempts = read_attempts(opener, args.attempts, args.t0)
            elif args.time is not None and args.time < args.t0:
                raise InputError("--time is before --t0")
            key = get_key(args, opener, environ)
            findings = []
            if len(key) * 8 < 128:
                findings.append(Finding("warning", "WEAK_SECRET", "the secret is %d bits; RFC 4226 R6 requires at least 128 bits" % (len(key)*8)))
            if args.command == "verify" and (args.back > 1 or args.forward > 1):
                findings.append(Finding("warning", "WIDE_WINDOW", "a window of %d steps back and %d forward is wider than the one time step RFC 6238 Section 5.2 recommends" % (args.back, args.forward)))
            for f in findings:
                show(f)
            if args.command == "code":
                mode = "totp" if args.time is not None else "hotp"
                counter = otp.time_step(args.time, args.period, args.t0) if args.time is not None else args.counter
                code = otp.hotp(key, counter, args.digits, args.algorithm)
                report = dict(command="code", mode=mode, algorithm=args.algorithm, digits=args.digits, counter=counter, code=code, findings=[finding_dict(f) for f in findings])
                lines.append("%s %s counter %d: %s" % (mode, args.algorithm, counter, code))
                failed = False
            else:
                rows = verify_attempts(key, attempts, Settings(args.period, args.t0, args.digits, args.algorithm, args.back, args.forward))
                accepted = sum(r["result"] == "accepted" for r in rows)
                rejected = len(rows) - accepted
                failed = rejected > 0
                report = dict(command="verify", attempts=rows, findings=[finding_dict(f) for f in findings], counts=dict(accepted=accepted, rejected=rejected), verdict="fail" if failed else "pass")
                for r in rows:
                    result = r["result"]
                    if result == "accepted":
                        message = "accepted at offset %d (step %d)" % (r["offset"], r["step"])
                    elif result == "replay":
                        message = "rejected: replay (step %d at offset %d is not after the last accepted step)" % (r["step"], r["offset"])
                    elif result == "no_match":
                        message = "rejected: no match in the window"
                    else:
                        message = "rejected: the code is not %d digits" % args.digits
                    lines.append("attempt %d: time %d: %s" % (r["index"], r["time"], message))
                lines.append("verify: %s (%d accepted, %d rejected)" % ("FAIL" if failed else "PASS", accepted, rejected))
    except InputError as exc:
        print("totp-check: error: " + str(exc), file=stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) if args.json else "\n".join(lines), file=stdout)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
