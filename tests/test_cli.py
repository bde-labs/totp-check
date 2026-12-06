import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from totp_check import cli, otp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED20 = b"12345678901234567890"
WIKI1 = "JBSWY3DPEHPK3PXP"
WIKI2 = "HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ"
SEED20_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def sample_opener(path, mode):
    return open(os.path.join(ROOT, path), mode)


def dict_opener(files):
    def opener(path, mode):
        if path not in files:
            raise OSError("missing")
        return io.BytesIO(files[path])
    return opener


def run(argv, opener=sample_opener, environ=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stderr(io.StringIO()) as argparse_err:
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(argv, stdout=out, stderr=err, opener=opener, environ=environ or {})
    return code, out.getvalue(), err.getvalue() + argparse_err.getvalue()


LINT_1 = """uri: otpauth://totp/Example:alice?secret=<redacted:80 bits>&issuer=Example
warning: WEAK_SECRET: the secret is 80 bits; RFC 4226 R6 requires at least 128 bits
"samples/wiki-example-1.uri": PASS (0 errors, 1 warnings, 0 info)
"""

LINT_2 = """uri: otpauth://totp/ACME%20Co:john.doe?secret=<redacted:160 bits>&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30
"samples/wiki-example-2.uri": PASS (0 errors, 0 warnings, 0 info)
"""

LINT_BAD = """uri: otpauth://hotp/Example:alice:bob?secret=<redacted>&digits=7&period=30
error: LABEL_COLONS: the label has more than one colon
error: BAD_SECRET: the secret is not valid Base32: lowercase letter at position 1
warning: NO_ISSUER: the issuer parameter is missing or empty
error: BAD_DIGITS: digits must be 6 or 8
error: MISSING_COUNTER: hotp needs a counter parameter
warning: UNUSED_PARAMETER: period is only used with totp
"samples/bad-hotp.uri": FAIL (4 errors, 2 warnings, 0 info)
"""

VERIFY_CLEAN = """attempt 1: time 59: accepted at offset 0 (step 1)
attempt 2: time 95: accepted at offset -1 (step 2)
attempt 3: time 120: accepted at offset 0 (step 4)
verify: PASS (3 accepted, 0 rejected)
"""

VERIFY_REPLAY = """attempt 1: time 59: accepted at offset 0 (step 1)
attempt 2: time 60: rejected: replay (step 1 at offset -1 is not after the last accepted step)
attempt 3: time 95: accepted at offset -1 (step 2)
attempt 4: time 150: rejected: no match in the window
attempt 5: time 151: rejected: the code is not 8 digits
verify: FAIL (2 accepted, 3 rejected)
"""

SHA1_FILE = ["--secret-file", "samples/rfc-sha1.b32"]


class CliTests(unittest.TestCase):
    def test_sample_transcripts(self):
        cases = [
            (["lint", "samples/wiki-example-1.uri"], 0, LINT_1),
            (["lint", "samples/wiki-example-2.uri"], 0, LINT_2),
            (["lint", "samples/bad-hotp.uri"], 1, LINT_BAD),
            (["verify"] + SHA1_FILE + ["--digits", "8", "--attempts", "samples/attempts-clean.json"],
             0, VERIFY_CLEAN),
            (["verify"] + SHA1_FILE + ["--digits", "8", "--attempts", "samples/attempts-replay.json"],
             1, VERIFY_REPLAY),
            (["code"] + SHA1_FILE + ["--digits", "8", "--time", "59"], 0, "totp SHA1 counter 1: 94287082\n"),
            (["code"] + SHA1_FILE + ["--counter", "4294967301"], 0, "hotp SHA1 counter 4294967301: 250721\n"),
            (["code", "--secret-file", "samples/rfc-sha256.hex", "--secret-format", "hex",
              "--algorithm", "SHA256", "--digits", "8", "--time", "1111111109"],
             0, "totp SHA256 counter 37037036: 68084774\n"),
            (["code", "--secret-file", "samples/rfc-sha512.hex", "--secret-format", "hex",
              "--algorithm", "SHA512", "--digits", "8", "--time", "20000000000"],
             0, "totp SHA512 counter 666666666: 47863826\n"),
            (["code"] + SHA1_FILE + ["--time", "100", "--t0", "10", "--period", "45"],
             0, "totp SHA1 counter 2: 359152\n"),
            (["verify"] + SHA1_FILE + ["--digits", "8", "--time", "119", "--code", "94287082", "--back", "2"],
             0, "warning: WIDE_WINDOW: a window of 2 steps back and 0 forward is wider than the one time "
                "step RFC 6238 Section 5.2 recommends\n"
                "attempt 1: time 119: accepted at offset -2 (step 1)\n"
                "verify: PASS (1 accepted, 0 rejected)\n"),
            (["verify"] + SHA1_FILE + ["--digits", "8", "--time", "119", "--code", "94287082"],
             1, "attempt 1: time 119: rejected: no match in the window\n"
                "verify: FAIL (0 accepted, 1 rejected)\n"),
        ]
        for argv, status, expected in cases:
            code, out, err = run(argv)
            self.assertEqual((code, out, err), (status, expected, ""), argv)

    def test_vectors_output(self):
        code, out, err = run(["vectors"])
        lines = out.splitlines()
        self.assertEqual((code, err, len(lines)), (0, "", 30))
        self.assertEqual(lines[0], "pass: RFC 4226 SHA1 counter 0: 755224")
        self.assertEqual(lines[10], "pass: RFC 6238 SHA1 time 59: 94287082")
        self.assertEqual(lines[27], "pass: RFC 6238 SHA512 time 20000000000: 47863826")
        self.assertEqual(lines[28], "info: ERRATUM_2866: with the 20-byte seed printed in RFC 6238 Appendix B, "
                                    "0 of 12 SHA256 and SHA512 values match; Appendix A uses 32- and 64-byte seeds")
        self.assertEqual(lines[29], "vectors: PASS (28 passed, 0 failed)")
        with mock.patch.object(otp, "hotp", lambda key, counter, digits=6, algorithm="SHA1": "0" * digits):
            code, out, err = run(["vectors"])
        lines = out.splitlines()
        self.assertEqual(code, 1)
        self.assertEqual(lines[0], "fail: RFC 4226 SHA1 counter 0: expected 755224, computed 000000")
        self.assertEqual(lines[29], "vectors: FAIL (0 passed, 28 failed)")

    def test_json_reports(self):
        code, out, _ = run(["vectors", "--json"])
        report = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(sorted(report), ["command", "counts", "erratum_2866", "vectors", "verdict"])
        self.assertEqual(report["counts"], {"failed": 0, "passed": 28})
        self.assertEqual(report["erratum_2866"], {"checked": 12, "matched": 0})
        self.assertEqual(report["vectors"][10], {"algorithm": "SHA1", "computed": "94287082", "counter": 1,
                                                 "expected": "94287082", "pass": True, "source": "RFC 6238",
                                                 "time": 59})
        code, out, _ = run(["lint", "samples/bad-hotp.uri", "--json"])
        report = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(report["counts"], {"error": 4, "info": 0, "warning": 2})
        self.assertEqual(report["file"], "samples/bad-hotp.uri")
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["findings"][0], {"code": "LABEL_COLONS", "message": "the label has more than one colon",
                                                 "severity": "error"})
        self.assertTrue(report["uri"].startswith("otpauth://hotp/"))
        self.assertTrue(out.endswith("}\n"))
        code, out, _ = run(["code"] + SHA1_FILE + ["--digits", "8", "--time", "59", "--json"])
        self.assertEqual(json.loads(out), {"algorithm": "SHA1", "code": "94287082", "command": "code", "counter": 1,
                                           "digits": 8, "findings": [], "mode": "totp"})
        code, out, _ = run(["verify"] + SHA1_FILE + ["--digits", "8", "--attempts", "samples/attempts-replay.json",
                                                     "--json"])
        report = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(report["counts"], {"accepted": 2, "rejected": 3})
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["attempts"][1], {"index": 2, "offset": -1, "result": "replay", "step": 1, "time": 60})
        self.assertEqual([a["result"] for a in report["attempts"]],
                         ["accepted", "replay", "accepted", "no_match", "malformed"])
        env = {"WIKI": WIKI1 + "\n"}
        code, out, _ = run(["code", "--secret-env", "WIKI", "--time", "0", "--json"], environ=env)
        self.assertEqual(json.loads(out)["findings"], [
            {"code": "WEAK_SECRET", "message": "the secret is 80 bits; RFC 4226 R6 requires at least 128 bits",
             "severity": "warning"}])

    def test_usage_errors(self):
        self.assertEqual(run(["--help"])[0], 0)
        self.assertEqual(run(["lint", "--help"])[0], 0)
        usage = [
            [],
            ["nope"],
            ["lint"],
            ["code", "--time", "59"],
            ["code"] + SHA1_FILE,
            ["code"] + SHA1_FILE + ["--time", "59", "--counter", "1"],
            ["code"] + SHA1_FILE + ["--secret-env", "X", "--time", "59"],
            ["code"] + SHA1_FILE + ["--time", "59", "--digits", "9"],
            ["code"] + SHA1_FILE + ["--time", "59", "--digits", "5"],
            ["code"] + SHA1_FILE + ["--time", "-1"],
            ["code"] + SHA1_FILE + ["--time", "1e3"],
            ["code"] + SHA1_FILE + ["--time", "1" * 16],
            ["code"] + SHA1_FILE + ["--counter", "18446744073709551616"],
            ["code"] + SHA1_FILE + ["--time", "59", "--period", "0"],
            ["code"] + SHA1_FILE + ["--time", "59", "--period", "86401"],
            ["code"] + SHA1_FILE + ["--time", "59", "--algorithm", "sha1"],
            ["code"] + SHA1_FILE + ["--time", "59", "--secret-format", "raw"],
            ["verify"] + SHA1_FILE + ["--time", "59"],
            ["verify"] + SHA1_FILE + ["--code", "1", "--attempts", "a.json", "--time", "59"],
            ["verify"] + SHA1_FILE + ["--code", "1", "--time", "59", "--back", "11"],
            ["verify"] + SHA1_FILE + ["--code", "1", "--time", "59", "--forward", "-1"],
            ["vectors", "extra"],
            ["code", "--secret-f", "samples/rfc-sha1.b32", "--time", "59"],
            ["lint", "samples/bad-hotp.uri", "--js"],
        ]
        for argv in usage:
            code, out, _ = run(argv)
            self.assertEqual((code, out), (2, ""), argv)

    def test_input_errors_table(self):
        good = SEED20_B32.encode()
        files = {
            "big": b"A" * 4097,
            "max": b"G" * 4096,
            "nonascii": b"GEZDGNBV\xc3\xa9",
            "twolines": b"GEZDGNBV\nGEZDGNBV\n",
            "lower": b"gezdgnbvgy3tqojqgezdgnbvgy3tqojq\n",
            "badhex": b"3132zz\n",
            "good": good + b"\r\n",
            "bigjson": b" " * 1048577,
            "deep": b"[[[1]]]",
            "deepstr": b'[{"time": 59, "code": "[[[[["}]',
            "notjson": b"[{]",
            "nan": b'[{"time": NaN, "code": "1"}]',
            "notutf8": b'["\xff"]',
            "object": b'{"time": 59, "code": "1"}',
            "toomany": b"[" + b",".join([b'{"time":1,"code":"1"}'] * 10001) + b"]",
            "extrakey": b'[{"time": 59, "code": "1", "x": 1}]',
            "dupkey": b'[{"time": 59, "time": 60, "code": "1"}]',
            "booltime": b'[{"time": true, "code": "1"}]',
            "floattime": b'[{"time": 59.0, "code": "1"}]',
            "bigtime": b'[{"time": 1000000000000000, "code": "1"}]',
            "longint": b'[{"time": 1' + b"0" * 30 + b', "code": "1"}]',
            "early": b'[{"time": 5, "code": "1"}]',
            "intcode": b'[{"time": 59, "code": 94287082}]',
        }
        opener = dict_opener(files)
        prefix = "totp-check: error: "
        table = [
            (["lint", "missing"], "cannot read the URI file"),
            (["lint", "big"], "the URI file is larger than 4096 bytes"),
            (["code", "--secret-file", "missing", "--time", "1"], "cannot read the secret file"),
            (["code", "--secret-file", "big", "--time", "1"], "the secret file is larger than 4096 bytes"),
            (["code", "--secret-file", "max", "--time", "1"],
             "the secret is not valid Base32: the secret is longer than 1024 characters"),
            (["code", "--secret-file", "nonascii", "--time", "1"], "the secret is not printable ASCII on one line"),
            (["code", "--secret-file", "twolines", "--time", "1"], "the secret is not printable ASCII on one line"),
            (["code", "--secret-file", "lower", "--time", "1"],
             "the secret is not valid Base32: lowercase letter at position 1"),
            (["code", "--secret-file", "badhex", "--secret-format", "hex", "--time", "1"],
             "the secret is not valid hex: character not a hex digit at position 5"),
            (["code", "--secret-env", "UNSET", "--time", "1"], "the environment variable is not set"),
            (["code", "--secret-env", "LONG", "--time", "1"], "the secret is larger than 4096 bytes"),
            (["code", "--secret-env", "TAB", "--time", "1"], "the secret is not printable ASCII on one line"),
            (["code", "--secret-file", "good", "--time", "5", "--t0", "10"], "--time is before --t0"),
            (["verify", "--secret-file", "good", "--code", "1"], "--code needs --time"),
            (["verify", "--secret-file", "good", "--code", "1", "--time", "5", "--t0", "10"],
             "--time is before --t0"),
            (["verify", "--secret-file", "good", "--attempts", "a", "--time", "5"], "--time is only used with --code"),
            (["verify", "--secret-file", "good", "--attempts", "missing"], "cannot read the attempts file"),
            (["verify", "--secret-file", "good", "--attempts", "bigjson"],
             "the attempts file is larger than 1048576 bytes"),
            (["verify", "--secret-file", "good", "--attempts", "deep"], "the attempts file is nested too deeply"),
            (["verify", "--secret-file", "good", "--attempts", "notjson"], "the attempts file is not valid JSON"),
            (["verify", "--secret-file", "good", "--attempts", "nan"], "the attempts file is not valid JSON"),
            (["verify", "--secret-file", "good", "--attempts", "longint"], "the attempts file is not valid JSON"),
            (["verify", "--secret-file", "good", "--attempts", "notutf8"], "the attempts file is not UTF-8"),
            (["verify", "--secret-file", "good", "--attempts", "object"],
             "the attempts file must be a JSON array of at most 10000 objects"),
            (["verify", "--secret-file", "good", "--attempts", "toomany"],
             "the attempts file must be a JSON array of at most 10000 objects"),
            (["verify", "--secret-file", "good", "--attempts", "extrakey"],
             'attempt 1 must be an object with exactly the keys "code" and "time"'),
            (["verify", "--secret-file", "good", "--attempts", "dupkey"],
             'attempt 1 must be an object with exactly the keys "code" and "time"'),
            (["verify", "--secret-file", "good", "--attempts", "booltime"],
             "attempt 1: time must be an integer from 0 to 999999999999999"),
            (["verify", "--secret-file", "good", "--attempts", "floattime"],
             "attempt 1: time must be an integer from 0 to 999999999999999"),
            (["verify", "--secret-file", "good", "--attempts", "bigtime"],
             "attempt 1: time must be an integer from 0 to 999999999999999"),
            (["verify", "--secret-file", "good", "--attempts", "early", "--t0", "10"], "attempt 1: time is before --t0"),
            (["verify", "--secret-file", "good", "--attempts", "intcode"], "attempt 1: code must be a string"),
            (["verify", "--secret-file", "missing", "--attempts", "deepstr"], "cannot read the secret file"),
        ]
        env = {"LONG": "A" * 4097, "TAB": "GEZD\tGNBV"}
        for argv, message in table:
            code, out, err = run(argv, opener=opener, environ=env)
            self.assertEqual((code, out, err), (2, "", prefix + message + "\n"), argv)
        code, out, err = run(["verify", "--secret-file", "good", "--attempts", "deepstr"], opener=opener)
        self.assertEqual((code, err), (1, ""))
        code, out, err = run(["code", "--secret-file", "good", "--time", "59"], opener=opener)
        self.assertEqual((code, out, err), (0, "totp SHA1 counter 1: 287082\n", ""))

    def test_secret_never_printed(self):
        keys = {"rfc": SEED20, "wiki1": b"Hello!\xde\xad\xbe\xef", "wiki2": None}
        files = {
            "rfc.b32": SEED20_B32.encode() + b"\n",
            "rfc.hex": SEED20.hex().encode() + b"\n",
            "wiki1.b32": WIKI1.encode(),
            "wiki2.b32": WIKI2.encode(),
            "wiki1-lower.b32": WIKI1.lower().encode(),
            "wiki1-pad.b32": (WIKI1 + "====").encode(),
            "attempts": b'[{"time": 59, "code": "94287082"}, {"time": 60, "code": "94287082"}]',
            "bad-attempts": b'[{"time": 59}]',
        }
        uris = {
            "u1": "otpauth://totp/Example:alice?secret=%s&issuer=Example" % WIKI1,
            "u2": "otpauth://totp/A?secret=%s&secret=%s&Secret=%s" % (WIKI2, WIKI1, WIKI1.lower()),
            "u3": "otpauth://totp/A?secret=%s====&x" % WIKI1,
            "u4": "otpauth://hotp/A:B:C?secret=%s&counter=x" % SEED20_B32,
            "u5": "otpauth://totp/A?secret=%s#x" % WIKI2,
            "u6": "otpauth://totp/A?secret=%s%%2" % WIKI2,
        }
        for name, uri in uris.items():
            files[name] = uri.encode()
        opener = dict_opener(files)
        env = {"RFC": SEED20_B32, "RFCHEX": SEED20.hex(), "BAD": WIKI1.lower()}
        runs = [["vectors"], ["vectors", "--json"]]
        for name in uris:
            runs += [["lint", name], ["lint", name, "--json"]]
        for source in (["--secret-file", f] for f in files if f.endswith(".b32")):
            runs += [["code"] + source + ["--time", "59"], ["code"] + source + ["--counter", "7", "--json"],
                     ["verify"] + source + ["--code", "123456", "--time", "59"],
                     ["verify"] + source + ["--digits", "8", "--attempts", "attempts", "--json"],
                     ["verify"] + source + ["--attempts", "bad-attempts"],
                     ["code"] + source + ["--time", "59", "--secret-format", "hex"]]
        runs += [["code", "--secret-file", "rfc.hex", "--secret-format", "hex", "--time", "59"],
                 ["code", "--secret-env", "RFC", "--time", "59", "--json"],
                 ["code", "--secret-env", "RFCHEX", "--secret-format", "hex", "--time", "59"],
                 ["code", "--secret-env", "BAD", "--time", "59"],
                 ["code", "--secret-env", "RFC", "--time", "59", "--digits", "9"]]
        forms = [SEED20_B32, SEED20_B32.lower(), SEED20.hex(), SEED20.hex().upper(), SEED20.decode(),
                 WIKI1, WIKI1.lower(), keys["wiki1"].hex(), WIKI2, WIKI2.lower()]
        statuses = set()
        for argv in runs:
            code, out, err = run(argv, opener=opener, environ=env)
            statuses.add(code)
            for form in forms:
                self.assertNotIn(form, out + err, argv)
        self.assertEqual(statuses, {0, 1, 2})
        self.assertEqual(len(runs), 49)

    def test_subprocess_module_entry(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for module in ("totp_check", "totp_check.cli"):
            proc = subprocess.run([sys.executable, "-B", "-m", module, "lint", "samples/wiki-example-2.uri"],
                                  cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True)
            self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, LINT_2, ""), module)
        proc = subprocess.run([sys.executable, "-B", "-m", "totp_check", "vectors"], cwd=ROOT, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(proc.stdout.endswith("vectors: PASS (28 passed, 0 failed)\n"))


if __name__ == "__main__":
    unittest.main()
