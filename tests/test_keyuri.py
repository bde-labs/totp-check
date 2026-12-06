import unittest

from totp_check.keyuri import lint_uri, percent_decode

STRONG = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
AT = "@"


def totp_uri(extra: str = "&issuer=Example", label: str = "Example:alice") -> str:
    return "otpauth://totp/%s?secret=%s%s" % (label, STRONG, extra)


def codes(uri: str):
    findings, _ = lint_uri(uri)
    return [(f.severity, f.code) for f in findings]


class KeyUriTests(unittest.TestCase):
    def test_wiki_example_1(self):
        uri = ("otpauth://totp/Example:alice%sgoogle.com?secret=JBSWY3DPEHPK3PXP&issuer=Example" % AT)
        findings, echo = lint_uri(uri)
        self.assertEqual([tuple(f) for f in findings], [
            ("warning", "WEAK_SECRET", "the secret is 80 bits; RFC 4226 R6 requires at least 128 bits")])
        self.assertEqual(echo, "otpauth://totp/Example:alice%sgoogle.com"
                               "?secret=<redacted:80 bits>&issuer=Example" % AT)

    def test_wiki_example_2(self):
        uri = ("otpauth://totp/ACME%%20Co:john.doe%semail.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ"
               "&issuer=ACME%%20Co&algorithm=SHA1&digits=6&period=30" % AT)
        findings, echo = lint_uri(uri)
        self.assertEqual(findings, [])
        self.assertIn("secret=<redacted:160 bits>&", echo)

    def test_findings_table(self):
        table = [
            ("", [("error", "BAD_URI")]),
            ("otpauth://totp/a b?x=1", [("error", "BAD_URI")]),
            ("otpauth://totp/a\u00e9", [("error", "BAD_URI")]),
            ("otpauth://totp/a?x=1#frag", [("error", "BAD_URI")]),
            ("otpauth://totp", [("error", "BAD_URI")]),
            ("https://totp/a?x=1", [("error", "BAD_SCHEME")]),
            ("otpauth://TOTP/a?x=1", [("error", "BAD_TYPE")]),
            ("otpauth://motp/a?x=1", [("error", "BAD_TYPE")]),
            ("OTPAUTH://totp/Example:alice?secret=%s&issuer=Example" % STRONG, []),
            (totp_uri(), []),
            (totp_uri("&issuer=Example&&digits=6"), [("error", "BAD_QUERY")]),
            (totp_uri("&issuer=Example&digits"), [("error", "BAD_QUERY")]),
            (totp_uri("&issuer=Example&=6"), [("error", "BAD_QUERY")]),
            (totp_uri("&issuer=Example&di$gits=6"), [("error", "BAD_QUERY")]),
            (totp_uri("&issuer=Ex%2"), [("error", "BAD_QUERY"), ("warning", "NO_ISSUER")]),
            (totp_uri("&issuer=Ex%FF"), [("error", "BAD_QUERY"), ("warning", "NO_ISSUER")]),
            (totp_uri("&issuer=Example&issuer=Other&issuer=Third"), [("error", "DUPLICATE_PARAMETER")]),
            (totp_uri("&issuer=Example&image=x&Digits=6"),
             [("info", "UNKNOWN_PARAMETER"), ("info", "UNKNOWN_PARAMETER")]),
            (totp_uri(label="Ex%zzample:alice"), [("error", "BAD_LABEL")]),
            (totp_uri(label=":alice"), [("error", "BAD_LABEL"), ("warning", "ISSUER_MISMATCH")]),
            (totp_uri(label="Example:alice:bob"), [("error", "LABEL_COLONS")]),
            (totp_uri(label="Example%3Aalice%3Abob"), [("error", "LABEL_COLONS")]),
            (totp_uri(label="Example:"), [("error", "MISSING_ACCOUNT")]),
            (totp_uri(label="Example:%20%20"), [("error", "MISSING_ACCOUNT")]),
            (totp_uri(label="Example:%20%20alice"), []),
            (totp_uri(label="Example%3Aalice"), []),
            (totp_uri(label=""), [("error", "MISSING_ACCOUNT")]),
            ("otpauth://totp/Example:alice?issuer=Example", [("error", "MISSING_SECRET")]),
            ("otpauth://totp/Example:alice", [("error", "MISSING_SECRET"), ("warning", "NO_ISSUER")]),
            ("otpauth://totp/Example:alice?secret=jbswy3dpehpk3pxp&issuer=Example", [("error", "BAD_SECRET")]),
            ("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP====&issuer=Example",
             [("error", "BAD_SECRET")]),
            ("otpauth://totp/Example:alice?secret=JBSW%20Y3DPEHPK3PXP&issuer=Example",
             [("error", "BAD_SECRET")]),
            ("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3P&issuer=Example", [("error", "BAD_SECRET")]),
            ("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PX&issuer=Example", [("error", "BAD_SECRET")]),
            ("otpauth://totp/Example:alice?secret=&issuer=Example", [("error", "BAD_SECRET")]),
            ("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
             [("warning", "WEAK_SECRET")]),
            ("otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA===="
             "&issuer=Example", [("warning", "SECRET_PADDING")]),
            ("otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"
             "%3D%3D%3D%3D&issuer=Example", [("warning", "SECRET_PADDING")]),
            ("otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
             [("warning", "NO_ISSUER")]),
            (totp_uri("&issuer="), [("warning", "NO_ISSUER")]),
            (totp_uri("&issuer=Other"), [("warning", "ISSUER_MISMATCH")]),
            (totp_uri("&issuer=Example+Co", label="Example%20Co:alice"), [("warning", "ISSUER_MISMATCH")]),
            (totp_uri("&issuer=Example%20Co", label="Example%20Co:alice"), []),
            (totp_uri(label="alice"), []),
            (totp_uri("&issuer=Example&algorithm=MD5"), [("error", "BAD_ALGORITHM")]),
            (totp_uri("&issuer=Example&algorithm=sha256"), [("error", "BAD_ALGORITHM")]),
            (totp_uri("&issuer=Example&algorithm=SHA256"), [("info", "MAY_BE_IGNORED")]),
            (totp_uri("&issuer=Example&algorithm=SHA512"), [("info", "MAY_BE_IGNORED")]),
            (totp_uri("&issuer=Example&algorithm=SHA1"), []),
            (totp_uri("&issuer=Example&digits=7"), [("error", "BAD_DIGITS")]),
            (totp_uri("&issuer=Example&digits=06"), [("error", "BAD_DIGITS")]),
            (totp_uri("&issuer=Example&digits=8"), [("info", "MAY_BE_IGNORED")]),
            (totp_uri("&issuer=Example&counter=5"), [("warning", "UNUSED_PARAMETER")]),
            (totp_uri("&issuer=Example&period=60"), [("info", "MAY_BE_IGNORED")]),
            (totp_uri("&issuer=Example&period=30"), []),
            (totp_uri("&issuer=Example&period=0"), [("error", "BAD_PERIOD")]),
            (totp_uri("&issuer=Example&period=86401"), [("error", "BAD_PERIOD")]),
            (totp_uri("&issuer=Example&period=-30"), [("error", "BAD_PERIOD")]),
            (totp_uri("&issuer=Example&period=123456"), [("error", "BAD_PERIOD")]),
            ("otpauth://hotp/Example:alice?secret=%s&issuer=Example&counter=0" % STRONG, []),
            ("otpauth://hotp/Example:alice?secret=%s&issuer=Example&counter=18446744073709551615" % STRONG, []),
            ("otpauth://hotp/Example:alice?secret=%s&issuer=Example&counter=18446744073709551616" % STRONG,
             [("error", "BAD_COUNTER")]),
            ("otpauth://hotp/Example:alice?secret=%s&issuer=Example&counter=1e3" % STRONG,
             [("error", "BAD_COUNTER")]),
            ("otpauth://hotp/Example:alice?secret=%s&issuer=Example" % STRONG, [("error", "MISSING_COUNTER")]),
            ("otpauth://hotp/Example:alice?secret=%s&issuer=Example&counter=1&period=30" % STRONG,
             [("warning", "UNUSED_PARAMETER")]),
        ]
        for uri, expected in table:
            self.assertEqual(codes(uri), expected, uri)

    def test_finding_messages(self):
        findings, echo = lint_uri("otpauth://hotp/Example:alice:bob?secret=jbswy3dpehpk3pxp&digits=7&period=30")
        self.assertEqual([tuple(f) for f in findings], [
            ("error", "LABEL_COLONS", "the label has more than one colon"),
            ("error", "BAD_SECRET", "the secret is not valid Base32: lowercase letter at position 1"),
            ("warning", "NO_ISSUER", "the issuer parameter is missing or empty"),
            ("error", "BAD_DIGITS", "digits must be 6 or 8"),
            ("error", "MISSING_COUNTER", "hotp needs a counter parameter"),
            ("warning", "UNUSED_PARAMETER", "period is only used with totp"),
        ])
        findings, _ = lint_uri(totp_uri("&issuer=Example&&x&image=1&image=2&algorithm=SHA512&digits=8&period=60"))
        self.assertEqual([tuple(f) for f in findings], [
            ("error", "BAD_QUERY", "parameter 3 is empty"),
            ("error", "BAD_QUERY", "parameter 4 is not name=value"),
            ("error", "DUPLICATE_PARAMETER", 'parameter "image" appears more than once'),
            ("info", "UNKNOWN_PARAMETER", 'parameter "image" is not in the Key URI format'),
            ("info", "MAY_BE_IGNORED", "algorithm=SHA512 may be ignored by some Google Authenticator versions"),
            ("info", "MAY_BE_IGNORED", "digits=8 may be ignored by some Google Authenticator versions"),
            ("info", "MAY_BE_IGNORED", "period=60 may be ignored by some Google Authenticator versions"),
        ])
        self.assertEqual(lint_uri("otpauth://totp/a?x=1#f")[0][0].message, "a fragment (#) is not allowed")
        self.assertEqual(lint_uri("otpauth://totp/a b")[0][0].message,
                         "character not allowed in a URI at position 17")

    def test_redacted_echo(self):
        cases = [
            ("otpauth://totp", None),
            ("otpauth://totp/Example:alice", "otpauth://totp/Example:alice"),
            ("otpauth://totp/Example:alice?", "otpauth://totp/Example:alice?"),
            ("otpauth://totp/A?secret=jbswy3dpehpk3pxp&Secret=%s&SECRET=x" % STRONG,
             "otpauth://totp/A?secret=<redacted>&Secret=<redacted>&SECRET=<redacted>"),
            ("otpauth://totp/A?secret=%s&secret=%s" % (STRONG, STRONG),
             "otpauth://totp/A?secret=<redacted:160 bits>&secret=<redacted:160 bits>"),
            ("otpauth://totp/A?%s&&issuer=A" % STRONG, "otpauth://totp/A?<malformed>&&issuer=A"),
            ("OtpAuth://hotp/A?counter=1", "OtpAuth://hotp/A?counter=1"),
            ("otpauth://totp/A?issuer=A&key=%s&image=x&digits=6" % STRONG,
             "otpauth://totp/A?issuer=A&key=<redacted>&image=<redacted>&digits=6"),
        ]
        for uri, echo in cases:
            self.assertEqual(lint_uri(uri)[1], echo, uri)
            if echo is not None:
                self.assertNotIn(STRONG, echo)

    def test_percent_decoding(self):
        self.assertEqual(percent_decode("ACME%20Co"), "ACME Co")
        self.assertEqual(percent_decode("a%3a%3Ab"), "a::b")
        self.assertEqual(percent_decode("a+b"), "a+b")
        self.assertEqual(percent_decode("%C3%A9"), "\u00e9")
        self.assertIsNone(percent_decode("%C3"))
        self.assertIsNone(percent_decode("%2"))
        self.assertIsNone(percent_decode("%g0"))


if __name__ == "__main__":
    unittest.main()
