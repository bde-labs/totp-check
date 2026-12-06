import base64
import unittest

from totp_check import otp, vectors

SEED20 = b"12345678901234567890"
SEED32 = b"12345678901234567890123456789012"
SEED64 = b"1234567890" * 6 + b"1234"


class OtpTests(unittest.TestCase):
    def test_rfc4226_values(self):
        expected = "755224 287082 359152 969429 338314 254676 287922 162583 399871 520489".split()
        self.assertEqual([otp.hotp(SEED20, c) for c in range(10)], expected)

    def test_rfc6238_values_with_seed_per_hash(self):
        table = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ]
        self.assertEqual(vectors.SEED64, SEED64)
        for unix_time, sha1, sha256, sha512 in table:
            self.assertEqual(otp.totp(SEED20, unix_time, digits=8, algorithm="SHA1"), sha1)
            self.assertEqual(otp.totp(SEED32, unix_time, digits=8, algorithm="SHA256"), sha256)
            self.assertEqual(otp.totp(SEED64, unix_time, digits=8, algorithm="SHA512"), sha512)
        results = vectors.run_vectors(otp.hotp)
        self.assertEqual(len(results), 28)
        self.assertTrue(all(r["pass"] for r in results))

    def test_erratum_2866_short_seed_fails(self):
        checked = 0
        for algorithm in ("SHA256", "SHA512"):
            for unix_time, value in zip(vectors.RFC6238_TIMES, vectors.RFC6238_VALUES[algorithm]):
                self.assertNotEqual(otp.totp(SEED20, unix_time, digits=8, algorithm=algorithm), value)
                checked += 1
        self.assertEqual(checked, 12)
        self.assertEqual(vectors.erratum_2866_matches(otp.hotp), 0)

    def test_counter_packing(self):
        self.assertEqual(otp.hotp(SEED20, 2 ** 32 + 5), "250721")
        self.assertEqual(otp.hotp(SEED20, 2 ** 64 - 1), "094451")
        self.assertEqual(otp.time_step(20000000000), 666666666)
        self.assertEqual(otp.time_step(100, 30, 10), 3)
        self.assertEqual(otp.hotp(SEED20, 1, 7), "4287082")
        for bad in (-1, 2 ** 64):
            with self.assertRaises(ValueError):
                otp.hotp(SEED20, bad)
        for digits in (5, 9):
            with self.assertRaises(ValueError):
                otp.hotp(SEED20, 0, digits)
        with self.assertRaises(ValueError):
            otp.time_step(9, 30, 10)

    def test_base32_table(self):
        valid = [
            ("JBSWY3DPEHPK3PXP", b"Hello!\xde\xad\xbe\xef", False),
            ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", SEED20, False),
            ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====", SEED32, True),
            ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", SEED32, False),
            ("MY", b"f", False),
            ("MZXQ", b"fo", False),
            ("MZXW6", b"foo", False),
            ("MZXW6YQ", b"foob", False),
            ("MZXW6YQ=", b"foob", True),
            ("GEZDGNBVGY3TQOJQGEZDGNBVGY", b"1234567890123456", False),
        ]
        for text, key, padded in valid:
            self.assertEqual(otp.decode_base32(text), (key, None, padded), text)
        invalid = [
            ("jbswy3dpehpk3pxp", "lowercase letter at position 1"),
            ("JBSWY3DPEHPK3PXP====", "padding is not the exact count to reach a multiple of 8"),
            ("JBSW Y3DPEHPK3PXP", "space at position 5"),
            ("JBSWY3DPEHPK3PX", "the unused trailing bits are not zero"),
            ("JBSWY3DPEHPK3P", "invalid length (14 characters without padding)"),
            ("MZ", "the unused trailing bits are not zero"),
            ("MZXW6YR=", "the unused trailing bits are not zero"),
            ("", "the secret is empty"),
            ("====", "the secret is empty"),
            ("JBSWY3DPEHPK3PX1", "character not in the Base32 alphabet at position 16"),
            ("JB=SWY3D", "padding before the end at position 3"),
            ("MZXW6YQ==", "padding is not the exact count to reach a multiple of 8"),
            ("A", "invalid length (1 characters without padding)"),
            ("A" * 1025, "the secret is longer than 1024 characters"),
        ]
        for text, reason in invalid:
            self.assertEqual(otp.decode_base32(text), (None, reason, False), text)
        for text in ("jbswy3dpehpk3pxp", "JBSWY3DPEHPK3PXP====", "JBSW Y3DPEHPK3PXP", "JBSWY3DPEHPK3PX"):
            with self.assertRaises(Exception):
                base64.b32decode(text)

    def test_hex_table(self):
        self.assertEqual(otp.decode_hex(SEED20.hex()), (SEED20, None))
        self.assertEqual(otp.decode_hex(SEED20.hex().upper()), (SEED20, None))
        self.assertEqual(otp.decode_hex(""), (None, "the secret is empty"))
        self.assertEqual(otp.decode_hex("abc"), (None, "odd number of hex digits"))
        self.assertEqual(otp.decode_hex("0g"), (None, "character not a hex digit at position 2"))
        self.assertEqual(otp.decode_hex("0" * 1282), (None, "the secret is longer than 1280 characters"))


if __name__ == "__main__":
    unittest.main()
